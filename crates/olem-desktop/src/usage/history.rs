use super::*;
use anyhow::anyhow;
use chrono::Local;
use olem_cli::projects::Projects;
use olem_proto::RepoIdentity;
use olem_store::{DailyTelemetry, TelemetryReader};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use std::path::Path;

pub struct History {
    db: Connection,
}

impl History {
    /// A dedicated user data file. Project stores are always opened read-only here.
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.recursive(true).create(parent)?;
        }
        let db = Connection::open(path)?;
        db.execute_batch(
            "PRAGMA busy_timeout=5000;
             PRAGMA foreign_keys=ON;
             CREATE TABLE IF NOT EXISTS projects (
                id TEXT PRIMARY KEY, repo TEXT NOT NULL, root TEXT NOT NULL,
                online INTEGER NOT NULL DEFAULT 0, legacy_cursor INTEGER NOT NULL DEFAULT 0,
                complete_from TEXT, through TEXT
             );
             CREATE TABLE IF NOT EXISTS counters (
                project TEXT NOT NULL REFERENCES projects(id), day TEXT NOT NULL,
                tool TEXT NOT NULL, legacy INTEGER NOT NULL, totals TEXT NOT NULL, first_id INTEGER NOT NULL,
                PRIMARY KEY(project,day,tool,legacy)
             ) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS log_files (
                id TEXT PRIMARY KEY, host TEXT NOT NULL, stamp TEXT NOT NULL,
                status TEXT NOT NULL, active INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS log_days (
                file_id TEXT NOT NULL REFERENCES log_files(id), day TEXT NOT NULL,
                calls TEXT NOT NULL, usage TEXT NOT NULL,
                PRIMARY KEY(file_id,day)
             ) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS cleared (
                start TEXT NOT NULL, end TEXT NOT NULL, PRIMARY KEY(start,end)
             );
             CREATE TABLE IF NOT EXISTS last_scan (
                id INTEGER PRIMARY KEY, refreshed_at TEXT NOT NULL,
                issues TEXT NOT NULL, hosts TEXT NOT NULL
             );",
        )?;
        Ok(Self { db })
    }

    pub fn refresh(&mut self, extra: Vec<PathBuf>) -> Result<Snapshot> {
        self.sync(Projects::known(extra), logs::directories())
    }

    pub(super) fn sync(
        &mut self,
        projects: Projects,
        directories: Vec<(logs::Source, PathBuf)>,
    ) -> Result<Snapshot> {
        let now = Local::now();
        let tx = self
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let mut issues: Vec<_> = projects
            .issues
            .into_iter()
            .map(|issue| Issue {
                path: issue.worktree_root,
                kind: issue.kind.to_owned(),
                message: issue.message,
            })
            .collect();
        let cleared = cleared_ranges(&tx)?;
        tx.execute("UPDATE projects SET online=0 WHERE online<>0", [])?;
        // 保留离线工作树的归属。旧版 CLI 没有 Git 项目索引，从实际调用的目录补齐。
        let mut roots: logs::Roots = read_projects(&tx)?
            .into_values()
            .map(|p| (p.path, p.id))
            .collect();
        let mut repos = BTreeMap::new();
        for repo in projects.repos {
            roots.insert(repo.worktree_root.clone(), repo.worktree_id.clone());
            repos.insert(repo.worktree_id.clone(), repo);
        }
        let statuses = logs::sync(&tx, directories, &roots, &mut repos, &cleared, &mut issues)?;
        // 会话命中缓存时，仍须读取该工作树后来新增的执行记录。
        {
            let mut query = tx.prepare(
                "SELECT DISTINCT k.key FROM log_days d, json_each(d.calls) k WHERE k.key <> ''",
            )?;
            let ids = query
                .query_map([], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<std::collections::HashSet<_>>>()?;
            for (root, id) in roots {
                if !repos.contains_key(&id)
                    && ids.contains(&id)
                    && let Some(repo) = logs::git_store(&root)
                    && repo.worktree_id == id
                {
                    repos.insert(id, repo);
                }
            }
        }
        let mut databases = BTreeMap::<PathBuf, Vec<RepoIdentity>>::new();
        for repo in repos.into_values() {
            databases.entry(repo.db_path()).or_default().push(repo);
        }
        for (path, repos) in databases {
            let reader = TelemetryReader::open(&path);
            for repo in repos {
                let cursor = register(&tx, &repo)?;
                let result = reader
                    .as_ref()
                    .map_err(|e| anyhow!("{e:#}"))
                    .and_then(|db| db.daily(&repo.worktree_id, cursor));
                match result {
                    Ok(data) => {
                        if data.complete_from.is_none() {
                            issues.push(Issue {
                                path: Some(repo.worktree_root.clone()),
                                kind: "legacy".into(),
                                message: "旧版本只保留近期原始记录，早期用量可能不完整。".into(),
                            });
                        }
                        save_counters(&tx, &repo.worktree_id, data, &cleared, now.date_naive())?;
                    }
                    Err(error) => issues.push(Issue {
                        path: Some(repo.worktree_root),
                        kind: "telemetry".into(),
                        message: format!("{}: {error:#}", path.display()),
                    }),
                }
            }
        }
        tx.execute(
            "INSERT OR REPLACE INTO last_scan VALUES (1,?1,?2,?3)",
            params![
                now.to_rfc3339(),
                serde_json::to_string(&issues)?,
                serde_json::to_string(&statuses)?
            ],
        )?;
        tx.commit()?;
        self.snapshot()
    }

    /// Removes daily summaries from the desktop file only. A durable exclusion
    /// also covers later rescans, offline projects, and future log discoveries.
    pub fn clear(&mut self, range: DateRange) -> Result<Snapshot> {
        let (start, end) = range.bounds(NaiveDate::MIN, Local::now().date_naive())?;
        let tx = self.db.transaction()?;
        let dates = params![start.to_string(), end.to_string()];
        tx.execute("INSERT OR IGNORE INTO cleared VALUES (?1,?2)", dates)?;
        tx.execute("DELETE FROM counters WHERE day BETWEEN ?1 AND ?2", dates)?;
        tx.execute("DELETE FROM log_days WHERE day BETWEEN ?1 AND ?2", dates)?;
        // Invalidate cached per-file stamps without deleting rows referenced by
        // remaining `log_days` entries, so the next scan recomputes coverage status.
        tx.execute("UPDATE log_files SET stamp = ''", [])?;
        tx.commit()?;
        self.snapshot()
    }

    /// Load offline data without probing worktrees, host logs or the project index.
    pub fn snapshot(&self) -> Result<Snapshot> {
        let tx = self.db.unchecked_transaction()?;
        let mut snapshot = Snapshot {
            projects: read_projects(&tx)?,
            cleared: cleared_ranges(&tx)?,
            ..Default::default()
        };
        if let Some((at, issues, hosts)) = tx
            .query_row(
                "SELECT refreshed_at,issues,hosts FROM last_scan WHERE id=1",
                [],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )
            .optional()?
        {
            snapshot.refreshed_at = Some(at.parse()?);
            snapshot.issues = serde_json::from_str(&issues)?;
            for (host, status) in serde_json::from_str::<BTreeMap<String, LogStatus>>(&hosts)? {
                snapshot.hosts.entry(host).or_default().status = status;
            }
        }
        {
            let mut query = tx.prepare("SELECT project,day,tool,totals FROM counters")?;
            let mut rows = query.query([])?;
            while let Some(row) = rows.next()? {
                let project = snapshot
                    .projects
                    .get_mut(row.get_ref(0)?.as_str()?)
                    .context("历史项目记录缺失")?;
                let day = row.get_ref(1)?.as_str()?.parse()?;
                let tool = row.get(2)?;
                let totals = serde_json::from_str(row.get_ref(3)?.as_str()?)?;
                project
                    .days
                    .entry(day)
                    .or_default()
                    .tools
                    .entry(tool)
                    .or_default()
                    .add(&totals)?;
            }
        }
        logs::load(&tx, &mut snapshot)?;
        tx.commit()?;
        Ok(snapshot)
    }
}

fn cleared_ranges(db: &Connection) -> Result<Vec<(NaiveDate, NaiveDate)>> {
    let mut query = db.prepare("SELECT start,end FROM cleared")?;
    let mut rows = query.query([])?;
    let mut ranges = Vec::new();
    while let Some(row) = rows.next()? {
        ranges.push((
            row.get_ref(0)?.as_str()?.parse()?,
            row.get_ref(1)?.as_str()?.parse()?,
        ));
    }
    Ok(ranges)
}

fn register(tx: &Transaction<'_>, repo: &RepoIdentity) -> Result<i64> {
    Ok(tx.query_row(
        "INSERT INTO projects(id,repo,root) VALUES (?1,?2,?3)
         ON CONFLICT(id) DO UPDATE SET root=excluded.root,repo=excluded.repo RETURNING legacy_cursor",
        params![repo.worktree_id, repo.repo_id, repo.worktree_root.to_str().context("项目路径无法以 UTF-8 表示")?],
        |row| row.get(0),
    )?)
}

fn read_projects(db: &Connection) -> Result<BTreeMap<String, ProjectData>> {
    let mut projects = BTreeMap::new();
    let mut query = db.prepare("SELECT id,repo,root,online,complete_from,through FROM projects")?;
    let mut rows = query.query([])?;
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        projects.insert(
            id.clone(),
            ProjectData {
                id,
                repo: row.get(1)?,
                path: PathBuf::from(row.get::<_, String>(2)?),
                online: row.get(3)?,
                complete_from: row
                    .get::<_, Option<String>>(4)?
                    .map(|s| s.parse())
                    .transpose()?,
                through: row
                    .get::<_, Option<String>>(5)?
                    .map(|s| s.parse())
                    .transpose()?,
                days: BTreeMap::new(),
            },
        );
    }
    Ok(projects)
}

fn save_counters(
    tx: &Transaction<'_>,
    project: &str,
    data: DailyTelemetry,
    cleared: &[(NaiveDate, NaiveDate)],
    today: NaiveDate,
) -> Result<()> {
    let mut write = tx.prepare(
        "INSERT INTO counters VALUES(?1,?2,?3,?4,?5,?6)
         ON CONFLICT(project,day,tool,legacy) DO UPDATE SET totals=excluded.totals,first_id=excluded.first_id
         WHERE totals<>excluded.totals OR first_id<>excluded.first_id",
    )?;
    let mut old = tx.prepare(
        "SELECT first_id,totals FROM counters WHERE project=?1 AND day=?2 AND tool=?3 AND legacy=1",
    )?;
    for row in data.rows {
        let day: NaiveDate = row.day.parse()?;
        if cleared
            .iter()
            .any(|&(start, end)| start <= day && day <= end)
        {
            continue;
        }
        let mut totals = row.totals;
        let mut first_id = row.first_id;
        if row.legacy
            && let Some((first, previous)) = old
                .query_row(params![project, row.day, row.tool], |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
                })
                .optional()?
        {
            first_id = first;
            if let Some(all) = row.backfill.filter(|_| first == row.first_id) {
                totals = all;
            } else {
                totals.add(&serde_json::from_str(&previous)?)?;
            }
        }
        write.execute(params![
            project,
            row.day,
            row.tool,
            row.legacy,
            serde_json::to_string(&totals)?,
            first_id
        ])?;
    }
    tx.execute(
        "UPDATE projects SET online=1,legacy_cursor=?2,complete_from=?3,through=?4 WHERE id=?1",
        params![
            project,
            data.legacy_cursor,
            data.complete_from,
            today.to_string()
        ],
    )?;
    Ok(())
}
