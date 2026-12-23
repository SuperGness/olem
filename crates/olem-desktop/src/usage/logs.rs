//! Per-file daily counters. No messages, arguments or session paths go into history.
use super::*;
use chrono::{DateTime, Local};
use olem_cli::statistics::{decode_arguments, mcp_root, olem_call, standalone_bash_command};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, ErrorKind, Read};
use std::path::{Component, Path};

pub(super) use olem_cli::statistics::sessions::Source;
use olem_cli::statistics::sessions::dsh_frames;

pub(super) type Roots = BTreeMap<PathBuf, String>;

pub(super) fn directories() -> Vec<(Source, PathBuf)> {
    let home = olem_proto::user_home_dir();
    let mut dirs = Vec::new();
    for (host, key, default, sessions) in [
        (
            Source::Jsonl(JsonlHost::Claude),
            "CLAUDE_CONFIG_DIR",
            ".claude",
            "projects",
        ),
        (
            Source::Jsonl(JsonlHost::Codex),
            "CODEX_HOME",
            ".codex",
            "sessions",
        ),
        (Source::Dsh, "DSH_HOME", ".dsh", "sessions"),
        (
            Source::Antigravity,
            "GEMINI_HOME",
            ".gemini",
            "antigravity/brain",
        ),
        (
            Source::Antigravity,
            "GEMINI_HOME",
            ".gemini",
            "antigravity-cli/brain",
        ),
        (
            Source::Antigravity,
            "GEMINI_HOME",
            ".gemini",
            "antigravity-ide/brain",
        ),
        (
            Source::Jsonl(JsonlHost::Pi),
            "PI_CODING_AGENT_DIR",
            ".pi/agent",
            "sessions",
        ),
    ] {
        let base = std::env::var_os(key)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .or_else(|| home.as_ref().map(|dir| dir.join(default)));
        if let Some(base) = base {
            dirs.push((host, base.join(sessions)));
            if host == Source::Jsonl(JsonlHost::Codex) {
                dirs.push((host, base.join("archived_sessions")));
            }
        }
    }
    dirs
}

#[derive(Default, Serialize, Deserialize)]
struct SessionUsage {
    #[serde(default)]
    tools: BTreeMap<String, usize>,
}

#[derive(Default)]
struct LogDay {
    calls: BTreeMap<String, usize>,
    usage: SessionUsage,
}

#[derive(Default)]
struct FileScan {
    days: BTreeMap<NaiveDate, LogDay>,
    status: LogStatus,
}

pub(super) fn sync(
    tx: &Transaction<'_>,
    directories: Vec<(Source, PathBuf)>,
    roots: &Roots,
    repos: &mut BTreeMap<String, olem_proto::RepoIdentity>,
    cleared: &[(NaiveDate, NaiveDate)],
    issues: &mut Vec<Issue>,
) -> Result<BTreeMap<String, LogStatus>> {
    let scope = olem_store::blake3_hex(&serde_json::to_vec(roots)?);
    let mut statuses = BTreeMap::<String, LogStatus>::new();
    tx.execute("UPDATE log_files SET active=0 WHERE active=1", [])?;
    let mut resolver = Resolver {
        roots,
        repos,
        matches: HashMap::new(),
    };
    let mut visited = HashSet::new();
    let mut unreadable = HashSet::new();
    for (host, root) in directories {
        let status = statuses.entry(host.name().to_owned()).or_default();
        let mut pending = vec![root.clone()];
        while let Some(dir) = pending.pop() {
            if dir == root && !visited.insert((host.name(), olem_proto::normalize_canon_path(&dir)))
            {
                continue;
            }
            let entries = match fs::read_dir(&dir) {
                Ok(entries) => entries,
                Err(e) if e.kind() == ErrorKind::NotFound && dir == root => continue,
                Err(e) => {
                    unavailable(host, status, issues, e);
                    continue;
                }
            };
            for entry in entries {
                let (path, kind) = match entry.and_then(|e| Ok((e.path(), e.file_type()?))) {
                    Ok(entry) => entry,
                    Err(error) => {
                        unavailable(host, status, issues, error);
                        continue;
                    }
                };
                if kind.is_dir() {
                    pending.push(path);
                } else if kind.is_file() && host.accepts(&path) {
                    let id = log_id(host, &path);
                    match sync_file(tx, host, &path, &id, &scope, &mut resolver, cleared) {
                        Ok(()) => (),
                        Err(error) if error.is::<std::io::Error>() => {
                            unreadable.insert(id);
                            unavailable(host, status, issues, error)
                        }
                        Err(error) => return Err(error),
                    }
                }
            }
        }
    }
    let mut query = tx.prepare("SELECT host,status,active,id FROM log_files")?;
    let mut rows = query.query([])?;
    while let Some(row) = rows.next()? {
        let status = statuses.entry(row.get(0)?).or_default();
        if row.get::<_, bool>(2)? {
            status.files_read += 1;
        } else if !unreadable.contains(row.get_ref(3)?.as_str()?) {
            // 无法读取的文件已在本次扫描中计数，另计已消失但保留历史的文件。
            status.files_unavailable += 1;
        }
        let counts: LogStatus = serde_json::from_str(row.get_ref(1)?.as_str()?)?;
        status.malformed += counts.malformed;
        status.missing_timestamp += counts.missing_timestamp;
        status.missing_workspace += counts.missing_workspace;
    }
    Ok(statuses)
}

fn unavailable(
    host: Source,
    status: &mut LogStatus,
    issues: &mut Vec<Issue>,
    error: impl std::fmt::Display,
) {
    if status.files_unavailable == 0 {
        issues.push(Issue {
            path: None,
            kind: host.name().into(),
            message: format!("部分会话日志无法读取。{error}"),
        });
    }
    status.files_unavailable += 1;
}

fn log_id(host: Source, path: &Path) -> String {
    // Codex 归档时保留同一个 rollout 文件名。
    let key = if host == Source::Jsonl(JsonlHost::Codex)
        && let Some(name) = path.file_name()
        && name.to_string_lossy().starts_with("rollout-")
    {
        name
    } else {
        path.as_os_str()
    };
    format!(
        "{}-{}",
        host.name(),
        olem_store::blake3_hex(key.as_encoded_bytes())
    )
}

fn sync_file(
    tx: &Transaction<'_>,
    host: Source,
    path: &Path,
    id: &str,
    scope: &str,
    resolver: &mut Resolver<'_>,
    cleared: &[(NaiveDate, NaiveDate)],
) -> Result<()> {
    let meta = path.metadata()?;
    let stamp = format!(
        "git-roots:{scope}:{}:{:?}:{:?}",
        meta.len(),
        meta.modified()?,
        olem_proto::query_file_os_identity(path)
    );
    let cached = tx
        .query_row("SELECT stamp FROM log_files WHERE id=?1", [&id], |r| {
            r.get::<_, String>(0)
        })
        .optional()?;
    if cached.as_ref() == Some(&stamp) {
        tx.execute("UPDATE log_files SET active=1 WHERE id=?1", [&id])?;
        return Ok(());
    }
    let file = File::open(path)?.take(meta.len());
    let scan = if host == Source::Dsh && path.extension().is_some_and(|e| e == "zstd") {
        scan_file(dsh_frames(file)?, host, resolver, cleared)?
    } else {
        scan_file(file, host, resolver, cleared)?
    };
    tx.execute(
        "INSERT INTO log_files VALUES (?1,?2,?3,?4,1)
         ON CONFLICT(id) DO UPDATE SET stamp=excluded.stamp,status=excluded.status,active=1",
        params![id, host.name(), stamp, serde_json::to_string(&scan.status)?],
    )?;
    tx.execute("DELETE FROM log_days WHERE file_id=?1", [&id])?;
    let mut insert = tx.prepare("INSERT INTO log_days VALUES (?1,?2,?3,?4)")?;
    for (day, data) in scan.days {
        insert.execute(params![
            id,
            day.to_string(),
            serde_json::to_string(&data.calls)?,
            serde_json::to_string(&data.usage)?
        ])?;
    }
    Ok(())
}

pub(super) fn load(db: &Connection, snapshot: &mut Snapshot) -> Result<()> {
    let mut query = db.prepare(
        "SELECT f.host,d.day,d.calls,d.usage FROM log_days d JOIN log_files f ON f.id=d.file_id",
    )?;
    let mut rows = query.query([])?;
    while let Some(row) = rows.next()? {
        let host: String = row.get(0)?;
        let day = row.get_ref(1)?.as_str()?.parse()?;
        let calls: BTreeMap<String, usize> = serde_json::from_str(row.get_ref(2)?.as_str()?)?;
        for (project, count) in calls {
            if project.is_empty() {
                *snapshot
                    .hosts
                    .entry(host.clone())
                    .or_default()
                    .unassigned
                    .entry(day)
                    .or_default() += count;
                continue;
            }
            let data = snapshot
                .projects
                .get_mut(&project)
                .context("会话统计缺少项目记录")?;
            *data
                .days
                .entry(day)
                .or_default()
                .calls
                .entry(host.clone())
                .or_default() += count;
        }
        let usage: SessionUsage = serde_json::from_str(row.get_ref(3)?.as_str()?)?;
        let data = snapshot.hosts.entry(host).or_default();
        data.days.insert(day);
        let counts = data.tool_calls.entry(day).or_default();
        for (tool, count) in usage.tools {
            *counts.entry(tool).or_default() += count;
        }
    }
    Ok(())
}

fn day_of(value: &Value) -> Option<NaiveDate> {
    if let Some(s) = value.as_str() {
        DateTime::parse_from_rfc3339(s)
            .or_else(|_| DateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f%z"))
            .ok()
            .map(|t| t.with_timezone(&Local).date_naive())
    } else {
        DateTime::from_timestamp_millis(value.as_i64()?)
            .map(|t| t.with_timezone(&Local).date_naive())
    }
}

struct Resolver<'a> {
    roots: &'a Roots,
    repos: &'a mut BTreeMap<String, olem_proto::RepoIdentity>,
    matches: HashMap<PathBuf, Option<String>>,
}

struct Call {
    id: Option<String>,
    path: PathBuf,
    tool: String,
}

#[derive(Default)]
struct Record {
    date: Option<NaiveDate>,
    calls: Vec<Call>,
    malformed: usize,
}

impl Record {
    fn call(&mut self, cwd: &Path, id: &Value, name: &str, args: &Value) {
        match request(cwd, name, args) {
            Ok(Some((path, tool))) => self.calls.push(Call {
                id: id.as_str().filter(|s| !s.is_empty()).map(str::to_owned),
                path,
                tool,
            }),
            Ok(None) => (),
            Err(_) => self.malformed += 1,
        }
    }
}

fn scan_file(
    reader: impl Read,
    host: Source,
    resolver: &mut Resolver<'_>,
    cleared: &[(NaiveDate, NaiveDate)],
) -> Result<FileScan> {
    let mut scan = FileScan::default();
    let mut cwd = PathBuf::new();
    let mut seen = HashSet::new();
    let mut steps = Vec::<(u64, Record)>::new();
    let mut reader = BufReader::new(reader);
    let mut line = Vec::new();
    loop {
        line.clear();
        if reader.read_until(b'\n', &mut line)? == 0 {
            break;
        }
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let Ok(event) = serde_json::from_slice::<Value>(&line) else {
            scan.status.malformed += 1;
            continue;
        };
        if let Some(dir) = host.directory(&event) {
            cwd = dir.to_owned();
        }
        let mut record = Record {
            date: host.timestamp(&event, day_of),
            ..Record::default()
        };
        if host
            .requests(&event, |id, name, args| record.call(&cwd, id, name, args))
            .is_err()
        {
            record.malformed += 1;
        }
        if host == Source::Antigravity {
            // 对话回退会重复使用步骤号。先移除旧分支，再按本地日期汇总。
            let Some(index) = event["step_index"].as_u64() else {
                scan.status.malformed += 1;
                continue;
            };
            while steps.last().is_some_and(|(previous, _)| *previous >= index) {
                steps.pop();
            }
            steps.push((index, record));
            continue;
        }
        scan.merge(record, resolver, cleared, &mut seen);
    }
    for (_, record) in steps {
        scan.merge(record, resolver, cleared, &mut seen);
    }
    Ok(scan)
}

impl FileScan {
    fn merge(
        &mut self,
        record: Record,
        resolver: &mut Resolver<'_>,
        cleared: &[(NaiveDate, NaiveDate)],
        seen: &mut HashSet<String>,
    ) {
        self.status.malformed += record.malformed;
        let Some(date) = record.date else {
            self.status.missing_timestamp += record.calls.len();
            return;
        };
        if cleared
            .iter()
            .any(|&(start, end)| start <= date && date <= end)
        {
            return;
        }
        // 没有调用的日期也要留下，用来区分零调用和没有日志。
        let day = self.days.entry(date).or_default();
        for call in record.calls {
            if let Some(id) = call.id
                && !seen.insert(id)
            {
                continue;
            }
            let project = resolver
                .matches
                .entry(call.path)
                .or_insert_with_key(|path| match_root(resolver.roots, resolver.repos, path));
            if project.is_none() {
                self.status.missing_workspace += 1;
            }
            *day.calls
                .entry(project.clone().unwrap_or_default())
                .or_default() += 1;
            *day.usage.tools.entry(call.tool).or_default() += 1;
        }
    }
}

pub(super) fn git_store(root: &Path) -> Option<olem_proto::RepoIdentity> {
    if !root.join(".git").exists() {
        return None;
    }
    let repo = olem_proto::discover_repo(root);
    (repo.is_git_repo && repo.worktree_root == root && repo.db_path().is_file()).then_some(repo)
}

fn match_root(
    roots: &Roots,
    repos: &mut BTreeMap<String, olem_proto::RepoIdentity>,
    path: &Path,
) -> Option<String> {
    if !path.is_absolute() {
        return None;
    }
    let canon = olem_proto::normalize_canon_path(path);
    if canon.components().any(|c| c == Component::ParentDir) {
        return None;
    }
    for ancestor in canon.ancestors() {
        if let Some(id) = roots.get(ancestor) {
            return Some(id.clone());
        }
        if ancestor.join(".git").exists() {
            let repo = git_store(ancestor)?;
            let id = repo.worktree_id.clone();
            repos.entry(id.clone()).or_insert(repo);
            return Some(id);
        }
    }
    None
}

fn request(cwd: &Path, name: &str, args: &Value) -> serde_json::Result<Option<(PathBuf, String)>> {
    let mut dir = cwd.to_owned();
    if let Some((tool, inner)) = olem_call(name, args) {
        let args = decode_arguments(inner)?;
        if let Some(root) = mcp_root(&args) {
            dir.push(root);
        }
        return Ok(Some((dir, tool.to_owned())));
    }
    let command = match name {
        "exec_command" => args["cmd"].as_str(),
        "Bash" | "bash" | "shell_command" => args["command"].as_str(),
        _ => None,
    };
    let Some((tool, root)) = command.and_then(cli_call) else {
        return Ok(None);
    };
    if let Some(workdir) = args["workdir"].as_str().or_else(|| args["cwd"].as_str()) {
        dir.push(workdir);
    }
    if let Some(root) = root {
        dir.push(root);
    }
    Ok(Some((dir, tool)))
}

// Stop at the child command. In particular, --root in an exec child or quoted
// verify --cmd value belongs to that command and cannot redirect attribution.
fn cli_call(command: &str) -> Option<(String, Option<String>)> {
    let command = standalone_bash_command(command)?;
    if !command.contains("olem") {
        return None;
    }
    let mut words = shlex::split(command)?.into_iter();
    let exe = words.next()?;
    if !matches!(exe.rsplit(['/', '\\']).next()?, "olem" | "olem.exe") {
        return None;
    }
    let subcommand = words.next()?;
    if !matches!(
        subcommand.as_str(),
        "explore" | "apply" | "verify" | "exec" | "exec-slice"
    ) {
        return None;
    }
    let mut root = None;
    while let Some(word) = words.next() {
        if word == "--" || !word.starts_with('-') {
            break;
        }
        if word == "--root" {
            root = Some(words.next()?);
        } else if let Some(value) = word.strip_prefix("--root=") {
            root = Some(value.to_owned());
        } else if !word.contains('=')
            && !matches!(word.as_str(), "--rules" | "--local" | "--allow-network")
        {
            if subcommand == "exec" && word != "--cwd" {
                break;
            }
            words.next()?;
        }
    }
    Some((format!("olem_{}", subcommand.replace('-', "_")), root))
}
