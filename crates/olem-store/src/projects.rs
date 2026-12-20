//! User-scoped project membership, separate from repository state. Only the desktop
//! creates the registry. Ordinary CLI and MCP users never get one implicitly.
use crate::now_unix_ms;
use anyhow::{Context, Result, ensure};
use olem_proto::{RepoIdentity, discover_repo, user_home_dir};
use rusqlite::{Connection, OpenFlags, params};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

const FILE: &str = "projects.sqlite3";

pub fn data_dir() -> Result<PathBuf> {
    if let Some(dir) = std::env::var_os("OLEM_DESKTOP_DIR").filter(|s| !s.is_empty()) {
        let path = PathBuf::from(dir);
        ensure!(path.is_absolute(), "OLEM_DESKTOP_DIR must be absolute");
        return Ok(path);
    }
    let home = user_home_dir()
        .filter(|p| p.is_absolute())
        .context("cannot determine home directory")?;
    #[cfg(windows)]
    let dir = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| home.join("AppData/Local"))
        .join("olem/desktop");
    #[cfg(target_os = "macos")]
    let dir = home.join("Library/Application Support/Olem");
    #[cfg(not(any(windows, target_os = "macos")))]
    let dir = home.join(".local/share/olem");
    Ok(dir)
}

#[derive(Clone, Debug)]
pub struct Project {
    pub worktree_id: String,
    pub repo_id: String,
    pub root: PathBuf,
    pub last_used_ms: Option<i64>,
    pub excluded: bool,
}

impl Project {
    /// Re-discover before opening a database. A different checkout may occupy a saved path.
    pub fn resolve(&self) -> Result<RepoIdentity> {
        ensure!(self.root.is_dir(), "目录不存在或无权访问");
        let repo = discover_repo(&self.root);
        ensure!(
            repo.worktree_id == self.worktree_id && repo.repo_id == self.repo_id,
            "目录对应的仓库已变化，请重新定位"
        );
        Ok(repo)
    }
}

pub struct Registry(Connection);

impl Registry {
    pub fn open(dir: &Path) -> Result<Self> {
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.recursive(true).create(dir)?;
        let db = Connection::open(dir.join(FILE))?;
        db.busy_timeout(Duration::from_secs(2))?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS projects (
                 worktree_id TEXT PRIMARY KEY NOT NULL,
                 repo_id TEXT NOT NULL,
                 root TEXT NOT NULL,
                 last_used_ms INTEGER,
                 hidden INTEGER NOT NULL DEFAULT 0
             ) WITHOUT ROWID;",
        )?;
        Ok(Self(db))
    }

    pub fn list(&self) -> Result<Vec<Project>> {
        let mut stmt = self.0.prepare(
            "SELECT worktree_id, repo_id, root, last_used_ms, hidden
             FROM projects ORDER BY hidden, last_used_ms DESC, root",
        )?;
        Ok(stmt
            .query_map([], |row| {
                Ok(Project {
                    worktree_id: row.get(0)?,
                    repo_id: row.get(1)?,
                    root: PathBuf::from(row.get::<_, String>(2)?),
                    last_used_ms: row.get(3)?,
                    excluded: row.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub fn add(&self, root: &Path) -> Result<String> {
        ensure!(root.is_dir(), "请选择存在的项目目录");
        let repo = discover_repo(root);
        ensure!(self.upsert(&repo, None)?, "此项目已排除，请先解除排除");
        Ok(repo.worktree_id)
    }

    pub fn relocate(&mut self, id: &str, root: &Path) -> Result<String> {
        ensure!(root.is_dir(), "请选择存在的项目目录");
        let repo = discover_repo(root);
        let tx = self.0.transaction()?;
        let changed = tx
            .execute(
                "UPDATE projects SET worktree_id=?2,repo_id=?3,root=?4
             WHERE worktree_id=?1 AND hidden=0",
                params![id, repo.worktree_id, repo.repo_id, root_text(&repo)?],
            )
            .context("无法重新定位，请检查目标目录是否已在清单中")?;
        ensure!(changed == 1, "项目已移除或已排除");
        tx.commit()?;
        Ok(repo.worktree_id)
    }

    pub fn remove(&self, id: &str) -> Result<()> {
        self.0.execute(
            "DELETE FROM projects WHERE worktree_id=?1 AND hidden=0",
            [id],
        )?;
        Ok(())
    }

    pub fn exclude(&self, id: &str, excluded: bool) -> Result<()> {
        let n = self.0.execute(
            "UPDATE projects SET hidden=?2 WHERE worktree_id=?1",
            params![id, excluded],
        )?;
        ensure!(n == 1, "项目已移除");
        Ok(())
    }

    fn upsert(&self, repo: &RepoIdentity, used: Option<i64>) -> Result<bool> {
        // The exclusion check and the write are one atomic SQLite statement.
        let changed = self.0.execute(
            "INSERT INTO projects(worktree_id,repo_id,root,last_used_ms) VALUES(?1,?2,?3,?4)
             ON CONFLICT(worktree_id) DO UPDATE SET repo_id=excluded.repo_id, root=excluded.root,
                 last_used_ms=CASE WHEN projects.last_used_ms IS NULL OR excluded.last_used_ms>projects.last_used_ms
                                   THEN excluded.last_used_ms ELSE projects.last_used_ms END
             WHERE projects.hidden=0",
            params![repo.worktree_id, repo.repo_id, root_text(repo)?, used],
        )?;
        Ok(changed != 0)
    }
}

fn root_text(repo: &RepoIdentity) -> Result<&str> {
    repo.worktree_root
        .to_str()
        .context("project path is not UTF-8")
}

fn record_in(db: &Path, repo: &RepoIdentity) -> Result<()> {
    // No CREATE flag, even if the registry is removed between the check and open.
    let conn = Connection::open_with_flags(
        db,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(Duration::from_millis(100))?;
    Registry(conn).upsert(repo, Some(now_unix_ms()))?;
    Ok(())
}

fn registry_file() -> Option<PathBuf> {
    let path = data_dir().ok()?.join(FILE);
    match path.try_exists() {
        Ok(true) => Some(path),
        Ok(false) => None,
        Err(error) => {
            eprintln!(
                "[olem] cannot check project registry {}: {error}",
                path.display()
            );
            None
        }
    }
}

fn try_record(path: &Path, repo: &RepoIdentity) {
    if let Err(error) = record_in(path, repo) {
        eprintln!(
            "[olem] cannot update project registry {}: {error:#}",
            path.display()
        );
    }
}

pub fn record_use(repo: &RepoIdentity) {
    if let Some(path) = registry_file() {
        try_record(&path, repo);
    }
}

/// Keep SQLite lock waits off MCP's async executor and complete before a short-lived
/// client can exit. A registry error must never change the tool's outcome.
pub async fn record_tool_use(root: &Path) {
    if let Some(path) = registry_file() {
        let root = root.to_path_buf();
        if let Err(error) =
            tokio::task::spawn_blocking(move || try_record(&path, &discover_repo(&root))).await
        {
            eprintln!("[olem] project registry worker: {error}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn registry_is_opt_in_atomic_and_respects_exclusions() -> Result<()> {
        let dir = tempdir()?;
        let root = dir.path().join("项目 A");
        fs::create_dir_all(root.join(".git/objects"))?;
        fs::create_dir_all(root.join("src"))?;
        fs::write(root.join(".git/HEAD"), "ref: refs/heads/main\n")?;
        let repo = discover_repo(&root.join("src"));
        assert_eq!(repo.worktree_id, discover_repo(&root).worktree_id);
        let data = dir.path().join("data");
        let file = data.join(FILE);
        assert!(record_in(&file, &repo).is_err());
        assert!(!data.exists());
        let registry = Registry::open(&data)?;
        let id = registry.add(&root)?;
        assert!(registry.list()?[0].last_used_ms.is_none());
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| record_in(&file, &repo).unwrap());
            }
        });
        let rows = registry.list()?;
        assert_eq!(rows.len(), 1);
        assert!(rows[0].last_used_ms.is_some());
        registry.exclude(&id, true)?;
        record_in(&file, &repo)?;
        assert!(registry.add(&root).is_err());
        assert!(registry.list()?[0].excluded);
        assert_eq!(registry.list()?[0].last_used_ms, rows[0].last_used_ms);
        registry.exclude(&id, false)?;
        registry.remove(&id)?;
        assert!(registry.list()?.is_empty());
        record_in(&file, &repo)?;
        assert_eq!(registry.list()?.len(), 1);
        assert!(root.join(".git/HEAD").exists());
        Ok(())
    }

    #[test]
    fn relocate_does_not_replace_an_excluded_project() -> Result<()> {
        let dir = tempdir()?;
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        let moved = dir.path().join("moved");
        fs::create_dir(&a)?;
        fs::create_dir(&b)?;
        let mut reg = Registry::open(&dir.path().join("data"))?;
        let id = reg.add(&a)?;
        let other = reg.add(&b)?;
        reg.exclude(&other, true)?;
        fs::rename(&a, &moved)?;
        assert!(reg.list()?[0].resolve().is_err());
        assert!(reg.relocate(&id, &b).is_err());
        reg.relocate(&id, &moved)?;
        assert_eq!(
            reg.list()?[0].resolve()?.worktree_root,
            olem_proto::normalize_canon_path(&moved)
        );
        assert!(reg.list()?[1].excluded);
        Ok(())
    }
}
