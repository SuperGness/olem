//! Shared by the short-lived hook and the MCP process, including --direct.
use anyhow::{Context, Result};
use olem_proto::{ApplyResponse, HostKind, ReadContext, RepoIdentity, TxLock, VerifyResponse};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::{ErrorKind, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_BYTES: usize = 780;
const MAX_ENTRIES: usize = 12;
const COMPACT_WINDOW: u64 = 600;
const RETENTION: Duration = Duration::from_secs(30 * 86400);
const GC_INTERVAL: Duration = Duration::from_secs(86400);

pub fn host_session_id(host: HostKind) -> Option<String> {
    let names: &[&str] = match host {
        HostKind::Pi => &["PI_SESSION_ID"],
        HostKind::Claude => &["CLAUDE_CODE_SESSION_ID", "CLAUDE_SESSION_ID"],
        HostKind::Agy => &["ANTIGRAVITY_CONVERSATION_ID"],
        HostKind::Codex => &["CODEX_THREAD_ID", "CODEX_SESSION_ID"],
        HostKind::Auto | HostKind::Dsh => &[],
        HostKind::CodeBuddy | HostKind::Kimi | HostKind::Qoder | HostKind::Custom => return None,
    };
    std::iter::once("OLEM_SESSION_ID")
        .chain(names.iter().copied())
        .find_map(|name| std::env::var(name).ok().filter(|s| !s.trim().is_empty()))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Clone, Debug)]
pub struct Session {
    path: PathBuf,
    reads: PathBuf,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum StartKind {
    Initial,
    Restore,
    Clear,
}

/// Pi must reconnect only if the notification itself failed. A busy
/// progress lock does not undo a successful branch switch.
#[derive(Debug)]
pub struct ResetFailed(PathBuf);

impl std::fmt::Display for ResetFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "publish context reset {}", self.0.display())
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct State {
    epoch: u64,
    branch: Option<String>,
    map_delivered: Option<u64>,
    pending_compact: Option<u64>,
    entries: Vec<(Option<String>, String)>,
}

impl State {
    fn digest(&self) -> String {
        self.entries
            .iter()
            .map(|(_, line)| line.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn invalidate(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
        self.map_delivered = None;
        self.pending_compact = None;
    }
}

fn lock_reset_file(file: &fs::File) -> std::io::Result<()> {
    file.lock()
}

// A context reset affects the entire conversation, including reads from
// linked worktrees. It must reach MCP even if the progress lock is busy.
fn publish_reset(path: &Path, retired: bool) -> Result<()> {
    let token = if retired {
        "retired".to_owned()
    } else {
        olem_proto::next_unique_id("")
    };
    let open = || {
        fs::File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
    };
    let mut file = match open() {
        Err(e) if e.kind() == ErrorKind::NotFound => {
            fs::create_dir_all(path.parent().unwrap()).and_then(|()| open())
        }
        result => result,
    }
    .with_context(|| ResetFailed(path.to_owned()))?;
    lock_reset_file(&file).with_context(|| ResetFailed(path.to_owned()))?;
    file.set_len(0)
        .and_then(|()| file.seek(std::io::SeekFrom::Start(0)).map(|_| ()))
        .and_then(|()| file.write_all(token.as_bytes()))
        .and_then(|()| file.flush())
        .with_context(|| ResetFailed(path.to_owned()))
}

fn read_branch(path: &Path) -> Result<Option<String>> {
    let mut file = match fs::File::options().read(true).open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("open branch {}", path.display())),
    };
    file.lock_shared()
        .with_context(|| format!("lock branch {}", path.display()))?;
    let mut token = String::new();
    file.read_to_string(&mut token)
        .with_context(|| format!("read branch {}", path.display()))?;
    Ok(Some(token))
}

fn read_reset(path: &Path) -> Result<String> {
    // Reserve a writable marker before omitting source. Hold an exclusive file lock
    // across read and lazy initialization so concurrent publish_reset cannot cause
    // empty reads or concatenated tokens.
    let open = || {
        fs::File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
    };
    let mut file = match open() {
        Err(e) if e.kind() == ErrorKind::NotFound => {
            fs::create_dir_all(path.parent().unwrap()).and_then(|()| open())
        }
        result => result,
    }
    .with_context(|| format!("open context reset {}", path.display()))?;
    lock_reset_file(&file).with_context(|| format!("lock context reset {}", path.display()))?;
    let mut token = String::new();
    file.read_to_string(&mut token)
        .with_context(|| format!("read {}", path.display()))?;
    if token.is_empty() {
        token = olem_proto::next_unique_id("");
        file.set_len(0)
            .and_then(|()| file.seek(std::io::SeekFrom::Start(0)).map(|_| ()))
            .and_then(|()| file.write_all(token.as_bytes()))
            .and_then(|()| file.flush())
            .with_context(|| format!("initialize {}", path.display()))?;
    }
    Ok(token)
}

fn anonymous_path(repo: &RepoIdentity, host: &str) -> PathBuf {
    repo.olem_data_dir()
        .join("sessions")
        .join(format!("{host}.reads"))
}

/// Anonymous connections share only reset notifications, never source ranges or progress.
pub fn reset_anonymous(repo: &RepoIdentity, host: &str) -> Result<()> {
    publish_reset(&anonymous_path(repo, host), false)
}

/// Translate changes of thread, context window or on-disk reset token into
/// one monotonic sequence for this MCP connection. A removed token (GC) is
/// also a change. The engine can still reject out-of-order requests and acks.
#[derive(Default)]
pub(crate) struct ReadTracker {
    epoch: u64,
    owner: Option<String>,
    window: Option<String>,
    retired: bool,
    resets: HashMap<PathBuf, String>,
}

pub(crate) struct ToolContext {
    pub reads: ReadContext,
    pub progress: Option<ProgressTarget>,
}

pub(crate) struct ProgressTarget {
    session: Session,
    epoch: u64,
    reset: String,
}

impl ToolContext {
    pub fn reads_only(reads: ReadContext) -> Self {
        Self {
            reads,
            progress: None,
        }
    }
}

impl ReadTracker {
    pub(crate) fn forget_reads(&mut self) {
        self.resets.clear();
        self.epoch += 1;
    }

    pub(crate) fn observe(
        &mut self,
        repo: &RepoIdentity,
        host: HostKind,
        mut owner: Option<String>,
        window: Option<String>,
        want_progress: bool,
    ) -> Result<ToolContext> {
        let session = owner
            .as_deref()
            .filter(|_| !self.retired)
            .map(|id| Session::new(repo, host.as_str(), id));
        let (session, token) = match session {
            Some(s) => match read_reset(&s.reads)? {
                token if token.starts_with("retired") => {
                    self.retired = true;
                    (None, read_reset(&anonymous_path(repo, host.as_str()))?)
                }
                token => (Some(s), token),
            },
            None => (None, read_reset(&anonymous_path(repo, host.as_str()))?),
        };
        if self.retired {
            owner = None;
        }
        let path = repo.olem_data_dir();
        if self.owner != owner
            || self.window != window
            || (self.resets.len() >= 64 && !self.resets.contains_key(&path))
        {
            self.owner = owner;
            self.window = window;
            self.forget_reads();
        }
        if self.resets.get(&path).is_some_and(|prev| prev != &token) {
            self.epoch += 1;
        }
        let progress = if want_progress && let Some(session) = session {
            Some(ProgressTarget {
                epoch: session.epoch()?,
                session,
                reset: token.clone(),
            })
        } else {
            None
        };
        self.resets.insert(path, token);
        Ok(ToolContext {
            reads: ReadContext::Bound(self.epoch),
            progress,
        })
    }
}

impl Session {
    pub fn new(repo: &RepoIdentity, host: &str, id: &str) -> Self {
        // Host IDs may be opaque paths. Use a fixed-size key for direct lookup on all filesystems.
        let key = blake3::hash(id.as_bytes()).to_hex();
        let name = format!("{}-{host}-{key}.json", repo.worktree_id);
        let dir = repo.olem_data_dir().join("sessions");
        Self {
            path: dir.join(name),
            reads: dir.join(format!("{host}-{key}.reads")),
        }
    }

    fn load(&self) -> Result<State> {
        let mut state: State = match fs::read(&self.path) {
            Ok(raw) => match serde_json::from_slice(&raw) {
                Ok(state) => Ok(state),
                Err(err) => {
                    eprintln!(
                        "[olem] resetting invalid session file {}: {err}",
                        self.path.display()
                    );
                    Ok(State::default())
                }
            },
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(State::default()),
            Err(e) => Err(e).with_context(|| format!("read {}", self.path.display())),
        }?;
        // A branch switch must discard the previous digest even when its
        // progress update timed out. Apply it on the next successful access.
        let branch = self.reads.with_extension("branch");
        match read_branch(&branch)? {
            Some(token) if state.branch.as_deref().unwrap_or("") != token => {
                state.invalidate();
                state.entries.clear();
                state.branch = Some(token);
            }
            Some(_) => {}
            None => state.branch = None,
        }
        Ok(state)
    }

    fn update<T>(&self, change: impl FnOnce(&mut State) -> T) -> Result<T> {
        // No lock on the read path. Only metadata changes need serialization with GC.
        let _lock = TxLock::acquire(
            self.path.with_file_name("write.lock"),
            Duration::from_millis(150),
        )?;
        let mut state = self.load()?;
        let result = change(&mut state);
        if !state.entries.is_empty() && state.branch.is_none() {
            // Reserve the initial branch marker alongside the first digest.
            // Do not truncate a concurrent switch to a different branch.
            let branch = self.reads.with_extension("branch");
            fs::File::options()
                .append(true)
                .create(true)
                .open(&branch)
                .with_context(|| format!("reserve {}", branch.display()))?;
            state.branch = Some(String::new());
        }
        let tmp = self.path.with_extension("tmp");
        let raw = serde_json::to_vec(&state)?;
        fs::File::create(&tmp)
            .and_then(|mut file| {
                file.write_all(&raw)?;
                file.sync_data()
            })
            .with_context(|| format!("stage {}", tmp.display()))?;
        olem_proto::rename_with_windows_retry(&tmp, &self.path)
            .with_context(|| format!("publish {}", self.path.display()))?;
        Ok(result)
    }

    pub fn epoch(&self) -> Result<u64> {
        Ok(self.load()?.epoch)
    }

    /// Claude keeps the original MCP child across /clear. Never append
    /// progress from the new conversation to the old session.
    pub fn retire(&self) -> Result<()> {
        publish_reset(&self.reads, true)
    }

    pub(crate) fn delivered_since(&self, since: u64) -> Result<bool> {
        Ok(self
            .load()?
            .map_delivered
            .is_some_and(|ts| ts.saturating_add(30) >= since))
    }

    pub fn start(&self, kind: StartKind) -> Result<String> {
        match kind {
            StartKind::Initial => {}
            StartKind::Clear => self.begin_branch()?,
            StartKind::Restore => publish_reset(&self.reads, false)?,
        }
        self.update(|s| {
            if kind == StartKind::Restore {
                s.invalidate();
            }
            s.pending_compact = None;
            s.map_delivered = Some(now());
            if kind == StartKind::Restore {
                s.digest()
            } else {
                String::new()
            }
        })
    }

    fn begin_branch(&self) -> Result<()> {
        let branch = publish_reset(&self.reads.with_extension("branch"), false);
        publish_reset(&self.reads, false)?;
        branch
    }

    pub fn switch_branch(&self) -> Result<()> {
        self.begin_branch()?;
        self.update(|_| ())
    }

    pub fn before_compact(&self, wait_for_next_prompt: bool) -> Result<()> {
        publish_reset(&self.reads, false)?;
        self.update(|s| {
            s.invalidate();
            s.pending_compact = wait_for_next_prompt.then(now);
        })
    }

    pub fn take_pending(&self) -> Result<String> {
        if self.load()?.pending_compact.is_none() {
            return Ok(String::new());
        }
        self.update(|s| {
            if s.pending_compact
                .take()
                .is_some_and(|ts| now().saturating_sub(ts) <= COMPACT_WINDOW)
            {
                s.digest()
            } else {
                String::new()
            }
        })
    }

    pub fn record(&self, epoch: u64, op: Option<String>, line: &str) -> Result<()> {
        let mut line = olem_firewall::redact_secrets(line)
            .0
            .replace(['\n', '\r'], " ");
        line.truncate(line.floor_char_boundary(MAX_BYTES));
        self.update(|s| {
            if s.epoch != epoch {
                return;
            }
            if op.is_some() {
                s.entries.retain(|(id, _)| id != &op);
            }
            s.entries.push((op, line));
            while s.entries.len() > MAX_ENTRIES || s.digest().len() > MAX_BYTES {
                s.entries.remove(0);
            }
        })
    }
}

impl ProgressTarget {
    async fn save(self, op: Option<String>, note: String) -> Result<()> {
        tokio::task::spawn_blocking(move || {
            // The hook can invalidate reads even when updating the worktree
            // progress file failed or the reset came from another worktree.
            if read_reset(&self.session.reads)? != self.reset {
                return Ok(());
            }
            self.session.record(self.epoch, op, &note)
        })
        .await?
    }

    pub(crate) async fn record_apply(self, resp: &ApplyResponse) -> Result<()> {
        let files = resp
            .files
            .iter()
            .take(8)
            .map(|file| {
                if file.changed_ranges.is_empty() {
                    file.path.clone()
                } else {
                    format!("{}({})", file.path, file.changed_ranges.join(","))
                }
            })
            .collect::<Vec<_>>();
        let mut note = format!(
            "apply status={:?} verify={:?} files=[{}]",
            resp.edit_status,
            resp.verify_status,
            files.join(", ")
        );
        if !resp.failed_files.is_empty() {
            let failed = resp
                .failed_files
                .iter()
                .take(4)
                .map(|f| f.path.as_str())
                .collect::<Vec<_>>();
            note.push_str(&format!(" failed=[{}]", failed.join(", ")));
        }
        self.save(resp.op_id.clone(), note).await
    }

    pub(crate) async fn record_verify(self, resp: &VerifyResponse) -> Result<()> {
        self.save(
            None,
            format!(
                "verify scope={:?} passed={} tests={:?} snapshot={}",
                resp.scope, resp.passed, resp.executed_test_count, resp.input_snapshot_id
            ),
        )
        .await
    }
}

pub fn gc(repo: &RepoIdentity) -> Result<usize> {
    let dir = repo.olem_data_dir().join("sessions");
    collect(&dir, false).with_context(|| format!("clean sessions in {}", dir.display()))
}

pub(crate) fn gc_if_due(repo: &RepoIdentity) {
    let dir = repo.olem_data_dir().join("sessions");
    if let Err(err) = collect(&dir, true) {
        eprintln!("[olem] cannot clean sessions in {}: {err:#}", dir.display());
    }
}

fn collect(dir: &Path, automatic: bool) -> Result<usize> {
    if !dir.try_exists()? {
        return Ok(0);
    }
    let last_gc = dir.join("last_gc");
    if automatic
        && last_gc.try_exists()?
        && fs::metadata(&last_gc)?
            .modified()?
            .elapsed()
            .is_ok_and(|age| age < GC_INTERVAL)
    {
        return Ok(0);
    }
    let timeout = if automatic {
        Duration::ZERO
    } else {
        Duration::from_secs(2)
    };
    let _lock = TxLock::acquire(dir.join("write.lock"), timeout)?;
    let mut removed = 0;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if matches!(
            path.extension().and_then(|v| v.to_str()),
            Some("json" | "tmp" | "reads" | "branch")
        ) && entry
            .metadata()?
            .modified()?
            .elapsed()
            .is_ok_and(|age| age > RETENTION)
        {
            fs::remove_file(&path).with_context(|| format!("remove {}", path.display()))?;
            removed += 1;
        }
    }
    if automatic {
        fs::write(last_gc, [])?;
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "current_thread")]
    async fn waiting_for_the_progress_lock_leaves_the_runtime_free_to_release_it() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join(".git")).unwrap();
        let repo = olem_proto::discover_repo_fast(dir.path());
        let session = Session::new(&repo, "codex", "A");
        let progress = ReadTracker::default()
            .observe(&repo, HostKind::Codex, Some("A".into()), None, true)
            .unwrap()
            .progress
            .unwrap();
        let lock =
            TxLock::acquire(session.path.with_file_name("write.lock"), Duration::ZERO).unwrap();
        let (saved, ()) = tokio::join!(
            biased;
            progress.save(None, "completed".into()),
            async { drop(lock) }
        );
        saved.unwrap();
        assert_eq!(session.start(StartKind::Restore).unwrap(), "completed");
    }

    #[tokio::test]
    async fn a_busy_progress_lock_cannot_restore_previous_branch_edits() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join(".git")).unwrap();
        let repo = olem_proto::discover_repo_fast(dir.path());
        let session = Session::new(&repo, "pi", "A");
        session.record(0, None, "old branch").unwrap();
        let mut tracker = ReadTracker::default();
        let old = tracker
            .observe(&repo, HostKind::Pi, Some("A".into()), None, true)
            .unwrap();
        let lock =
            TxLock::acquire(session.path.with_file_name("write.lock"), Duration::ZERO).unwrap();
        let err = session.start(StartKind::Clear).unwrap_err();
        assert!(!err.is::<ResetFailed>());
        assert!(
            err.to_string()
                .contains("timed out acquiring transaction lock"),
            "{err:#}"
        );
        drop(lock);
        old.progress
            .unwrap()
            .save(None, "late edit".into())
            .await
            .unwrap();
        assert_eq!(session.start(StartKind::Restore).unwrap(), "");
        let fresh = tracker
            .observe(&repo, HostKind::Pi, Some("A".into()), None, true)
            .unwrap();
        assert_ne!(old.reads, fresh.reads);
        fresh
            .progress
            .unwrap()
            .save(None, "new edit".into())
            .await
            .unwrap();
        assert_eq!(session.start(StartKind::Restore).unwrap(), "new edit");
    }

    #[cfg(unix)]
    #[test]
    fn branch_reset_does_not_need_to_create_a_new_progress_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join(".git")).unwrap();
        let repo = olem_proto::discover_repo_fast(dir.path());
        let session = Session::new(&repo, "pi", "A");
        session.record(0, None, "old branch").unwrap();
        let sessions = session.path.parent().unwrap();
        let original = fs::metadata(sessions).unwrap().permissions();
        fs::set_permissions(sessions, fs::Permissions::from_mode(0o555)).unwrap();
        let result = session.start(StartKind::Clear);
        fs::set_permissions(sessions, original).unwrap();
        if let Ok(digest) = result {
            assert!(digest.is_empty());
        }
        assert_eq!(session.start(StartKind::Restore).unwrap(), "");
    }

    #[test]
    fn missing_fields_keep_existing_progress_and_corrupt_state_is_replaced() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join(".git")).unwrap();
        let repo = olem_proto::discover_repo_fast(dir.path());
        let session = Session::new(&repo, "codex", "A");
        fs::create_dir_all(session.path.parent().unwrap()).unwrap();
        fs::write(&session.path, r#"{"entries":[[null,"kept"]]}"#).unwrap();
        assert_eq!(session.start(StartKind::Restore).unwrap(), "kept");
        fs::write(&session.path, b"{").unwrap();
        session.before_compact(false).unwrap();
        let repaired: State = serde_json::from_slice(&fs::read(&session.path).unwrap()).unwrap();
        assert!(repaired.entries.is_empty());
        assert_eq!(repaired.epoch, 1);
    }

    #[test]
    fn interrupted_reset_is_recreated_and_invalidates_active_reads() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join(".git")).unwrap();
        let repo = olem_proto::discover_repo_fast(dir.path());
        let mut tracker = ReadTracker::default();
        let mut observe = || {
            tracker
                .observe(&repo, HostKind::Agy, None, None, false)
                .unwrap()
                .reads
        };
        let before = observe();
        assert_eq!(before, observe());
        let path = anonymous_path(&repo, "agy");
        fs::write(&path, []).unwrap();
        let after = observe();
        assert_ne!(before, after);
        assert_eq!(after, observe());
        assert!(fs::metadata(path).unwrap().len() > 0);
    }

    #[test]
    fn cleanup_is_rate_limited_and_manual_gc_still_runs() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join(".git")).unwrap();
        let repo = olem_proto::discover_repo_fast(dir.path());
        let session = Session::new(&repo, "pi", "A");
        session.start(StartKind::Restore).unwrap();
        let expire = |path: &Path| {
            fs::File::options()
                .write(true)
                .open(path)
                .unwrap()
                .set_modified(SystemTime::now() - RETENTION - Duration::from_secs(60))
                .unwrap()
        };
        expire(&session.reads);
        gc_if_due(&repo);
        assert!(!session.reads.exists());
        assert!(session.path.exists());
        expire(&session.path);
        gc_if_due(&repo);
        assert!(session.path.exists());
        assert_eq!(gc(&repo).unwrap(), 1);
        assert!(!session.path.exists());
    }

    #[test]
    fn worktrees_share_the_store_but_not_progress_or_map_delivery() {
        let dir = tempfile::tempdir().unwrap();
        let main = dir.path().join("main");
        let linked = dir.path().join("linked");
        fs::create_dir_all(main.join(".git/worktrees/linked")).unwrap();
        fs::create_dir_all(&linked).unwrap();
        fs::write(
            linked.join(".git"),
            "gitdir: ../main/.git/worktrees/linked\n",
        )
        .unwrap();
        fs::write(main.join(".git/worktrees/linked/commondir"), "../..\n").unwrap();
        let first = olem_proto::discover_repo_fast(&main);
        let second = olem_proto::discover_repo_fast(&linked);
        assert_eq!(first.olem_data_dir(), second.olem_data_dir());
        let a = Session::new(&first, "pi", "same");
        let b = Session::new(&second, "pi", "same");
        a.start(StartKind::Initial).unwrap();
        a.record(0, None, "main only").unwrap();
        assert!(a.delivered_since(now()).unwrap());
        assert!(!b.delivered_since(now()).unwrap());
        assert_eq!(b.start(StartKind::Restore).unwrap(), "");
        assert_eq!(a.epoch().unwrap(), 0);
        assert_eq!(a.start(StartKind::Restore).unwrap(), "main only");
        b.switch_branch().unwrap();
        assert_eq!(a.start(StartKind::Restore).unwrap(), "");
    }

    #[test]
    fn bounded_progress_and_gc_preserve_active_sessions() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join(".git")).unwrap();
        let repo = olem_proto::discover_repo_fast(dir.path());
        let a = Session::new(&repo, "pi", "active");
        for i in 0..15 {
            a.record(0, None, &format!("edit {i}")).unwrap();
        }
        assert_eq!(a.load().unwrap().entries.len(), MAX_ENTRIES);
        a.record(0, None, &"文件".repeat(200)).unwrap();
        let digest = a.load().unwrap().digest();
        assert!(digest.len() <= MAX_BYTES && digest.ends_with("文件"));
        let b = Session::new(&repo, "pi", "expired");
        b.start(StartKind::Initial).unwrap();
        fs::File::options()
            .write(true)
            .open(&b.path)
            .unwrap()
            .set_modified(SystemTime::now() - RETENTION - Duration::from_secs(60))
            .unwrap();
        assert_eq!(gc(&repo).unwrap(), 1);
        assert!(!b.path.exists());
        assert_eq!(a.load().unwrap().digest(), digest);
    }

    #[test]
    fn one_owner_consumes_pending_and_late_results_do_not_cross_branches() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join(".git")).unwrap();
        let repo = olem_proto::discover_repo_fast(dir.path());
        let a = Session::new(&repo, "pi", "A");
        let b = Session::new(&repo, "pi", "B");
        let c = Session::new(&repo, "codex", "A");
        a.record(0, Some("op".into()), "initial").unwrap();
        a.record(0, Some("op".into()), "final").unwrap();
        b.record(0, None, "foreign").unwrap();
        a.before_compact(true).unwrap();
        assert_eq!(b.take_pending().unwrap(), "");
        assert_eq!(c.start(StartKind::Restore).unwrap(), "");
        assert_eq!(a.take_pending().unwrap(), "final");
        assert_eq!(a.take_pending().unwrap(), "");
        let old = a.epoch().unwrap();
        a.switch_branch().unwrap();
        a.record(old, None, "late").unwrap();
        assert_eq!(a.start(StartKind::Restore).unwrap(), "");
        assert_eq!(b.start(StartKind::Restore).unwrap(), "foreign");
    }

    #[test]
    fn session_reset_concurrent_publish_retire_never_loses_retired_state() {
        let tmp = tempfile::tempdir().unwrap();
        let path = std::sync::Arc::new(tmp.path().join("marker"));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let p = std::sync::Arc::clone(&path);
            handles.push(std::thread::spawn(move || {
                for _ in 0..50 {
                    let tok = read_reset(&p).unwrap();
                    assert!(
                        tok == "retired" || (tok.len() == 24 && tok.bytes().all(|b| b.is_ascii_hexdigit())),
                        "corrupted reset token: {tok:?}"
                    );
                }
            }));
        }
        for _ in 0..20 {
            publish_reset(&path, false).unwrap();
        }
        publish_reset(&path, true).unwrap();
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(read_reset(&path).unwrap(), "retired");
    }
}
