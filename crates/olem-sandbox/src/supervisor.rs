use anyhow::{Context, Result};
#[cfg(target_os = "macos")]
use olem_proto::seatbelt::{
    append_ancestor_metadata_allows, append_home_rules, append_read_write_allows,
    collect_macos_home_variants, escape_sbpl_string, path_raw_and_canon,
};
use olem_proto::{CodeModeRequest, CodeModeResponse, CodeModeStatus};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::process::{Child, Command};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;

use crate::worker::{
    DEFAULT_MAX_OUTPUT_BYTES, MAX_ERROR_BYTES, MAX_OUTPUT_BYTES, WorkerEnvelope, encode_envelope,
    failure_response, limit_response, resolve_timeout_ms, validate_request,
};

const MAX_CONCURRENT_WORKERS: usize = 4;
// Only Code Mode consumes these permits. SDK Explore/Impact requests never wait on them.
// Fail-fast admission bounds both active workers and queued request memory.
static WORKER_SLOTS: Semaphore = Semaphore::const_new(MAX_CONCURRENT_WORKERS);
const RSS_BACKSTOP_BYTES: u64 = 256 * 1024 * 1024;
// Worst-case JSON escaping of the bounded output, errors and SDK diagnostics.
const MAX_STDOUT_BYTES: usize = 6
    * (MAX_OUTPUT_BYTES
        + MAX_ERROR_BYTES
        + crate::worker::MAX_WARNINGS * crate::worker::MAX_WARNING_BYTES)
    + 2048
    + olem_proto::REVISION_FRAME_BYTES;
const MAX_STDERR_BYTES: usize = 8 * 1024;

#[derive(Clone, Copy)]
struct Deadlines {
    coop: Instant,
    kill: Instant,
    reap: Instant,
}

impl Deadlines {
    fn new(started: Instant, coop_ms: u64, kill_ms: u64) -> Self {
        let kill = started + Duration::from_millis(kill_ms);
        Self {
            coop: started + Duration::from_millis(coop_ms),
            kill,
            // Fixed absolute cleanup allowance (40ms on Unix keeps 650ms hard-kill tests < 700ms;
            // 200ms on Windows accommodates Job Object termination + handle reaping).
            reap: kill + Duration::from_millis(if cfg!(windows) { 200 } else { 40 }),
        }
    }
}

#[derive(Debug)]
struct Capture {
    bytes: Vec<u8>,
    overflow: bool,
}

async fn capture_bounded(
    mut reader: impl AsyncRead + Unpin,
    limit: usize,
) -> std::io::Result<Capture> {
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let remaining = limit - bytes.len();
        let read_len = chunk.len().min(remaining.saturating_add(1));
        let n = reader.read(&mut chunk[..read_len]).await?;
        let keep = n.min(remaining);
        bytes.extend_from_slice(&chunk[..keep]);
        if n == 0 || n > remaining {
            // Closing the pipe on overflow prevents an unbounded drain task as well.
            return Ok(Capture {
                bytes,
                overflow: n > remaining,
            });
        }
    }
}

struct CaptureTask(Option<JoinHandle<std::io::Result<Capture>>>);
impl CaptureTask {
    fn spawn(reader: impl AsyncRead + Unpin + Send + 'static, limit: usize) -> Self {
        Self(Some(tokio::spawn(capture_bounded(reader, limit))))
    }

    async fn finish(&mut self, deadline: Instant) -> Result<Capture> {
        let task = self.0.as_mut().context("worker reader already joined")?;
        match tokio::time::timeout_at(deadline.into(), task).await {
            Ok(result) => {
                self.0.take();
                Ok(result.context("worker reader task failed")??)
            }
            Err(_) => {
                self.abort_and_join().await;
                anyhow::bail!("worker pipe remained open at absolute deadline")
            }
        }
    }

    async fn abort_and_join(&mut self) {
        if let Some(task) = self.0.as_mut() {
            task.abort();
            let _ = task.await;
            // Keep ownership until the await completes: an outer deadline may cancel
            // finish() while it is joining, and the cleanup path must still join it.
            self.0.take();
        }
    }
}
impl Drop for CaptureTask {
    fn drop(&mut self) {
        // Also cover caller cancellation. Normal timeout paths explicitly await abort.
        if let Some(task) = &self.0 {
            task.abort();
        }
    }
}

struct KillTreeOnDrop(Option<olem_proto::ProcessTreeGuard>);
impl KillTreeOnDrop {
    fn kill(&mut self) {
        if let Some(guard) = self.0.take() {
            guard.kill_tree();
        }
    }
}
impl Drop for KillTreeOnDrop {
    fn drop(&mut self) {
        self.kill();
    }
}

async fn transfer_and_wait(
    child: &mut Child,
    mut stdin: impl AsyncWrite + Unpin,
    payload: &[u8],
    coop: Instant,
    stdin_flushed: &AtomicBool,
) -> std::io::Result<std::process::ExitStatus> {
    let first_stage = tokio::time::timeout_at(coop.into(), async {
        match stdin.write_all(payload).await {
            Ok(()) => match stdin.flush().await {
                Ok(()) => {
                    stdin_flushed.store(true, Ordering::Release);
                }
                Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => {}
                Err(err) => return Err(err),
            },
            // If the worker exited early before consuming stdin, preserve its exit status and
            // captured stderr instead of masking them behind a bare `Broken pipe` error.
            Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => {}
            Err(err) => return Err(err),
        }
        child.wait().await
    })
    .await;
    // Includes a blocked/partial stdin write: EOF is still sent at the same absolute cooperative deadline.
    drop(stdin);
    match first_stage {
        Ok(result) => result,
        Err(_) => child.wait().await,
    }
}

/// Best-effort resident-memory sampling, not an OS hard RSS limit. Unix JobQuotaLimits
/// are intentionally NOT relied on. No cgroups, task_for_pid rights or sandbox widening.
fn worker_rss(pid: u32) -> Option<u64> {
    olem_proto::process_rss_bytes(pid)
}

async fn rss_exceeded(pid: Option<u32>, peak_rss: Arc<AtomicU64>) -> u64 {
    let mut interval = tokio::time::interval(Duration::from_millis(10));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        if let Some(rss) = pid.and_then(worker_rss) {
            peak_rss.fetch_max(rss, Ordering::Relaxed);
            if rss > RSS_BACKSTOP_BYTES {
                return rss;
            }
        }
    }
}

static EXE_IS_WORKER_HOST: AtomicBool = AtomicBool::new(false);
static WARMUP_STARTED: AtomicBool = AtomicBool::new(false);

/// Declares that this process's executable handles `__code-mode-worker`, so code mode can
/// re-spawn it even when the binary is not named `olem`.
pub fn mark_current_exe_as_worker_host() {
    EXE_IS_WORKER_HOST.store(true, Ordering::Relaxed);
}

fn worker_warmup_delay() -> Duration {
    if let Ok(raw) = std::env::var("OLEM_WORKER_WARMUP_DELAY_MS")
        && let Ok(ms) = raw.trim().parse::<u64>()
    {
        return Duration::from_millis(ms);
    }
    if cfg!(test) {
        Duration::ZERO
    } else {
        Duration::from_millis(1_500)
    }
}

/// Best-effort one-shot background warmup of `olem __code-mode-worker --warmup` so OS loader
/// pages and Windows Defender/SmartScreen scans finish before the first `olem_code_mode` request,
/// without consuming `WORKER_SLOTS` or touching workspace files.
pub fn spawn_worker_warmup_background() {
    if std::env::var("OLEM_DISABLE_WORKER_WARMUP").ok().as_deref() == Some("1") {
        return;
    }
    if WARMUP_STARTED
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let Ok(olem_bin) = resolve_olem_worker_bin() else {
        return;
    };
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let delay = worker_warmup_delay();
    handle.spawn(async move {
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        let mut cmd = Command::new(&olem_bin);
        cmd.arg("__code-mode-worker")
            .arg("--warmup")
            .env_remove("SSH_AUTH_SOCK")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        olem_proto::configure_no_window_tokio(&mut cmd, true);
        let Ok(mut child) = cmd.spawn() else {
            return;
        };
        if tokio::time::timeout(Duration::from_secs(10), child.wait())
            .await
            .is_err()
        {
            let _ = child.start_kill();
            let _ = tokio::time::timeout(Duration::from_millis(500), child.wait()).await;
        }
    });
}

fn pick_worker_bin(
    env_override: Option<PathBuf>,
    exe: &Path,
    exe_is_worker_host: bool,
) -> Option<PathBuf> {
    if let Some(p) = env_override
        && p.is_file()
    {
        return Some(p);
    }
    if exe_is_worker_host {
        return Some(exe.to_path_buf());
    }
    let exe_name = exe.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if exe_name == "olem" || exe_name.eq_ignore_ascii_case("olem.exe") {
        return Some(exe.to_path_buf());
    }
    // Inside `cargo test`, `current_exe()` is `target/{debug,release}/deps/<test-bin>`.
    // Look for the compiled sibling `target/{debug,release}/olem`!
    let sibling = format!("olem{}", std::env::consts::EXE_SUFFIX);
    let parent = exe.parent()?;
    let cand_same = parent.join(&sibling);
    if cand_same.is_file() {
        return Some(cand_same);
    }
    let cand_up = parent.parent()?.join(&sibling);
    cand_up.is_file().then_some(cand_up)
}

fn resolve_olem_worker_bin() -> Result<PathBuf> {
    let exe = std::env::current_exe().context("cannot determine current_exe")?;
    let env_override = std::env::var_os("OLEM_WORKER_BIN").map(PathBuf::from);
    pick_worker_bin(env_override, &exe, EXE_IS_WORKER_HOST.load(Ordering::Relaxed)).with_context(|| {
        let dir = exe.parent().unwrap_or(&exe).display();
        format!(
            "could not locate `olem` worker binary (current_exe={}; searched OLEM_WORKER_BIN, the executable itself, `olem` in {dir} and its parent); set OLEM_WORKER_BIN or run `cargo build -p olem-cli`",
            exe.display()
        )
    })
}

#[cfg(target_os = "macos")]
fn build_worker_seatbelt_profile(
    worktree_root: &Path,
    daemon_socket: Option<&Path>,
    db_path: Option<&Path>,
) -> String {
    let mut clauses = String::from(
        "(version 1) (allow default) \
         (deny network*) \
         (deny file-write*) \
         (allow file-write* (literal \"/dev/null\") (literal \"/dev/dtracehelper\")) ",
    );

    let repo_id = olem_proto::discover_repo(worktree_root);
    let homes = collect_macos_home_variants(None);
    let cur_exe = std::env::current_exe().ok();
    for hp in &homes {
        append_home_rules(&mut clauses, hp, &[worktree_root], cur_exe.as_deref());
        if let Some(sock) = daemon_socket {
            append_ancestor_metadata_allows(&mut clauses, sock, hp);
        }
    }

    if let Some(sock) = daemon_socket {
        for path in path_raw_and_canon(sock) {
            let s = escape_sbpl_string(&path);
            clauses.push_str(&format!(
                "(allow network-outbound (remote unix-socket (path-literal \"{s}\"))) "
            ));
        }
    } else {
        // Standalone SQLite WAL queries need access to the shared memory file beside the db.
        let dir = db_path
            .and_then(Path::parent)
            .map(Path::to_owned)
            .or_else(|| repo_id.db_path().parent().map(Path::to_owned));
        if let Some(dir) = dir {
            for hp in &homes {
                append_ancestor_metadata_allows(&mut clauses, &dir, hp);
            }
            append_read_write_allows(&mut clauses, &dir);
        }
    }

    if repo_id.is_git_repo {
        for git_p in [&repo_id.git_dir, &repo_id.common_dir] {
            for hp in &homes {
                append_ancestor_metadata_allows(&mut clauses, git_p, hp);
            }
            let gs = escape_sbpl_string(git_p);
            clauses.push_str(&format!("(allow file-read* (subpath \"{gs}\")) "));
        }
    }

    for path in path_raw_and_canon(worktree_root) {
        let s = escape_sbpl_string(&path);
        clauses.push_str(&format!("(allow file-read* (subpath \"{s}\")) "));
    }
    clauses
}

#[cfg(target_os = "linux")]
fn configure_linux_worker(
    cmd: &mut Command,
    root: &Path,
    executable: &Path,
    db_path: Option<&Path>,
    standalone: bool,
    kill_ms: u64,
) -> Result<()> {
    use olem_proto::landlock::{READ_EXEC, READ_WRITE, Ruleset, SYSTEM_DIRS, abi_version};

    // Scale total process CPU budget from the caller's kill timeout (accounting for multi-thread
    // Rayon search CPU sum) rather than hardcoding 5s, matching Windows Job Object scaling.
    let cpu_secs = kill_ms.div_ceil(1000).saturating_mul(4).clamp(10, 120);
    // SAFETY: only rlimit syscalls run in the child. Keep stricter inherited limits.
    unsafe {
        cmd.pre_exec(move || {
            for (resource, cap) in [
                (libc::RLIMIT_CPU, cpu_secs),
                (libc::RLIMIT_CORE, 0),
                (libc::RLIMIT_NOFILE, 256),
            ] {
                let mut limit = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if libc::getrlimit(resource, &mut limit) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                limit.rlim_cur = limit.rlim_cur.min(cap);
                let max_cap = if resource == libc::RLIMIT_CPU {
                    cap.saturating_add(1)
                } else {
                    cap
                };
                limit.rlim_max = limit.rlim_max.min(max_cap);
                if libc::setrlimit(resource, &limit) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let abi = abi_version();
    if abi < 1 {
        olem_proto::log_daemon_event(
            "warn",
            "worker_landlock_unavailable",
            &std::io::Error::last_os_error().to_string(),
        );
        return Ok(());
    }
    let repo = olem_proto::discover_repo(root);
    let rules = Ruleset::new(abi, true)?;
    for dir in SYSTEM_DIRS {
        rules.allow(Path::new(dir), READ_EXEC)?;
    }
    rules.allow(Path::new("/dev"), READ_WRITE)?;
    rules.allow(root, READ_EXEC)?;
    if let Some(bin_dir) = executable.parent() {
        rules.allow(bin_dir, READ_EXEC)?;
    }
    let default_db_path = standalone.then(|| repo.db_path());
    if let Some(db_dir) = db_path
        .or(default_db_path.as_deref())
        .and_then(Path::parent)
    {
        rules.allow(db_dir, READ_WRITE)?;
    }
    if repo.is_git_repo {
        rules.allow(&repo.git_dir, READ_EXEC)?;
        rules.allow(&repo.common_dir, READ_EXEC)?;
    }
    rules.attach(cmd);
    Ok(())
}

#[cfg(target_os = "macos")]
pub(crate) fn apply_macos_worker_seatbelt(
    worktree_root: &Path,
    daemon_socket: Option<&Path>,
    db_path: Option<&Path>,
) -> Result<()> {
    use std::ffi::{CStr, CString};

    unsafe extern "C" {
        fn sandbox_init(
            profile: *const libc::c_char,
            flags: u64,
            errorbuf: *mut *mut libc::c_char,
        ) -> libc::c_int;
        fn sandbox_free_error(errorbuf: *mut libc::c_char);
    }

    let profile = CString::new(build_worker_seatbelt_profile(
        worktree_root,
        daemon_socket,
        db_path,
    ))?;
    // SAFETY: sandbox_init borrows profile for this call and owns any returned
    // diagnostic until we copy it and release it with sandbox_free_error.
    unsafe {
        let mut errbuf = std::ptr::null_mut();
        if sandbox_init(profile.as_ptr(), 0, &mut errbuf) != 0 {
            if errbuf.is_null() {
                return Err(std::io::Error::last_os_error().into());
            }
            let message = CStr::from_ptr(errbuf).to_string_lossy().into_owned();
            sandbox_free_error(errbuf);
            anyhow::bail!("sandbox_init: {message}");
        }
    }
    Ok(())
}

/// Spawns a fresh worker/runtime after bounded, fail-fast admission. Absolute deadlines
/// start at entry and cover preparation, transfer, native work, JS, serialization and pipes:
/// `coop_timeout_ms` (default 5s) closes stdin for cooperative interrupt, `kill_timeout_ms`
/// (default +500ms) kills the process tree, plus a bounded reap allowance.
pub async fn run_code_mode(
    worktree_root: &Path,
    daemon_socket: Option<&Path>,
    db_path: Option<&Path>,
    req: CodeModeRequest,
) -> Result<CodeModeResponse> {
    let started = Instant::now();
    let started_at_epoch_ms = olem_proto::now_epoch_ms();
    if let Err(error) = validate_request(&req) {
        return Ok(failure_response(
            started,
            CodeModeStatus::RuntimeError,
            &error.to_string(),
        ));
    }
    let _permit = match WORKER_SLOTS.try_acquire() {
        Ok(permit) => permit,
        Err(_) => {
            return Ok(failure_response(
                started,
                CodeModeStatus::RuntimeError,
                "code_mode worker capacity exhausted; retry after an active request finishes",
            ));
        }
    };
    if [Some(worktree_root), daemon_socket, db_path]
        .into_iter()
        .flatten()
        .any(|path| path.as_os_str().len() > 16 * 1024)
    {
        return Ok(failure_response(
            started,
            CodeModeStatus::RuntimeError,
            "worker path exceeds byte limit",
        ));
    }
    let max_output = req.max_output_bytes.unwrap_or(DEFAULT_MAX_OUTPUT_BYTES);
    let (coop_ms, kill_ms) = resolve_timeout_ms(&req);

    // The worker inherits this directory and receives it in the envelope.
    // Resolve a relative worktree only once, before the child changes directories.
    let worktree_root = std::path::absolute(worktree_root).context("stage=worker_cwd")?;
    let olem_bin = resolve_olem_worker_bin()?;
    let deadlines = Deadlines::new(started, coop_ms, kill_ms);

    let mut cmd = Command::new(&olem_bin);
    cmd.arg("__code-mode-worker")
        .current_dir(&worktree_root)
        // Standalone SDK Git queries run inside the worker. They cannot read
        // user config outside the workspace under Seatbelt or Landlock.
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env_remove("SSH_AUTH_SOCK")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    #[cfg(unix)]
    cmd.process_group(0);
    olem_proto::configure_no_window_tokio(&mut cmd, true);

    #[cfg(target_os = "linux")]
    if std::env::var("OLEM_DISABLE_WORKER_SANDBOX").as_deref() != Ok("1") {
        configure_linux_worker(
            &mut cmd,
            &worktree_root,
            &olem_bin,
            db_path.filter(|_| daemon_socket.is_none()),
            daemon_socket.is_none(),
            kill_ms,
        )
        .context("stage=worker_sandbox backend=landlock")?;
    }

    if Instant::now() >= deadlines.coop {
        return Ok(failure_response(
            started,
            CodeModeStatus::TimedOutCooperative,
            "code_mode deadline expired during worker preparation",
        ));
    }
    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn {}", olem_bin.display()))?;
    let remaining_coop_ms = deadlines
        .coop
        .saturating_duration_since(Instant::now())
        .as_millis() as u64;
    let envelope = WorkerEnvelope {
        worktree_root,
        daemon_socket: daemon_socket.map(Path::to_path_buf),
        db_path: db_path.map(Path::to_path_buf),
        started_at_epoch_ms: Some(started_at_epoch_ms),
        remaining_coop_ms: Some(remaining_coop_ms),
        request: req,
    };
    let payload = match encode_envelope(&envelope) {
        Ok(payload) => payload,
        Err(error) => {
            let _ = child.start_kill();
            let _ = tokio::time::timeout_at(deadlines.reap.into(), child.wait()).await;
            return Ok(failure_response(
                started,
                CodeModeStatus::RuntimeError,
                &error.to_string(),
            ));
        }
    };
    drop(envelope);
    supervise_child(child, &payload, started, deadlines, max_output).await
}

async fn supervise_child(
    mut child: Child,
    payload: &[u8],
    started: Instant,
    deadlines: Deadlines,
    max_output: usize,
) -> Result<CodeModeResponse> {
    let cpu_limit_ms = (deadlines
        .kill
        .saturating_duration_since(started)
        .as_millis() as u64)
        .max(5_000);
    let mut tree_guard = KillTreeOnDrop(Some(olem_proto::ProcessTreeGuard::attach_tokio_child(
        &child,
        olem_proto::JobQuotaLimits {
            // Effective on Windows only (Job process committed-memory limit, not RSS).
            process_memory_bytes: Some(RSS_BACKSTOP_BYTES as usize),
            active_processes: Some(4),
            cpu_time_limit_ms: Some(cpu_limit_ms),
            isolate_ui: true,
        },
    )));
    let pid = child.id();
    let stdin = child.stdin.take().context("missing worker stdin")?;
    let stdout = child.stdout.take().context("missing worker stdout")?;
    let stderr = child.stderr.take().context("missing worker stderr")?;
    // Start readers BEFORE sending the envelope, avoiding full-duplex pipe deadlock.
    let mut stdout_task = CaptureTask::spawn(stdout, MAX_STDOUT_BYTES);
    let mut stderr_task = CaptureTask::spawn(stderr, MAX_STDERR_BYTES);

    let stdin_flushed = AtomicBool::new(false);
    let peak_rss = Arc::new(AtomicU64::new(0));
    if let Some(rss) = pid.and_then(worker_rss) {
        peak_rss.fetch_max(rss, Ordering::Relaxed);
    }

    enum Completion {
        Finished(Result<(std::process::ExitStatus, Capture, Capture)>),
        TimedOut,
        Rss(u64),
    }
    let completion = {
        let exchange = async {
            let status =
                transfer_and_wait(&mut child, stdin, payload, deadlines.coop, &stdin_flushed)
                    .await?;
            let (out, err) = tokio::join!(
                stdout_task.finish(deadlines.kill),
                stderr_task.finish(deadlines.kill)
            );
            Ok((status, out?, err?))
        };
        tokio::select! {
            biased;
            result = tokio::time::timeout_at(deadlines.kill.into(), exchange) => match result {
                Ok(result) if Instant::now() < deadlines.kill => Completion::Finished(result),
                _ => Completion::TimedOut,
            },
            rss = rss_exceeded(pid, Arc::clone(&peak_rss)) => Completion::Rss(rss),
        }
    };

    if matches!(completion, Completion::TimedOut)
        && let Some(rss) = pid.and_then(worker_rss)
    {
        peak_rss.fetch_max(rss, Ordering::Relaxed);
    }

    // Kill descendants even after the direct child exits: they may still own inherited pipes.
    // No new relative timeout is granted to transfer, readers or reaping.
    tree_guard.kill();
    if !matches!(&completion, Completion::Finished(Ok(_))) {
        let _ = child.start_kill();
        let _ = tokio::time::timeout_at(deadlines.reap.into(), child.wait()).await;
    }
    tokio::join!(stdout_task.abort_and_join(), stderr_task.abort_and_join());

    let mut response = match completion {
        Completion::TimedOut => {
            let sampled_rss = peak_rss.load(Ordering::Relaxed);
            let message = if !stdin_flushed.load(Ordering::Acquire) {
                "code_mode worker exceeded its absolute hard deadline before receiving request (process spawn/stdin stalled; possible OS or antivirus cold-start delay)"
            } else if sampled_rss == 0 {
                "code_mode worker exceeded its absolute hard deadline (including transport and capture; worker process did not report memory usage — possible OS or antivirus cold-start stall)"
            } else {
                "code_mode worker exceeded its absolute hard deadline (including transport and capture)"
            };
            let mut response = failure_response(started, CodeModeStatus::TimedOutKilled, message);
            response.rss_bytes = sampled_rss;
            response
        }
        Completion::Rss(rss) => {
            let mut response = failure_response(
                started,
                CodeModeStatus::ManagedQuotaExceeded,
                "code_mode worker exceeded the sampled process RSS backstop",
            );
            response.rss_bytes = rss;
            response
        }
        Completion::Finished(Err(error)) => {
            failure_response(started, CodeModeStatus::RuntimeError, &error.to_string())
        }
        Completion::Finished(Ok((status, out, err))) => {
            if out.overflow || err.overflow {
                let mut response = failure_response(
                    started,
                    CodeModeStatus::RuntimeError,
                    "code_mode worker stdout/stderr exceeded capture byte limit",
                );
                response.truncated = true;
                response
            } else {
                let parsed = out
                    .bytes
                    .split(|&b| b == b'\n')
                    .map(|line| line.trim_ascii())
                    .find(|line| !line.is_empty())
                    .and_then(|line| serde_json::from_slice::<CodeModeResponse>(line).ok());
                match parsed {
                    Some(response) if status.success() => response,
                    _ => {
                        let raw_err = String::from_utf8_lossy(&err.bytes);
                        let (safe_err, _) = olem_firewall::redact_secrets(raw_err.trim());
                        failure_response(
                            started,
                            CodeModeStatus::RuntimeError,
                            &format!(
                                "code_mode worker exited ({status}) without valid JSON payload: {safe_err}"
                            ),
                        )
                    }
                }
            }
        }
    };
    limit_response(&mut response, max_output);
    if Instant::now() >= deadlines.kill && response.status == CodeModeStatus::Ok {
        response = failure_response(
            started,
            CodeModeStatus::TimedOutKilled,
            "code_mode absolute deadline expired while decoding the worker response",
        );
    }
    response.duration_ms = started.elapsed().as_millis() as u64;
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::{Context as TaskContext, Poll};
    use tokio::io::ReadBuf;

    fn scratch_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("olem-pick-worker-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn pick_worker_bin_prefers_marked_exe_then_sibling_then_none() {
        let dir = scratch_dir("a");
        let renamed = dir.join("my-olem-fork");
        std::fs::write(&renamed, b"").unwrap();
        assert_eq!(pick_worker_bin(None, &renamed, true), Some(renamed.clone()));
        assert_eq!(pick_worker_bin(None, &renamed, false), None);

        let sibling = dir.join(format!("olem{}", std::env::consts::EXE_SUFFIX));
        std::fs::write(&sibling, b"").unwrap();
        assert_eq!(
            pick_worker_bin(None, &renamed, false),
            Some(sibling.clone())
        );

        let deps = dir.join("deps");
        std::fs::create_dir_all(&deps).unwrap();
        let harness = deps.join("x-123");
        std::fs::write(&harness, b"").unwrap();
        assert_eq!(
            pick_worker_bin(None, &harness, false),
            Some(sibling.clone())
        );

        let env_bin = dir.join("env-worker");
        std::fs::write(&env_bin, b"").unwrap();
        assert_eq!(
            pick_worker_bin(Some(env_bin.clone()), &harness, true),
            Some(env_bin)
        );
        assert_eq!(
            pick_worker_bin(Some(dir.join("missing")), &harness, true),
            Some(harness)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pick_worker_bin_returns_none_when_nothing_matches() {
        let dir = scratch_dir("b");
        let exe = dir.join("deps").join("x-1");
        std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
        std::fs::write(&exe, b"").unwrap();
        assert_eq!(pick_worker_bin(None, &exe, false), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn invalid_policy_requests_are_responses_not_panics_or_spawns() {
        for request in [
            CodeModeRequest {
                code: "x".repeat(crate::worker::MAX_CODE_BYTES + 1),
                ..Default::default()
            },
            CodeModeRequest {
                kill_timeout_ms: Some(u64::MAX),
                ..Default::default()
            },
            CodeModeRequest {
                managed_quota_bytes: Some(usize::MAX),
                ..Default::default()
            },
        ] {
            let response =
                run_code_mode(Path::new("/nonexistent/worker/root"), None, None, request)
                    .await
                    .unwrap();
            assert_eq!(response.status, CodeModeStatus::RuntimeError);
            assert!(response.error.unwrap().len() <= MAX_ERROR_BYTES);
        }
    }

    #[tokio::test]
    async fn admission_is_bounded_and_does_not_queue_nested_work() {
        let permits: Vec<_> = (0..MAX_CONCURRENT_WORKERS)
            .map(|_| WORKER_SLOTS.try_acquire().unwrap())
            .collect();
        let response = run_code_mode(
            Path::new("."),
            None,
            None,
            CodeModeRequest {
                code: "1".to_owned(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(response.status, CodeModeStatus::RuntimeError);
        assert!(response.error.unwrap().contains("capacity exhausted"));
        // Simulate the independent SDK request path while every worker is waiting on it.
        let callback = tokio::spawn(async { 42 });
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), callback)
                .await
                .unwrap()
                .unwrap(),
            42
        );
        drop(permits);
        assert_eq!(WORKER_SLOTS.available_permits(), MAX_CONCURRENT_WORKERS);
    }

    #[tokio::test]
    async fn captures_keep_only_the_byte_budget() {
        for cap in [0, 1, 4096, MAX_STDERR_BYTES, MAX_STDOUT_BYTES] {
            let input = vec![b'x'; cap + 10000];
            let capture = capture_bounded(input.as_slice(), cap).await.unwrap();
            assert_eq!(capture.bytes.len(), cap);
            assert!(capture.overflow);
            let exact = capture_bounded(&input[..cap], cap).await.unwrap();
            assert_eq!(exact.bytes.len(), cap);
            assert!(!exact.overflow);
        }
    }

    struct PendingReader(Arc<AtomicBool>);
    impl AsyncRead for PendingReader {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut TaskContext<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
    }
    impl Drop for PendingReader {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    #[tokio::test]
    async fn timed_out_readers_are_aborted_and_joined_not_detached() {
        let dropped = Arc::new(AtomicBool::new(false));
        let mut task = CaptureTask::spawn(PendingReader(Arc::clone(&dropped)), 10);
        assert!(
            task.finish(Instant::now() + Duration::from_millis(20))
                .await
                .is_err()
        );
        assert!(task.0.is_none());
        assert!(
            dropped.load(Ordering::Acquire),
            "finish must await the reader's destruction"
        );
        task.abort_and_join().await;

        // A surrounding timeout may cancel finish() at the same instant as its own
        // deadline. Ownership must survive until the outer cleanup joins the task.
        let dropped = Arc::new(AtomicBool::new(false));
        let mut task = CaptureTask::spawn(PendingReader(Arc::clone(&dropped)), 10);
        let deadline = Instant::now() + Duration::from_millis(20);
        let _ = tokio::time::timeout_at(deadline.into(), task.finish(deadline)).await;
        task.abort_and_join().await;
        assert!(task.0.is_none() && dropped.load(Ordering::Acquire));

        let mut ready = CaptureTask::spawn(tokio::io::empty(), 10);
        assert!(
            ready
                .finish(Instant::now() + Duration::from_secs(1))
                .await
                .unwrap()
                .bytes
                .is_empty()
        );
        ready.abort_and_join().await; // Completed handles must not be polled a second time.
    }

    #[cfg(unix)]
    fn shell(script: &str) -> Child {
        Command::new("/bin/sh")
            .args(["-c", script])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .kill_on_drop(true)
            .spawn()
            .unwrap()
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn blocked_stdin_is_inside_the_original_two_stage_deadline() {
        let started = Instant::now();
        let child = shell("printf 'started'; exec sleep 5");
        // Well beyond pipe capacity; the child never reads it.
        let payload = vec![b'x'; 1024 * 1024];
        let response = supervise_child(
            child,
            &payload,
            started,
            Deadlines::new(started, 50, 150),
            128,
        )
        .await
        .unwrap();
        assert_eq!(response.status, CodeModeStatus::TimedOutKilled);
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn inherited_pipes_share_the_hard_deadline_and_are_closed() {
        let started = Instant::now();
        let child = shell("sleep 5 & exit 0");
        let response = supervise_child(child, b"", started, Deadlines::new(started, 50, 150), 128)
            .await
            .unwrap();
        assert_eq!(response.status, CodeModeStatus::TimedOutKilled);
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn parent_caps_untrusted_response_fields_and_stderr() {
        let mut fake = failure_response(Instant::now(), CodeModeStatus::RuntimeError, "error");
        fake.error = Some("x".repeat(MAX_ERROR_BYTES * 2));
        fake.output = "y".repeat(1024);
        let json = serde_json::to_string(&fake).unwrap();
        let started = Instant::now();
        let response = supervise_child(
            shell(&format!("printf '%s\\n' '{json}'")),
            b"",
            started,
            Deadlines::new(started, 1000, 1500),
            127,
        )
        .await
        .unwrap();
        assert_eq!(response.output.len(), 127);
        assert_eq!(response.error.unwrap().len(), MAX_ERROR_BYTES);
        assert!(response.truncated);

        let started = Instant::now();
        let child = shell(&format!(
            "printf '%s' '{}' >&2; exit 0",
            "x".repeat(MAX_STDERR_BYTES * 2)
        ));
        let response = supervise_child(
            child,
            b"",
            started,
            Deadlines::new(started, 1000, 1500),
            128,
        )
        .await
        .unwrap();
        assert_eq!(response.status, CodeModeStatus::RuntimeError);
        assert!(response.truncated);
        assert!(response.error.unwrap().len() <= MAX_ERROR_BYTES);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn worker_death_is_reported_and_a_clean_exit_keeps_the_worker_status() {
        let quota = failure_response(Instant::now(), CodeModeStatus::JsQuotaExceeded, "quota");
        let json = serde_json::to_string(&quota).unwrap();
        for (script, expected) in [
            (
                format!("printf '%s\\n' '{json}'"),
                CodeModeStatus::JsQuotaExceeded,
            ),
            (
                format!("printf '%s\\n' '{json}'; exit 3"),
                CodeModeStatus::RuntimeError,
            ),
            (
                "echo boom >&2; exit 3".to_owned(),
                CodeModeStatus::RuntimeError,
            ),
            ("kill -9 $$".to_owned(), CodeModeStatus::RuntimeError),
        ] {
            let started = Instant::now();
            let deadlines = Deadlines::new(started, 1000, 1500);
            let response = supervise_child(shell(&script), b"", started, deadlines, 128)
                .await
                .unwrap();
            assert_eq!(response.status, expected, "{script}: {response:?}");
            if expected == CodeModeStatus::RuntimeError {
                assert!(response.error.unwrap().contains("code_mode worker exited"));
            }
        }

        // Early worker exit closing stdin before consuming a large payload must preserve stderr
        // and redact secrets instead of failing with a bare `Broken pipe`.
        let started = Instant::now();
        let deadlines = Deadlines::new(started, 1000, 1500);
        let big_payload = vec![b'x'; 512 * 1024];
        let secret = format!("ghp_{}", "A1b2C3d4E5f6".repeat(3));
        let script = format!("exec 0<&-; echo 'fatal token={secret}' >&2; exit 2");
        let response = supervise_child(shell(&script), &big_payload, started, deadlines, 256)
            .await
            .unwrap();
        assert_eq!(response.status, CodeModeStatus::RuntimeError);
        let err_msg = response.error.unwrap();
        assert!(
            err_msg.contains("code_mode worker exited") && err_msg.contains("fatal"),
            "lost worker stderr on EPIPE: {err_msg}"
        );
        assert!(
            !err_msg.contains(&secret),
            "unredacted secret leaked from worker stderr: {err_msg}"
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn rss_sampling_uses_an_available_unprivileged_platform_api() {
        assert!(worker_rss(std::process::id()).is_some_and(|bytes| bytes > 0));
    }

    #[test]
    fn timeout_resolution_applies_default_headroom_and_bounded_grace() {
        let default_req = CodeModeRequest {
            code: "return 1;".to_owned(),
            ..Default::default()
        };
        assert_eq!(resolve_timeout_ms(&default_req), (5_000, 5_500));
        assert!(validate_request(&default_req).is_ok());

        let short_coop = CodeModeRequest {
            code: "return 1;".to_owned(),
            coop_timeout_ms: Some(200),
            ..Default::default()
        };
        assert_eq!(resolve_timeout_ms(&short_coop), (200, 700));
        assert!(validate_request(&short_coop).is_ok());

        let explicit_pair = CodeModeRequest {
            code: "return 1;".to_owned(),
            coop_timeout_ms: Some(500),
            kill_timeout_ms: Some(650),
            ..Default::default()
        };
        assert_eq!(resolve_timeout_ms(&explicit_pair), (500, 650));
        assert!(validate_request(&explicit_pair).is_ok());

        let ceiling_coop = CodeModeRequest {
            code: "return 1;".to_owned(),
            coop_timeout_ms: Some(29_950),
            ..Default::default()
        };
        assert_eq!(resolve_timeout_ms(&ceiling_coop), (29_950, 30_000));
        assert!(validate_request(&ceiling_coop).is_ok());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn hard_timeout_reports_phase_and_sampled_rss() {
        // 1. Blocked stdin reports that the worker never finished receiving the request.
        let started = Instant::now();
        let child = shell("exec sleep 5");
        let payload = vec![b'x'; 1024 * 1024];
        let blocked = supervise_child(
            child,
            &payload,
            started,
            Deadlines::new(started, 50, 150),
            128,
        )
        .await
        .unwrap();
        assert_eq!(blocked.status, CodeModeStatus::TimedOutKilled);
        assert!(
            blocked
                .error
                .as_deref()
                .unwrap_or("")
                .contains("before receiving request"),
            "expected spawn/stdin phase diagnostic, got: {blocked:?}"
        );

        // 2. Worker that consumes stdin then stalls retains sampled non-zero peak RSS.
        let started = Instant::now();
        let child = shell("read -r _line; exec sleep 5");
        let stalled = supervise_child(
            child,
            b"{}\n",
            started,
            Deadlines::new(started, 50, 180),
            128,
        )
        .await
        .unwrap();
        assert_eq!(stalled.status, CodeModeStatus::TimedOutKilled);
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        assert!(
            stalled.rss_bytes > 0,
            "expected non-zero sampled RSS on hard kill, got: {stalled:?}"
        );
    }
}
