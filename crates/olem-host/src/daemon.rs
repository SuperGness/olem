use anyhow::{Context, Result};
use olem_proto::{
    ApplyRequest, ApplyResponse, DAEMON_PROTOCOL_VERSION, DaemonDiscoveryRecord, DaemonRequest,
    DaemonResponse, EditStatus, IpcListener, IpcStream, LeaderLock, VerifyRequest, VerifyStatus,
    cleanup_endpoint_file, endpoint_exists, sweep_stale_ipc_endpoints,
};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::sync::{Notify, Semaphore, watch};

use crate::engine::OlemEngine;

const DEFAULT_DAEMON_IDLE_TIMEOUT: Duration = Duration::from_secs(600);
const DEFAULT_VERIFY_TIMEOUT_SECS: u64 = 180;
const DEFAULT_QUERY_TIMEOUT_SECS: u64 = 45;
const DEFAULT_META_TIMEOUT_SECS: u64 = 10;
const DEFAULT_PING_TIMEOUT_SECS: u64 = 3;
const ORPHAN_SESSION_TTL_SECS: u64 = 1800;
const MAX_DAEMON_CONNECTIONS: usize = 256;
const MAX_CONCURRENT_REJECTORS: usize = 128;
const MAX_HEAVY_REQUESTS: usize = 48;
const MAX_CODE_MODE_REQUESTS: usize = 16;
const CALLBACK_HEADROOM_REQUESTS: usize = 16;
const DEFAULT_REQUEST_QUEUE_TIMEOUT: Duration = Duration::from_secs(5);
const OVERLOAD_ERROR_WRITE_TIMEOUT: Duration = Duration::from_millis(500);
const IDLE_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_MAX_REQUEST_FRAME_BYTES: usize = 256 * 1024 * 1024;
const REQUEST_FRAME_TIMEOUT: Duration = Duration::from_secs(60);
const ENDPOINT_CACHE_TTL: Duration = Duration::from_secs(5);
const IDLE_STREAM_TTL: Duration = Duration::from_secs(10);

fn is_daemon_busy_message(message: &str) -> bool {
    message.starts_with("daemon busy:")
}

fn default_request_queue_timeout() -> Duration {
    std::env::var("OLEM_DAEMON_QUEUE_TIMEOUT_MS")
        .ok()
        .and_then(|raw| raw.parse::<u64>().ok())
        .filter(|&ms| ms > 0)
        .map(Duration::from_millis)
        .unwrap_or(DEFAULT_REQUEST_QUEUE_TIMEOUT)
}

fn max_request_frame_bytes() -> usize {
    std::env::var("OLEM_DAEMON_MAX_FRAME_BYTES")
        .ok()
        .and_then(|raw| raw.parse::<usize>().ok())
        .filter(|&cap| cap > 0)
        .unwrap_or(DEFAULT_MAX_REQUEST_FRAME_BYTES)
}

async fn read_request_frame<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
    timeout: Duration,
) -> std::io::Result<Option<String>> {
    tokio::time::timeout(timeout, async {
        let mut frame = Vec::new();
        loop {
            let buf = reader.fill_buf().await?;
            if buf.is_empty() {
                if frame.is_empty() {
                    return Ok(None);
                }
                break;
            }
            let end = buf.iter().position(|&b| b == b'\n').map(|i| i + 1);
            let count = end.unwrap_or(buf.len());
            if count > max_bytes.saturating_sub(frame.len()) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("daemon request frame exceeds {max_bytes} bytes"),
                ));
            }
            frame.extend_from_slice(&buf[..count]);
            reader.consume(count);
            if end.is_some() {
                break;
            }
        }
        String::from_utf8(frame)
            .map(Some)
            .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))
    })
    .await
    .map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "daemon request frame read timed out",
        )
    })?
}

async fn write_response_with_timeout<W: AsyncWrite + Unpin>(
    writer: &mut W,
    encoded: &[u8],
    timeout: Duration,
) -> std::io::Result<()> {
    tokio::time::timeout(timeout, async {
        writer.write_all(encoded).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "daemon response write timed out",
        )
    })?
}

async fn write_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    encoded: &[u8],
) -> std::io::Result<()> {
    write_response_with_timeout(writer, encoded, REQUEST_FRAME_TIMEOUT).await
}

async fn reject_overloaded_connection(mut stream: IpcStream, message: &str) {
    if let Ok(mut encoded) = serde_json::to_string(&DaemonResponse::Error {
        message: message.to_string(),
    }) {
        encoded.push('\n');
        let _ = write_response_with_timeout(
            &mut stream,
            encoded.as_bytes(),
            OVERLOAD_ERROR_WRITE_TIMEOUT,
        )
        .await;
        let _ = tokio::time::timeout(Duration::from_millis(100), stream.shutdown()).await;
        // Briefly drain until the peer closes after reading the busy error frame so
        // Unix sockets and Windows named pipes deliver the frame before teardown.
        let mut scratch = [0u8; 256];
        let _ = tokio::time::timeout(Duration::from_millis(50), async {
            loop {
                match stream.read(&mut scratch).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        })
        .await;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequestAdmissionClass {
    /// Lightweight control and metadata frames — exempt from heavy business queueing.
    Exempt,
    /// Heavy business requests that CodeMode workers also issue as nested callbacks.
    HeavyCallbackEligible,
    /// Heavy business requests that do not originate from CodeMode callbacks.
    Heavy,
    /// CodeMode sandbox requests that may call back into the daemon for `Explore`/`Impact`.
    CodeMode,
}

fn classify_request(req: &DaemonRequest) -> RequestAdmissionClass {
    match req {
        DaemonRequest::Ping
        | DaemonRequest::Status
        | DaemonRequest::Shutdown
        | DaemonRequest::AttachSession { .. }
        | DaemonRequest::DetachSession { .. }
        | DaemonRequest::ClearSessionReads { .. }
        | DaemonRequest::KvPut { .. }
        | DaemonRequest::KvGet { .. }
        | DaemonRequest::GetOperation { .. }
        | DaemonRequest::RecordOpVerify { .. } => RequestAdmissionClass::Exempt,
        DaemonRequest::Explore(_) | DaemonRequest::Impact(_) => {
            RequestAdmissionClass::HeavyCallbackEligible
        }
        DaemonRequest::ExploreSession { .. }
        | DaemonRequest::IndexWorktree { .. }
        | DaemonRequest::Apply(_)
        | DaemonRequest::ApplyCommit(_)
        | DaemonRequest::Verify(_) => RequestAdmissionClass::Heavy,
        DaemonRequest::CodeMode(_) => RequestAdmissionClass::CodeMode,
    }
}

struct ActiveCodeModeGuard(Arc<AtomicUsize>);

impl Drop for ActiveCodeModeGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[allow(dead_code)]
enum RequestPermit {
    Exempt,
    Heavy(tokio::sync::OwnedSemaphorePermit),
    CallbackHeadroom(tokio::sync::OwnedSemaphorePermit),
    CodeMode {
        _code_mode: tokio::sync::OwnedSemaphorePermit,
        _heavy: tokio::sync::OwnedSemaphorePermit,
        _active: ActiveCodeModeGuard,
    },
}

enum PermitAcquireOutcome {
    Acquired(RequestPermit),
    Busy(&'static str),
    ClientDisconnected,
}

struct DaemonAdmission {
    connection_permits: Arc<Semaphore>,
    callback_connection_permits: Arc<Semaphore>,
    reject_permits: Arc<Semaphore>,
    heavy_permits: Arc<Semaphore>,
    code_mode_permits: Arc<Semaphore>,
    callback_headroom_permits: Arc<Semaphore>,
    active_code_mode: Arc<AtomicUsize>,
    request_queue_timeout: Duration,
}

impl DaemonAdmission {
    fn default_limits() -> Self {
        Self::with_limits(
            MAX_DAEMON_CONNECTIONS,
            MAX_HEAVY_REQUESTS,
            MAX_CODE_MODE_REQUESTS,
            CALLBACK_HEADROOM_REQUESTS,
            default_request_queue_timeout(),
        )
    }

    fn with_limits(
        max_connections: usize,
        max_heavy_requests: usize,
        max_code_mode_requests: usize,
        callback_headroom_requests: usize,
        request_queue_timeout: Duration,
    ) -> Self {
        let headroom = callback_headroom_requests.max(1);
        Self {
            connection_permits: Arc::new(Semaphore::new(max_connections.max(1))),
            callback_connection_permits: Arc::new(Semaphore::new(headroom)),
            reject_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_REJECTORS)),
            heavy_permits: Arc::new(Semaphore::new(max_heavy_requests.max(1))),
            code_mode_permits: Arc::new(Semaphore::new(max_code_mode_requests.max(1))),
            callback_headroom_permits: Arc::new(Semaphore::new(headroom)),
            active_code_mode: Arc::new(AtomicUsize::new(0)),
            request_queue_timeout,
        }
    }

    async fn acquire_class(&self, class: RequestAdmissionClass) -> Option<RequestPermit> {
        match class {
            RequestAdmissionClass::Exempt => Some(RequestPermit::Exempt),
            RequestAdmissionClass::Heavy => self
                .heavy_permits
                .clone()
                .acquire_owned()
                .await
                .ok()
                .map(RequestPermit::Heavy),
            RequestAdmissionClass::HeavyCallbackEligible => {
                if let Ok(permit) = self.heavy_permits.clone().try_acquire_owned() {
                    return Some(RequestPermit::Heavy(permit));
                }
                if self.active_code_mode.load(Ordering::Acquire) > 0 {
                    if let Ok(permit) = self.callback_headroom_permits.clone().try_acquire_owned() {
                        return Some(RequestPermit::CallbackHeadroom(permit));
                    }
                    let heavy = self.heavy_permits.clone();
                    let headroom = self.callback_headroom_permits.clone();
                    tokio::select! {
                        biased;
                        res = heavy.acquire_owned() => res.ok().map(RequestPermit::Heavy),
                        res = headroom.acquire_owned() => res.ok().map(RequestPermit::CallbackHeadroom),
                    }
                } else {
                    self.heavy_permits
                        .clone()
                        .acquire_owned()
                        .await
                        .ok()
                        .map(RequestPermit::Heavy)
                }
            }
            RequestAdmissionClass::CodeMode => {
                // Acquire code_mode slot before heavy slot so excess CodeMode callers
                // never pin general heavy slots while waiting on the CodeMode cap.
                let code_mode = self.code_mode_permits.clone().acquire_owned().await.ok()?;
                let heavy = self.heavy_permits.clone().acquire_owned().await.ok()?;
                self.active_code_mode.fetch_add(1, Ordering::AcqRel);
                Some(RequestPermit::CodeMode {
                    _code_mode: code_mode,
                    _heavy: heavy,
                    _active: ActiveCodeModeGuard(Arc::clone(&self.active_code_mode)),
                })
            }
        }
    }

    async fn acquire_or_disconnect<R: AsyncBufRead + Unpin>(
        &self,
        class: RequestAdmissionClass,
        reader: &mut R,
    ) -> PermitAcquireOutcome {
        if class == RequestAdmissionClass::Exempt {
            return PermitAcquireOutcome::Acquired(RequestPermit::Exempt);
        }
        let deadline = tokio::time::Instant::now() + self.request_queue_timeout;
        let mut watch_eof = true;
        let acquire_fut = self.acquire_class(class);
        tokio::pin!(acquire_fut);
        let sleep = tokio::time::sleep_until(deadline);
        tokio::pin!(sleep);
        loop {
            tokio::select! {
                permit = &mut acquire_fut => {
                    return match permit {
                        Some(p) => PermitAcquireOutcome::Acquired(p),
                        None => PermitAcquireOutcome::Busy("daemon busy: server shutting down"),
                    };
                }
                _ = &mut sleep => {
                    return PermitAcquireOutcome::Busy(
                        "daemon busy: request queue timed out; retry shortly",
                    );
                }
                peek = reader.fill_buf(), if watch_eof => {
                    match peek {
                        Ok(buf) if !buf.is_empty() => {
                            watch_eof = false;
                        }
                        _ => return PermitAcquireOutcome::ClientDisconnected,
                    }
                }
            }
        }
    }
}

#[derive(Default)]
struct BackgroundMaintenance {
    task: Option<tokio::task::JoinHandle<()>>,
}

impl BackgroundMaintenance {
    fn start<F>(&mut self, work: F) -> bool
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        if self.task.as_ref().is_some_and(|task| !task.is_finished()) {
            return false;
        }
        self.task = Some(tokio::spawn(work));
        true
    }

    async fn finish(&mut self) {
        if let Some(task) = self.task.take()
            && let Err(err) = task.await
        {
            tracing::warn!("daemon maintenance task failed: {err}");
        }
    }
}

fn timeout_for_request(req: &DaemonRequest) -> Duration {
    if let Ok(raw) = std::env::var("OLEM_DAEMON_CLIENT_TIMEOUT_SECS")
        && let Ok(secs) = raw.parse::<u64>()
        && secs >= 1
    {
        return Duration::from_secs(secs);
    }
    let secs = match req {
        DaemonRequest::Ping
        | DaemonRequest::Status
        | DaemonRequest::Shutdown
        | DaemonRequest::AttachSession { .. }
        | DaemonRequest::DetachSession { .. }
        | DaemonRequest::ClearSessionReads { .. } => DEFAULT_PING_TIMEOUT_SECS,
        DaemonRequest::KvPut { .. }
        | DaemonRequest::KvGet { .. }
        | DaemonRequest::GetOperation { .. }
        | DaemonRequest::RecordOpVerify { .. } => DEFAULT_META_TIMEOUT_SECS,
        DaemonRequest::Explore(_)
        | DaemonRequest::ExploreSession { .. }
        | DaemonRequest::ApplyCommit(_)
        | DaemonRequest::Impact(_)
        | DaemonRequest::CodeMode(_)
        | DaemonRequest::IndexWorktree { .. } => DEFAULT_QUERY_TIMEOUT_SECS,
        DaemonRequest::Apply(_) | DaemonRequest::Verify(_) => DEFAULT_VERIFY_TIMEOUT_SECS,
    };
    Duration::from_secs(secs)
}

fn lock_sessions(
    sessions: &Mutex<HashMap<String, SessionRecord>>,
) -> MutexGuard<'_, HashMap<String, SessionRecord>> {
    sessions.lock().unwrap_or_else(|e| e.into_inner())
}

fn panic_payload_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown panic payload".to_string()
    }
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn next_client_op_id() -> String {
    static CLIENT_OP_SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = CLIENT_OP_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("mcp-op-{}-{}-{seq}", std::process::id(), now_epoch_secs())
}

#[derive(Debug, Clone, Copy)]
struct SessionRecord {
    last_seen: u64,
    client_pid: Option<u32>,
}

fn reap_dead_or_expired_sessions(
    sessions: &Mutex<HashMap<String, SessionRecord>>,
    engine: &OlemEngine,
    now: u64,
) -> usize {
    let mut reaped = Vec::new();
    let live = {
        let mut g = lock_sessions(sessions);
        g.retain(|sid, rec| {
            let should_reap = match rec.client_pid {
                Some(pid) => !olem_proto::is_pid_alive(pid),
                None => now.saturating_sub(rec.last_seen) >= ORPHAN_SESSION_TTL_SECS,
            };
            if should_reap {
                reaped.push(sid.clone());
                false
            } else {
                true
            }
        });
        g.len()
    };
    for sid in reaped {
        engine.remove_session(&sid);
    }
    live
}

/// Local Unix Domain Socket daemon serving all worktrees & hosts of a repository
/// under a single exclusive `<common_dir>/olem/daemon.lock` and single SQLite WAL writer.
pub struct DaemonServer {
    engine: OlemEngine,
    socket_path: PathBuf,
    started_at: Instant,
    idle_timeout: Duration,
    admission: Arc<DaemonAdmission>,
}

impl DaemonServer {
    pub fn new(engine: OlemEngine, socket_path: PathBuf) -> Self {
        Self {
            engine,
            socket_path,
            started_at: Instant::now(),
            idle_timeout: DEFAULT_DAEMON_IDLE_TIMEOUT,
            admission: Arc::new(DaemonAdmission::default_limits()),
        }
    }

    pub fn with_idle_timeout(mut self, timeout: Duration) -> Self {
        self.idle_timeout = timeout;
        self
    }

    #[cfg(test)]
    fn with_admission(mut self, admission: Arc<DaemonAdmission>) -> Self {
        self.admission = admission;
        self
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Acquires `<common_dir>/olem/daemon.lock` and runs the Unix socket server.
    /// If another daemon already holds the leader lock for this repository, exits cleanly (`Ok(())`).
    pub async fn serve(self) -> Result<()> {
        let Some(_leader_lock) = LeaderLock::try_acquire(self.engine.repo.lock_path())? else {
            // Another daemon already holds the exclusive lock for this repository's common_dir.
            self.engine.shutdown().await;
            return Ok(());
        };

        // Recover crash journals ONLY AFTER acquiring exclusive `LeaderLock` AND `TxLock`!
        if let Err(err) = self.engine.recover_journals_locked().await {
            self.engine.shutdown().await;
            return Err(err).context("daemon startup journal recovery failed");
        }

        let _ = sweep_stale_ipc_endpoints();

        if endpoint_exists(&self.socket_path) {
            if DaemonClient::send(&self.socket_path, &DaemonRequest::Ping)
                .await
                .is_ok()
            {
                self.engine.shutdown().await;
                return Ok(());
            }
            cleanup_endpoint_file(&self.socket_path);
        }

        let mut listener = IpcListener::bind(&self.socket_path)?;
        let self_pid = std::process::id();
        let discovery = DaemonDiscoveryRecord {
            endpoint: self.socket_path.to_string_lossy().into_owned(),
            pid: self_pid,
            version: env!("CARGO_PKG_VERSION").to_string(),
            protocol_version: DAEMON_PROTOCOL_VERSION,
            repo_id: self.engine.repo.repo_id.clone(),
            started_at_epoch_secs: now_epoch_secs(),
        };
        let _ = self.engine.repo.write_daemon_discovery(&discovery);

        let shutdown_notify = Arc::new(Notify::new());
        let (shutdown_tx, _) = watch::channel(false);
        let sig_notify = Arc::clone(&shutdown_notify);
        let sig_shutdown_tx = shutdown_tx.clone();
        tokio::spawn(async move {
            #[cfg(unix)]
            {
                use tokio::signal::unix::{SignalKind, signal};
                let mut sigterm = signal(SignalKind::terminate()).ok();
                let mut sigint = signal(SignalKind::interrupt()).ok();
                tokio::select! {
                    _ = async {
                        match sigterm.as_mut() {
                            Some(s) => { let _ = s.recv().await; }
                            None => std::future::pending::<()>().await,
                        }
                    } => {}
                    _ = async {
                        match sigint.as_mut() {
                            Some(s) => { let _ = s.recv().await; }
                            None => { let _ = tokio::signal::ctrl_c().await; }
                        }
                    } => {}
                }
                let _ = sig_shutdown_tx.send(true);
                sig_notify.notify_one();
            }
            #[cfg(not(unix))]
            {
                if tokio::signal::ctrl_c().await.is_ok() {
                    let _ = sig_shutdown_tx.send(true);
                    sig_notify.notify_one();
                }
            }
        });

        let last_active = Arc::new(AtomicU64::new(now_epoch_secs()));
        let active_conns = Arc::new(AtomicUsize::new(0));
        let sessions = Arc::new(Mutex::new(HashMap::<String, SessionRecord>::new()));
        let engine = self.engine;
        let started_at = self.started_at;
        let idle_secs = self.idle_timeout.as_secs().max(5);
        let sock_cleanup = self.socket_path.clone();
        let admission = Arc::clone(&self.admission);

        let mut idle_tick = tokio::time::interval(Duration::from_secs(15));
        idle_tick.tick().await;
        let mut last_maintenance = now_epoch_secs();
        let mut maintenance = BackgroundMaintenance::default();

        loop {
            tokio::select! {
                _ = shutdown_notify.notified() => {
                    break;
                }
                _ = idle_tick.tick() => {
                    let now = now_epoch_secs();
                    let live_conns = active_conns.load(Ordering::Relaxed);
                    let live_sessions = reap_dead_or_expired_sessions(&sessions, &engine, now);
                    let elapsed = now.saturating_sub(last_active.load(Ordering::Relaxed));
                    let maintenance_due = live_conns == 0 && if live_sessions == 0 {
                        elapsed >= 60 && now.saturating_sub(last_maintenance) >= 60
                    } else {
                        engine.active_explore_scans() == 0
                            && now.saturating_sub(last_maintenance) >= 600
                    };
                    if maintenance_due {
                        let store = engine.store.clone();
                        if maintenance.start(async move {
                            let _ = store.maintain_retention_default().await;
                            let _ = tokio::task::spawn_blocking(olem_verify::gc_verify_cache_default).await;
                        }) {
                            last_maintenance = now;
                        }
                    }
                    if live_conns == 0 && live_sessions == 0 && elapsed >= idle_secs {
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok(stream) => {
                            let (permit, callback_only) = match Arc::clone(&admission.connection_permits).try_acquire_owned() {
                                Ok(p) => (p, false),
                                Err(_) if admission.active_code_mode.load(Ordering::Acquire) > 0 => {
                                    match Arc::clone(&admission.callback_connection_permits).try_acquire_owned() {
                                        Ok(p) => (p, true),
                                        Err(_) => {
                                            let msg = "daemon busy: connection limit reached; retry shortly";
                                            if let Ok(reject_permit) = Arc::clone(&admission.reject_permits).try_acquire_owned() {
                                                tokio::spawn(async move {
                                                    let _reject_permit = reject_permit;
                                                    reject_overloaded_connection(stream, msg).await;
                                                });
                                            } else {
                                                let _ = tokio::time::timeout(
                                                    Duration::from_millis(50),
                                                    reject_overloaded_connection(stream, msg),
                                                )
                                                .await;
                                            }
                                            continue;
                                        }
                                    }
                                }
                                Err(_) => {
                                    let msg = "daemon busy: connection limit reached; retry shortly";
                                    if let Ok(reject_permit) = Arc::clone(&admission.reject_permits).try_acquire_owned() {
                                        tokio::spawn(async move {
                                            let _reject_permit = reject_permit;
                                            reject_overloaded_connection(stream, msg).await;
                                        });
                                    } else {
                                        let _ = tokio::time::timeout(
                                            Duration::from_millis(50),
                                            reject_overloaded_connection(stream, msg),
                                        )
                                        .await;
                                    }
                                    continue;
                                }
                            };
                            last_active.store(now_epoch_secs(), Ordering::Relaxed);
                            active_conns.fetch_add(1, Ordering::Relaxed);
                            let eng = engine.clone();
                            let notify = Arc::clone(&shutdown_notify);
                            let tx = shutdown_tx.clone();
                            let rx = shutdown_tx.subscribe();
                            let active_ref = Arc::clone(&last_active);
                            let conns_ref = Arc::clone(&active_conns);
                            let sess_ref = Arc::clone(&sessions);
                            let sock_for_conn = sock_cleanup.clone();
                            let admission_ref = Arc::clone(&admission);
                            tokio::spawn(async move {
                                let _permit = permit;
                                let conn_task = tokio::spawn(handle_connection(
                                    stream,
                                    eng,
                                    sock_for_conn,
                                    started_at,
                                    notify,
                                    tx,
                                    rx,
                                    active_ref.clone(),
                                    sess_ref,
                                    admission_ref,
                                    callback_only,
                                ));
                                match conn_task.await {
                                    Ok(Ok(())) => {}
                                    Ok(Err(err)) => {
                                        tracing::warn!("daemon client connection error: {err}");
                                    }
                                    Err(join_err) => {
                                        if join_err.is_panic() {
                                            let msg = panic_payload_message(join_err.into_panic().as_ref());
                                            tracing::error!("daemon connection handler panicked: {msg}");
                                        }
                                    }
                                }
                                conns_ref.fetch_sub(1, Ordering::Relaxed);
                                active_ref.store(now_epoch_secs(), Ordering::Relaxed);
                            });
                        }
                        Err(err) => {
                            tracing::warn!("daemon accept error: {err}");
                        }
                    }
                }
            }
        }

        let _ = shutdown_tx.send(true);
        engine.repo.remove_daemon_discovery_if_pid(self_pid);
        maintenance.finish().await;
        engine.shutdown().await;
        cleanup_endpoint_file(&sock_cleanup);
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_connection(
    stream: IpcStream,
    engine: OlemEngine,
    socket_path: PathBuf,
    started_at: Instant,
    shutdown_notify: Arc<Notify>,
    shutdown_tx: watch::Sender<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
    last_active: Arc<AtomicU64>,
    sessions: Arc<Mutex<HashMap<String, SessionRecord>>>,
    admission: Arc<DaemonAdmission>,
    callback_only: bool,
) -> Result<()> {
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);
    let mut conn_session_id: Option<String> = None;
    let frame_cap = max_request_frame_bytes();
    let mut requests_served: u64 = 0;

    loop {
        if requests_served > 0 {
            if *shutdown_rx.borrow() {
                break;
            }
            let idle_res = tokio::select! {
                _ = shutdown_rx.changed() => break,
                res = tokio::time::timeout(IDLE_KEEPALIVE_TIMEOUT, reader.fill_buf()) => res,
            };
            match idle_res {
                Ok(Ok(buf)) if !buf.is_empty() => {}
                Ok(Ok(_)) => break,
                Ok(Err(err)) => return Err(err.into()),
                Err(_) => break,
            }
        }
        let Some(line) = read_request_frame(&mut reader, frame_cap, REQUEST_FRAME_TIMEOUT).await?
        else {
            break;
        };
        requests_served += 1;
        let now = now_epoch_secs();
        last_active.store(now, Ordering::Relaxed);
        if let Some(ref sid) = conn_session_id {
            if let Ok(mut g) = sessions.lock()
                && let Some(rec) = g.get_mut(sid)
            {
                rec.last_seen = now;
            }
        } else if let Ok(mut g) = sessions.lock() {
            // Touch any live-PID sessions so pooled/per-request socket calls also refresh activity.
            for rec in g.values_mut() {
                if rec.client_pid.is_some_and(olem_proto::is_pid_alive) {
                    rec.last_seen = now;
                }
            }
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let mut should_shutdown = false;
        let response = match serde_json::from_str::<DaemonRequest>(trimmed) {
            Ok(req) => {
                let class = classify_request(&req);
                if callback_only
                    && !matches!(
                        class,
                        RequestAdmissionClass::Exempt
                            | RequestAdmissionClass::HeavyCallbackEligible
                    )
                {
                    let mut encoded = serde_json::to_string(&DaemonResponse::Error {
                        message: "daemon busy: connection limit reached; retry shortly".to_string(),
                    })?;
                    encoded.push('\n');
                    let _ = write_response_with_timeout(
                        &mut write_half,
                        encoded.as_bytes(),
                        OVERLOAD_ERROR_WRITE_TIMEOUT,
                    )
                    .await;
                    let _ = tokio::time::timeout(Duration::from_millis(100), write_half.shutdown())
                        .await;
                    break;
                }
                let _request_permit = match admission.acquire_or_disconnect(class, &mut reader).await {
                    PermitAcquireOutcome::Acquired(permit) => permit,
                    PermitAcquireOutcome::ClientDisconnected => return Ok(()),
                    PermitAcquireOutcome::Busy(msg) => {
                        let mut encoded = serde_json::to_string(&DaemonResponse::Error {
                            message: msg.to_string(),
                        })?;
                        encoded.push('\n');
                        let _ = write_response_with_timeout(
                            &mut write_half,
                            encoded.as_bytes(),
                            OVERLOAD_ERROR_WRITE_TIMEOUT,
                        )
                        .await;
                        let _ =
                            tokio::time::timeout(Duration::from_millis(100), write_half.shutdown())
                                .await;
                        break;
                    }
                };
                match req {
                DaemonRequest::Ping => DaemonResponse::Pong {
                    pid: std::process::id(),
                    repo_id: engine.repo.repo_id.clone(),
                    worktree_root: engine.repo.worktree_root.clone(),
                    version: env!("CARGO_PKG_VERSION").to_string(),
                    protocol_version: DAEMON_PROTOCOL_VERSION,
                },
                DaemonRequest::Status => {
                    let active_sessions = reap_dead_or_expired_sessions(&sessions, &engine, now);
                    DaemonResponse::Status {
                        pid: std::process::id(),
                        repo_id: engine.repo.repo_id.clone(),
                        common_dir: engine.repo.common_dir.clone(),
                        db_path: engine.store.db_path().to_path_buf(),
                        active_sessions,
                        uptime_ms: started_at.elapsed().as_millis() as u64,
                    }
                }
                DaemonRequest::AttachSession {
                    session_id,
                    worktree_root,
                    client_pid,
                    parent_pid,
                    host_session_id,
                } => match engine.validate_worktree_root(&worktree_root) {
                    Ok(valid_wt) => {
                        conn_session_id = Some(session_id.clone());
                        engine.register_session_meta(
                            &session_id,
                            &valid_wt,
                            client_pid,
                            parent_pid,
                            host_session_id,
                        );
                        let count = {
                            let mut g = lock_sessions(&sessions);
                            g.insert(
                                session_id,
                                SessionRecord {
                                    last_seen: now,
                                    client_pid,
                                },
                            );
                            g.len()
                        };
                        DaemonResponse::SessionAck {
                            active_sessions: count,
                        }
                    }
                    Err(e) => DaemonResponse::Error {
                        message: e.to_string(),
                    },
                },
                DaemonRequest::DetachSession { session_id } => {
                    engine.remove_session(&session_id);
                    let count = {
                        let mut g = lock_sessions(&sessions);
                        g.remove(&session_id);
                        g.len()
                    };
                    DaemonResponse::SessionAck {
                        active_sessions: count,
                    }
                }
                DaemonRequest::ClearSessionReads {
                    session_id,
                    worktree_root,
                    caller_parent_pid,
                } => {
                    let valid_wt = match worktree_root {
                        Some(ref wt) => match engine.validate_worktree_root(wt) {
                            Ok(v) => Some(v),
                            Err(e) => {
                                let mut encoded = serde_json::to_string(&DaemonResponse::Error {
                                    message: e.to_string(),
                                })?;
                                encoded.push('\n');
                                write_response(&mut write_half, encoded.as_bytes()).await?;
                                continue;
                            }
                        },
                        None => None,
                    };
                    engine.clear_session_reads_scoped(
                        session_id.as_deref(),
                        valid_wt.as_deref(),
                        caller_parent_pid,
                    );
                    DaemonResponse::ReadsCleared
                }
                DaemonRequest::IndexWorktree { worktree_root } => {
                    match engine.index_worktree(&worktree_root).await {
                        Ok(stats) => DaemonResponse::WorktreeIndexed(stats),
                        Err(e) => DaemonResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                DaemonRequest::Shutdown => {
                    should_shutdown = true;
                    DaemonResponse::ShutdownAck
                }
                DaemonRequest::KvPut { key, value } => {
                    match engine.store.kv_put(key, value).await {
                        Ok(()) => DaemonResponse::KvOk,
                        Err(e) => DaemonResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                DaemonRequest::KvGet { key } => {
                    if key == "__olem_debug_trigger_panic__" {
                        let panic_task = tokio::spawn(async move {
                            panic!("intentional test panic inside daemon request");
                            #[allow(unreachable_code)]
                            Ok::<Option<String>, anyhow::Error>(None)
                        });
                        match panic_task.await {
                            Ok(Ok(value)) => DaemonResponse::KvValue { value },
                            Ok(Err(e)) => DaemonResponse::Error {
                                message: e.to_string(),
                            },
                            Err(join_err) => {
                                let msg = if join_err.is_panic() {
                                    panic_payload_message(join_err.into_panic().as_ref())
                                } else {
                                    join_err.to_string()
                                };
                                tracing::error!("daemon request panicked: {msg}");
                                DaemonResponse::Error {
                                    message: format!("daemon request panicked: {msg}"),
                                }
                            }
                        }
                    } else {
                        match engine.store.kv_get(key).await {
                            Ok(value) => DaemonResponse::KvValue { value },
                            Err(e) => DaemonResponse::Error {
                                message: e.to_string(),
                            },
                        }
                    }
                }
                DaemonRequest::Explore(er) => {
                    let cancel = Arc::new(AtomicBool::new(false));
                    let eng_c = engine.clone();
                    let cancel_c = Arc::clone(&cancel);
                    let mut task = tokio::spawn(async move {
                        eng_c
                            .explore_with_session_cancellable(er, None, Some(cancel_c))
                            .await
                    });
                    let res = tokio::select! {
                        r = &mut task => Some(r),
                        peek = reader.fill_buf() => match peek {
                            Ok(buf) if !buf.is_empty() => Some(task.await),
                            _ => {
                                cancel.store(true, Ordering::Release);
                                None
                            }
                        }
                    };
                    match res {
                        Some(Ok(Ok(resp))) => DaemonResponse::Explore(resp),
                        Some(Ok(Err(e))) => DaemonResponse::Error {
                            message: e.to_string(),
                        },
                        Some(Err(join_err)) => {
                            let msg = if join_err.is_panic() {
                                panic_payload_message(join_err.into_panic().as_ref())
                            } else {
                                join_err.to_string()
                            };
                            tracing::error!("explore request panicked: {msg}");
                            DaemonResponse::Error {
                                message: format!("daemon request panicked: {msg}"),
                            }
                        }
                        None => return Ok(()),
                    }
                }
                DaemonRequest::ExploreSession {
                    session_id,
                    request,
                } => {
                    {
                        let mut g = lock_sessions(&sessions);
                        if let Some(rec) = g.get_mut(&session_id) {
                            rec.last_seen = now;
                        }
                    }
                    let cancel = Arc::new(AtomicBool::new(false));
                    let eng_c = engine.clone();
                    let sid_c = session_id.clone();
                    let cancel_c = Arc::clone(&cancel);
                    let mut task = tokio::spawn(async move {
                        eng_c
                            .explore_with_session_cancellable(request, Some(&sid_c), Some(cancel_c))
                            .await
                    });
                    let res = tokio::select! {
                        r = &mut task => Some(r),
                        peek = reader.fill_buf() => match peek {
                            Ok(buf) if !buf.is_empty() => Some(task.await),
                            _ => {
                                cancel.store(true, Ordering::Release);
                                None
                            }
                        }
                    };
                    match res {
                        Some(Ok(Ok(resp))) => DaemonResponse::Explore(resp),
                        Some(Ok(Err(e))) => DaemonResponse::Error {
                            message: e.to_string(),
                        },
                        Some(Err(join_err)) => {
                            let msg = if join_err.is_panic() {
                                panic_payload_message(join_err.into_panic().as_ref())
                            } else {
                                join_err.to_string()
                            };
                            tracing::error!("explore_session request panicked: {msg}");
                            DaemonResponse::Error {
                                message: format!("daemon request panicked: {msg}"),
                            }
                        }
                        None => return Ok(()),
                    }
                }
                DaemonRequest::Apply(ar) => {
                    let cancel = Arc::new(AtomicU8::new(crate::engine::APPLY_CANCEL_ARMED));
                    let eng_c = engine.clone();
                    let cancel_c = Arc::clone(&cancel);
                    let mut task =
                        tokio::spawn(
                            async move { eng_c.apply_cancellable(ar, Some(cancel_c)).await },
                        );
                    let res = tokio::select! {
                        r = &mut task => Some(r),
                        peek = reader.fill_buf() => match peek {
                            Ok(buf) if !buf.is_empty() => Some(task.await),
                            _ => {
                                if cancel
                                    .compare_exchange(
                                        crate::engine::APPLY_CANCEL_ARMED,
                                        crate::engine::APPLY_CANCELLED,
                                        Ordering::AcqRel,
                                        Ordering::Acquire,
                                    )
                                    .is_ok()
                                {
                                    None
                                } else {
                                    let _ = task.await;
                                    None
                                }
                            }
                        }
                    };
                    match res {
                        Some(Ok(Ok(resp))) => DaemonResponse::Apply(resp),
                        Some(Ok(Err(e))) => DaemonResponse::Error {
                            message: e.to_string(),
                        },
                        Some(Err(join_err)) => {
                            let msg = if join_err.is_panic() {
                                panic_payload_message(join_err.into_panic().as_ref())
                            } else {
                                join_err.to_string()
                            };
                            tracing::error!("apply request panicked: {msg}");
                            DaemonResponse::Error {
                                message: format!("daemon request panicked: {msg}"),
                            }
                        }
                        None => return Ok(()),
                    }
                }
                DaemonRequest::ApplyCommit(ar) => {
                    let cancel = Arc::new(AtomicU8::new(crate::engine::APPLY_CANCEL_ARMED));
                    let eng_c = engine.clone();
                    let cancel_c = Arc::clone(&cancel);
                    let mut task = tokio::spawn(async move {
                        eng_c
                            .apply_commit_only_cancellable(ar, Some(cancel_c))
                            .await
                    });
                    let res = tokio::select! {
                        r = &mut task => Some(r),
                        peek = reader.fill_buf() => match peek {
                            Ok(buf) if !buf.is_empty() => Some(task.await),
                            _ => {
                                if cancel
                                    .compare_exchange(
                                        crate::engine::APPLY_CANCEL_ARMED,
                                        crate::engine::APPLY_CANCELLED,
                                        Ordering::AcqRel,
                                        Ordering::Acquire,
                                    )
                                    .is_ok()
                                {
                                    None
                                } else {
                                    let _ = task.await;
                                    None
                                }
                            }
                        }
                    };
                    match res {
                        Some(Ok(Ok((op_id, response, post_apply_hashes, _)))) => {
                            DaemonResponse::ApplyCommitted {
                                op_id,
                                response,
                                post_apply_hashes,
                            }
                        }
                        Some(Ok(Err(e))) => DaemonResponse::Error {
                            message: e.to_string(),
                        },
                        Some(Err(join_err)) => {
                            let msg = if join_err.is_panic() {
                                panic_payload_message(join_err.into_panic().as_ref())
                            } else {
                                join_err.to_string()
                            };
                            tracing::error!("apply_commit request panicked: {msg}");
                            DaemonResponse::Error {
                                message: format!("daemon request panicked: {msg}"),
                            }
                        }
                        None => return Ok(()),
                    }
                }
                DaemonRequest::RecordOpVerify {
                    op_id,
                    verify_attempt,
                    verify_status,
                    verify_report,
                    error,
                } => {
                    let _ = engine
                        .record_op_verify_attempt(
                            &op_id,
                            verify_attempt,
                            verify_status,
                            verify_report,
                            error,
                        )
                        .await;
                    DaemonResponse::KvOk
                }
                DaemonRequest::GetOperation { op_id } => match engine.get_operation(&op_id).await {
                    Some((in_progress, response)) => DaemonResponse::Operation {
                        op_id,
                        found: true,
                        in_progress,
                        response: Some(response),
                    },
                    None => DaemonResponse::Operation {
                        op_id,
                        found: false,
                        in_progress: false,
                        response: None,
                    },
                },
                DaemonRequest::Verify(vr) => {
                    let op_id_opt = vr.op_id.clone();
                    let (verify_attempt, start_warn) = if let Some(ref oid) = op_id_opt {
                        match engine.begin_op_verify(oid).await {
                            crate::engine::VerifyStartOutcome::Allocated(n) => (Some(n), None),
                            crate::engine::VerifyStartOutcome::Unpersisted(w) => (None, Some(w)),
                            crate::engine::VerifyStartOutcome::Superseded
                            | crate::engine::VerifyStartOutcome::NotFound => (None, None),
                        }
                    } else {
                        (None, None)
                    };
                    let op_id_for_panic = op_id_opt.clone();
                    let start_warn_for_panic = start_warn.clone();
                    let eng_c = engine.clone();
                    let handle = tokio::spawn(async move {
                        let mut res = eng_c.verify(vr).await;
                        if let Some(oid) = op_id_opt {
                            match &mut res {
                                Ok(vresp) => {
                                    if let Some(att) = verify_attempt {
                                        let st = if vresp.tainted_by_concurrent_edit {
                                            VerifyStatus::TaintedByConcurrentEdit
                                        } else if vresp.passed {
                                            VerifyStatus::Passed
                                        } else if vresp.zero_tests_executed {
                                            VerifyStatus::UncoveredZeroTests
                                        } else {
                                            VerifyStatus::Failed
                                        };
                                        let persist_warn = eng_c
                                            .record_op_verify_attempt(
                                                &oid,
                                                Some(att),
                                                st,
                                                Some(vresp.clone()),
                                                None,
                                            )
                                            .await;
                                        vresp.persistence_warning = persist_warn;
                                    } else if let Some(sw) = start_warn {
                                        eng_c.clear_unallocated_verify_in_progress(&oid).await;
                                        vresp.persistence_warning = Some(sw);
                                    }
                                }
                                Err(e) => {
                                    if let Some(att) = verify_attempt {
                                        let msg = format!(
                                            "edits committed durably on disk (op_id={oid}), but inline verification failed: {e}; re-run olem_verify without re-applying edits"
                                        );
                                        let persist_warn = eng_c
                                            .record_op_verify_attempt(
                                                &oid,
                                                Some(att),
                                                VerifyStatus::InfraError,
                                                None,
                                                Some(msg),
                                            )
                                            .await;
                                        if let Some(pw) = persist_warn {
                                            *e = anyhow::anyhow!("{e}; {pw}");
                                        }
                                    } else if let Some(sw) = start_warn {
                                        eng_c.clear_unallocated_verify_in_progress(&oid).await;
                                        *e = anyhow::anyhow!("{e}; {sw}");
                                    }
                                }
                            }
                        }
                        res
                    });
                    match handle.await {
                        Ok(Ok(resp)) => DaemonResponse::Verify(resp),
                        Ok(Err(e)) => DaemonResponse::Error {
                            message: e.to_string(),
                        },
                        Err(e) => {
                            let mut msg = format!("verify worker panicked: {e}");
                            if let Some(oid) = op_id_for_panic {
                                if let Some(att) = verify_attempt {
                                    if let Some(pw) = engine
                                        .record_op_verify_attempt(
                                            &oid,
                                            Some(att),
                                            VerifyStatus::InfraError,
                                            None,
                                            Some(msg.clone()),
                                        )
                                        .await
                                    {
                                        msg = format!("{msg}; {pw}");
                                    }
                                } else if let Some(sw) = start_warn_for_panic {
                                    engine.clear_unallocated_verify_in_progress(&oid).await;
                                    msg = format!("{msg}; {sw}");
                                }
                            }
                            DaemonResponse::Error { message: msg }
                        }
                    }
                }
                DaemonRequest::Impact(ir) => {
                    let eng_c = engine.clone();
                    match tokio::spawn(async move { eng_c.impact(ir).await }).await {
                        Ok(Ok(resp)) => DaemonResponse::Impact(resp),
                        Ok(Err(e)) => DaemonResponse::Error {
                            message: e.to_string(),
                        },
                        Err(join_err) => {
                            let msg = if join_err.is_panic() {
                                panic_payload_message(join_err.into_panic().as_ref())
                            } else {
                                join_err.to_string()
                            };
                            tracing::error!("impact request panicked: {msg}");
                            DaemonResponse::Error {
                                message: format!("daemon request panicked: {msg}"),
                            }
                        }
                    }
                }
                DaemonRequest::CodeMode(cm) => {
                    let eng_c = engine.clone();
                    let sock_c = socket_path.clone();
                    match tokio::spawn(async move { eng_c.code_mode(cm, Some(&sock_c)).await })
                        .await
                    {
                        Ok(Ok(result)) => DaemonResponse::CodeMode { result },
                        Ok(Err(e)) => DaemonResponse::Error {
                            message: e.to_string(),
                        },
                        Err(join_err) => {
                            let msg = if join_err.is_panic() {
                                panic_payload_message(join_err.into_panic().as_ref())
                            } else {
                                join_err.to_string()
                            };
                            tracing::error!("code_mode request panicked: {msg}");
                            DaemonResponse::Error {
                                message: format!("daemon request panicked: {msg}"),
                            }
                        }
                    }
                }
            }
            }
            Err(e) => DaemonResponse::Error {
                message: format!("invalid daemon request JSON: {e}"),
            },
        };

        let mut encoded = serde_json::to_string(&response)?;
        encoded.push('\n');
        write_response(&mut write_half, encoded.as_bytes()).await?;

        if should_shutdown {
            let _ = shutdown_tx.send(true);
            shutdown_notify.notify_one();
            break;
        }
        if callback_only {
            break;
        }
    }

    Ok(())
}

pub struct DaemonClient;

impl DaemonClient {
    /// Two-phase apply: confirms durable edit commit first (`~3 ms`) to capture `op_id` and
    /// `EditStatus::Committed` before running optional verification. If verification times out
    /// or disconnects on the client side, returns `Ok(ApplyResponse)` preserving `Committed`,
    /// `op_id`, `files`, and `VerifyStatus::InfraError` rather than a generic timeout error.
    pub async fn apply_two_phase(
        socket_path: &Path,
        root: &Path,
        mut req: ApplyRequest,
    ) -> Result<ApplyResponse> {
        if req.worktree_root.is_none() {
            req.worktree_root = Some(root.to_path_buf());
        }
        let verify_scope = req.verify;
        let effective_root = req
            .worktree_root
            .clone()
            .unwrap_or_else(|| root.to_path_buf());

        let (op_id, mut response, post_apply_hashes) =
            match Self::send(socket_path, &DaemonRequest::ApplyCommit(req)).await? {
                DaemonResponse::ApplyCommitted {
                    op_id,
                    response,
                    post_apply_hashes,
                } => (op_id, response, post_apply_hashes),
                DaemonResponse::Error { message } => anyhow::bail!("{message}"),
                other => anyhow::bail!("unexpected daemon response: {other:?}"),
            };

        if response.edit_status == EditStatus::Committed
            && let Some(scope) = verify_scope
        {
            let (current_snap, current_plan) = if crate::engine::verify_status_and_scope_reusable(
                response.verify_status,
                response.verify_report.as_ref(),
                scope,
            ) {
                let prev_snap_id = response
                    .verify_report
                    .as_ref()
                    .map(|r| r.input_snapshot_id.clone())
                    .unwrap_or_default();
                let snap_root = effective_root.clone();
                let expected_keys: Vec<String> = post_apply_hashes.keys().cloned().collect();
                let changed_files: Vec<String> =
                    response.files.iter().map(|f| f.path.clone()).collect();
                tokio::task::spawn_blocking(move || {
                    let snap =
                        olem_verify::compute_input_snapshot_id(&snap_root, &expected_keys).ok();
                    let plan_id = if snap.as_deref() == Some(prev_snap_id.as_str()) {
                        let plan_req = VerifyRequest {
                            worktree_root: Some(snap_root.clone()),
                            scope,
                            changed_files,
                            commands: vec![],
                            ..Default::default()
                        };
                        olem_verify::compute_verify_plan_id(&snap_root, &snap_root, &plan_req)
                    } else {
                        None
                    };
                    (snap, plan_id)
                })
                .await
                .unwrap_or((None, None))
            } else {
                (None, None)
            };
            let already_verified = crate::engine::verify_satisfies_requested_scope(
                response.verify_status,
                response.verify_report.as_ref(),
                scope,
                current_snap.as_deref(),
                current_plan.as_deref(),
            );
            if !already_verified {
                let changed_files: Vec<String> =
                    response.files.iter().map(|f| f.path.clone()).collect();
                let vreq = VerifyRequest {
                    worktree_root: Some(effective_root),
                    scope,
                    changed_files,
                    commands: vec![],
                    expected_post_apply_hashes: post_apply_hashes,
                    op_id: Some(op_id.clone()),
                    client_env: olem_proto::capture_client_toolchain_env(),
                    ..Default::default()
                };
                let commit_warning = response.error.clone();
                let merge_warning = |msg: String| -> Option<String> {
                    match commit_warning.as_deref() {
                        Some(prev) if !prev.is_empty() => Some(format!("{prev}; {msg}")),
                        _ => Some(msg),
                    }
                };
                match Self::send(socket_path, &DaemonRequest::Verify(vreq)).await {
                    Ok(DaemonResponse::Verify(mut vresp)) => {
                        let persist_warn = vresp.persistence_warning.take();
                        response.verify_status = if vresp.tainted_by_concurrent_edit {
                            VerifyStatus::TaintedByConcurrentEdit
                        } else if vresp.passed {
                            VerifyStatus::Passed
                        } else if vresp.zero_tests_executed {
                            VerifyStatus::UncoveredZeroTests
                        } else {
                            VerifyStatus::Failed
                        };
                        response.error = match (commit_warning, persist_warn) {
                            (Some(a), Some(b)) if !a.is_empty() && !b.is_empty() => {
                                Some(format!("{a}; {b}"))
                            }
                            (Some(a), _) if !a.is_empty() => Some(a),
                            (_, Some(b)) if !b.is_empty() => Some(b),
                            _ => None,
                        };
                        response.verify_report = Some(vresp);
                    }
                    Ok(DaemonResponse::Error { message }) => {
                        response.verify_status = VerifyStatus::InfraError;
                        response.error = merge_warning(format!(
                            "edits committed durably on disk (op_id={op_id}), but inline verification failed: {message}; re-run olem_verify without re-applying edits"
                        ));
                        response.verify_report = None;
                    }
                    Ok(other) => {
                        response.verify_status = VerifyStatus::InfraError;
                        response.error = merge_warning(format!(
                            "edits committed durably on disk (op_id={op_id}), but received unexpected verification response: {other:?}"
                        ));
                        response.verify_report = None;
                    }
                    Err(err) => {
                        response.verify_status = VerifyStatus::InfraError;
                        response.error = merge_warning(format!(
                            "edits committed durably on disk (op_id={op_id}), but inline verification timed out or disconnected: {err}; query `olem status --op {op_id}` or re-run olem_verify without re-applying edits"
                        ));
                        response.verify_report = None;
                    }
                }
            }
        }

        Ok(response)
    }

    pub async fn send(socket_path: &Path, request: &DaemonRequest) -> Result<DaemonResponse> {
        let timeout_dur = timeout_for_request(request);
        tokio::time::timeout(timeout_dur, Self::send_inner(socket_path, request))
            .await
            .map_err(|_| {
                anyhow::anyhow!(
                    "daemon request timed out after {}s on {}",
                    timeout_dur.as_secs(),
                    socket_path.display()
                )
            })?
    }

    async fn send_on_stream(
        mut stream: IpcStream,
        request: &DaemonRequest,
    ) -> std::result::Result<(DaemonResponse, Option<IpcStream>), (anyhow::Error, bool)> {
        let mut encoded = serde_json::to_string(request).map_err(|err| (err.into(), false))?;
        encoded.push('\n');
        stream
            .write_all(encoded.as_bytes())
            .await
            .map_err(|err| (err.into(), true))?;
        stream.flush().await.map_err(|err| (err.into(), true))?;

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let n = match reader.read_line(&mut line).await {
            Ok(n) => n,
            Err(err) => return Err((err.into(), line.is_empty())),
        };
        if n == 0 {
            return Err((
                anyhow::anyhow!("daemon closed connection without replying"),
                true,
            ));
        }
        let resp: DaemonResponse = serde_json::from_str(line.trim())
            .context("failed to parse daemon response JSON")
            .map_err(|err| (err, false))?;
        let reusable = reader.buffer().is_empty().then(|| reader.into_inner());
        Ok((resp, reusable))
    }

    async fn send_inner(socket_path: &Path, request: &DaemonRequest) -> Result<DaemonResponse> {
        let stream = IpcStream::connect(socket_path).await?;
        let (resp, _) = Self::send_on_stream(stream, request)
            .await
            .map_err(|(err, _)| err)?;
        Ok(resp)
    }

    pub async fn ensure_running(olem_bin: &Path, root: &Path, socket_path: &Path) -> Result<()> {
        let repo = olem_proto::discover_repo(root);
        let candidate_sock = if socket_path == repo.default_ipc_endpoint() {
            repo.socket_path()
        } else if !endpoint_exists(socket_path)
            && let Some(disc) = repo.read_live_daemon_discovery()
        {
            PathBuf::from(disc.endpoint)
        } else {
            socket_path.to_path_buf()
        };

        match Self::send(&candidate_sock, &DaemonRequest::Ping).await {
            Ok(DaemonResponse::Pong {
                version,
                protocol_version,
                ..
            }) => {
                if version == env!("CARGO_PKG_VERSION")
                    && protocol_version == DAEMON_PROTOCOL_VERSION
                {
                    return Ok(());
                }
                // Version or protocol changed: gracefully retire the outdated daemon even if idle MCP
                // sessions remain attached; clients auto-reconnect transparently via `DaemonClient`.
                let _ = Self::send(&candidate_sock, &DaemonRequest::Shutdown).await;
                for _ in 0..75 {
                    if Self::send(&candidate_sock, &DaemonRequest::Ping)
                        .await
                        .is_err()
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
            Ok(DaemonResponse::Error { message }) if is_daemon_busy_message(&message) => {
                // Daemon is alive and explicitly reported overload — never spawn a duplicate.
                anyhow::bail!("{message}");
            }
            _ => {}
        }

        olem_proto::spawn_detached_daemon(olem_bin, root, socket_path, &repo.daemon_log_path())?;

        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            let poll_sock = if socket_path == repo.default_ipc_endpoint() {
                repo.socket_path()
            } else {
                socket_path.to_path_buf()
            };
            match Self::send(&poll_sock, &DaemonRequest::Ping).await {
                Ok(DaemonResponse::Pong { .. }) => return Ok(()),
                Ok(DaemonResponse::Error { message }) if is_daemon_busy_message(&message) => {
                    return Ok(());
                }
                _ => {}
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        anyhow::bail!(
            "timed out waiting for olem daemon on {}",
            socket_path.display()
        );
    }

    pub async fn shutdown_if_running(socket_path: &Path) {
        if endpoint_exists(socket_path) {
            let _ = Self::send(socket_path, &DaemonRequest::Shutdown).await;
        }
    }

    pub fn is_recoverable_transport_error(err: &anyhow::Error) -> bool {
        for cause in err.chain() {
            if let Some(io_err) = cause.downcast_ref::<std::io::Error>()
                && matches!(
                    io_err.kind(),
                    std::io::ErrorKind::NotFound
                        | std::io::ErrorKind::ConnectionRefused
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::UnexpectedEof
                )
            {
                return true;
            }
        }
        let msg = err.to_string();
        msg.contains("failed to connect to daemon socket")
            || msg.contains("daemon closed connection without replying")
    }
}

#[derive(Default)]
struct ConnectionRecovery {
    generation: AtomicU64,
    result: tokio::sync::Mutex<Option<std::result::Result<(), String>>>,
}

impl ConnectionRecovery {
    #[cfg(test)]
    async fn recover<F, Fut>(&self, observed: u64, recovery: F) -> Result<()>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<()>>,
    {
        self.recover_with_probe(observed, || async { true }, recovery)
            .await
    }

    async fn recover_with_probe<P, PFut, F, Fut>(
        &self,
        observed: u64,
        is_alive: P,
        recovery: F,
    ) -> Result<()>
    where
        P: FnOnce() -> PFut,
        PFut: std::future::Future<Output = bool>,
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<()>>,
    {
        let mut result = self.result.lock().await;
        let current_gen = self.generation.load(Ordering::Acquire);
        let should_run = if current_gen == observed {
            true
        } else {
            // Another caller bumped generation since `observed`; if that recovery succeeded,
            // verify the recovered endpoint is still alive so a back-to-back double crash
            // never skips recovery and fails replay against an already-dead daemon.
            matches!(result.as_ref(), Some(Ok(()))) && !is_alive().await
        };
        if should_run {
            *result = Some(recovery().await.map_err(|err| format!("{err:#}")));
            self.generation.fetch_add(1, Ordering::Release);
        }
        match result.as_ref() {
            Some(Ok(())) => Ok(()),
            Some(Err(message)) => anyhow::bail!("{message}"),
            None => anyhow::bail!("daemon recovery did not complete"),
        }
    }
}

#[derive(Clone)]
struct CachedEndpoint {
    #[allow(dead_code)]
    repo: olem_proto::RepoIdentity,
    endpoint: PathBuf,
    verified_at: Instant,
}

struct PooledIpcStream {
    endpoint: PathBuf,
    generation: u64,
    stream: IpcStream,
    idle_since: Instant,
}

fn replayable_request(request: &DaemonRequest) -> std::borrow::Cow<'_, DaemonRequest> {
    let mut request = std::borrow::Cow::Borrowed(request);
    if matches!(request.as_ref(), DaemonRequest::Apply(req) | DaemonRequest::ApplyCommit(req)
        if req.op_id.as_deref().is_none_or(|id| id.trim().is_empty()))
        && let DaemonRequest::Apply(req) | DaemonRequest::ApplyCommit(req) = request.to_mut()
    {
        req.op_id = Some(next_client_op_id());
    }
    request
}

/// Auto-reconnecting session client used by long-lived MCP hosts so daemon exits (`olem stop`,
/// idle shutdowns, or restarts) automatically re-spawn the daemon, re-attach the session, and
/// replay the in-flight request (with `op_id` idempotency on `ApplyCommit`).
#[derive(Clone)]
pub struct DaemonSessionClient {
    pub root: PathBuf,
    pub socket_path: PathBuf,
    pub olem_bin: Option<PathBuf>,
    pub session_id: String,
    pub client_pid: Option<u32>,
    pub parent_pid: Option<u32>,
    pub host_session_id: Option<String>,
    recovery: Arc<ConnectionRecovery>,
    endpoint_cache: Arc<Mutex<Option<CachedEndpoint>>>,
    idle_stream: Arc<Mutex<Option<PooledIpcStream>>>,
}

impl DaemonSessionClient {
    pub fn new(
        root: PathBuf,
        socket_path: PathBuf,
        olem_bin: Option<PathBuf>,
        session_id: String,
        client_pid: Option<u32>,
        parent_pid: Option<u32>,
        host_session_id: Option<String>,
    ) -> Self {
        Self {
            root,
            socket_path,
            olem_bin,
            session_id,
            client_pid,
            parent_pid,
            host_session_id,
            recovery: Arc::new(ConnectionRecovery::default()),
            endpoint_cache: Arc::new(Mutex::new(None)),
            idle_stream: Arc::new(Mutex::new(None)),
        }
    }

    fn resolve_endpoint_uncached(&self) -> (olem_proto::RepoIdentity, PathBuf) {
        let repo = olem_proto::discover_repo(&self.root);
        let endpoint = if self.socket_path == repo.default_ipc_endpoint() {
            repo.socket_path()
        } else if let Some(disc) = repo.read_live_daemon_discovery() {
            if !endpoint_exists(&self.socket_path) {
                PathBuf::from(disc.endpoint)
            } else {
                self.socket_path.clone()
            }
        } else {
            self.socket_path.clone()
        };
        (repo, endpoint)
    }

    fn resolve_endpoint(&self) -> (Option<olem_proto::RepoIdentity>, PathBuf) {
        {
            let guard = self
                .endpoint_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(ref cached) = *guard
                && cached.verified_at.elapsed() < ENDPOINT_CACHE_TTL
            {
                return (None, cached.endpoint.clone());
            }
        }
        let (repo, endpoint) = self.resolve_endpoint_uncached();
        (Some(repo), endpoint)
    }

    fn record_verified_endpoint(&self, repo: Option<olem_proto::RepoIdentity>, endpoint: &Path) {
        let Some(repo) = repo else {
            return;
        };
        self.seed_verified_endpoint(repo, endpoint.to_path_buf());
    }

    pub(crate) fn seed_verified_endpoint(&self, repo: olem_proto::RepoIdentity, endpoint: PathBuf) {
        let mut guard = self
            .endpoint_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *guard = Some(CachedEndpoint {
            repo,
            endpoint,
            verified_at: Instant::now(),
        });
    }

    fn invalidate_cached_endpoint(&self) {
        let mut guard = self
            .endpoint_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *guard = None;
    }

    pub(crate) fn clear_pooled_stream(&self) {
        let mut guard = self.idle_stream.lock().unwrap_or_else(|e| e.into_inner());
        *guard = None;
    }

    fn clear_pooled_stream_if_generation_ne(&self, current_gen: u64) {
        let mut guard = self.idle_stream.lock().unwrap_or_else(|e| e.into_inner());
        if guard
            .as_ref()
            .is_some_and(|pooled| pooled.generation != current_gen)
        {
            *guard = None;
        }
    }

    fn clear_pooled_stream_for_generation(&self, stale_gen: u64) {
        let mut guard = self.idle_stream.lock().unwrap_or_else(|e| e.into_inner());
        if guard
            .as_ref()
            .is_some_and(|pooled| pooled.generation == stale_gen)
        {
            *guard = None;
        }
    }

    fn take_pooled_stream(&self, endpoint: &Path, generation: u64) -> Option<IpcStream> {
        let mut guard = self.idle_stream.lock().unwrap_or_else(|e| e.into_inner());
        let pooled = guard.take()?;
        if pooled.endpoint == endpoint
            && pooled.generation == generation
            && pooled.idle_since.elapsed() < IDLE_STREAM_TTL
        {
            Some(pooled.stream)
        } else {
            None
        }
    }

    fn maybe_return_pooled_stream(
        &self,
        endpoint: &Path,
        generation: u64,
        request: &DaemonRequest,
        resp: &DaemonResponse,
        reusable: Option<IpcStream>,
    ) {
        if matches!(
            request,
            DaemonRequest::DetachSession { .. } | DaemonRequest::Shutdown
        ) || matches!(resp, DaemonResponse::ShutdownAck)
        {
            self.clear_pooled_stream();
            return;
        }
        if matches!(resp, DaemonResponse::Error { message } if is_daemon_busy_message(message)) {
            return;
        }
        let Some(stream) = reusable else {
            return;
        };
        if self.recovery.generation.load(Ordering::Acquire) != generation {
            return;
        }
        let mut guard = self.idle_stream.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(PooledIpcStream {
            endpoint: endpoint.to_path_buf(),
            generation,
            stream,
            idle_since: Instant::now(),
        });
    }

    async fn send_once(
        &self,
        endpoint: &Path,
        generation: u64,
        request: &DaemonRequest,
    ) -> Result<DaemonResponse> {
        if let Some(stream) = self.take_pooled_stream(endpoint, generation) {
            match DaemonClient::send_on_stream(stream, request).await {
                Ok((resp, reusable)) => {
                    self.maybe_return_pooled_stream(endpoint, generation, request, &resp, reusable);
                    return Ok(resp);
                }
                Err((err, true)) if DaemonClient::is_recoverable_transport_error(&err) => {
                    // Idle pooled stream hit stale EOF/reset before reading response bytes:
                    // transparently retry once on a fresh connection.
                }
                Err((err, _)) => return Err(err),
            }
        }
        let stream = IpcStream::connect(endpoint).await?;
        let (resp, reusable) = DaemonClient::send_on_stream(stream, request)
            .await
            .map_err(|(err, _)| err)?;
        self.maybe_return_pooled_stream(endpoint, generation, request, &resp, reusable);
        Ok(resp)
    }

    pub async fn send(&self, request: &DaemonRequest) -> Result<DaemonResponse> {
        let timeout = timeout_for_request(request);
        let request = replayable_request(request);
        self.send_with_timeout(&request, timeout).await
    }

    async fn send_with_timeout(
        &self,
        request: &DaemonRequest,
        timeout: Duration,
    ) -> Result<DaemonResponse> {
        tokio::time::timeout(timeout, self.send_with_recovery(request))
            .await
            .map_err(|_| {
                anyhow::anyhow!(
                    "daemon request timed out after {}s on {}",
                    timeout.as_secs(),
                    self.socket_path.display(),
                )
            })?
    }

    async fn send_with_recovery(&self, request: &DaemonRequest) -> Result<DaemonResponse> {
        let observed = self.recovery.generation.load(Ordering::Acquire);
        let (uncached_repo, initial_ep) = self.resolve_endpoint();
        match self.send_once(&initial_ep, observed, request).await {
            Ok(resp) => {
                self.record_verified_endpoint(uncached_repo, &initial_ep);
                Ok(resp)
            }
            Err(first_err) => {
                self.invalidate_cached_endpoint();
                self.clear_pooled_stream_for_generation(observed);
                let Some(ref bin) = self.olem_bin else {
                    if uncached_repo.is_none()
                        && DaemonClient::is_recoverable_transport_error(&first_err)
                    {
                        let (fresh_repo, fresh_ep) = self.resolve_endpoint_uncached();
                        if fresh_ep != initial_ep {
                            let resp = self.send_once(&fresh_ep, observed, request).await?;
                            self.record_verified_endpoint(Some(fresh_repo), &fresh_ep);
                            return Ok(resp);
                        }
                    }
                    return Err(first_err);
                };
                if !DaemonClient::is_recoverable_transport_error(&first_err) {
                    return Err(first_err);
                }
                self.recovery
                    .recover_with_probe(
                        observed,
                        || async {
                            let (probe_repo, probe_ep) = self.resolve_endpoint_uncached();
                            match DaemonClient::send(&probe_ep, &DaemonRequest::Ping).await {
                                Ok(DaemonResponse::Pong { .. }) => {
                                    self.seed_verified_endpoint(probe_repo, probe_ep);
                                    true
                                }
                                Ok(DaemonResponse::Error { message })
                                    if is_daemon_busy_message(&message) =>
                                {
                                    true
                                }
                                _ => false,
                            }
                        },
                        || async {
                            self.clear_pooled_stream();
                            self.invalidate_cached_endpoint();
                            let (_, desired_ep) = self.resolve_endpoint_uncached();
                            DaemonClient::ensure_running(bin, &self.root, &desired_ep).await?;
                            let (active_repo, active_ep) = self.resolve_endpoint_uncached();
                            match DaemonClient::send(
                                &active_ep,
                                &DaemonRequest::AttachSession {
                                    session_id: self.session_id.clone(),
                                    worktree_root: self.root.clone(),
                                    client_pid: self.client_pid,
                                    parent_pid: self.parent_pid,
                                    host_session_id: self.host_session_id.clone(),
                                },
                            )
                            .await?
                            {
                                DaemonResponse::SessionAck { .. } => {
                                    self.seed_verified_endpoint(active_repo, active_ep);
                                    Ok(())
                                }
                                DaemonResponse::Error { message } => anyhow::bail!("{message}"),
                                other => {
                                    anyhow::bail!("unexpected daemon attach response: {other:?}")
                                }
                            }
                        },
                    )
                    .await?;
                let new_gen = self.recovery.generation.load(Ordering::Acquire);
                self.clear_pooled_stream_if_generation_ne(new_gen);
                let (replay_repo, replay_ep) = self.resolve_endpoint();
                match self.send_once(&replay_ep, new_gen, request).await {
                    Ok(resp) => {
                        self.record_verified_endpoint(replay_repo, &replay_ep);
                        Ok(resp)
                    }
                    Err(err) => {
                        self.invalidate_cached_endpoint();
                        self.clear_pooled_stream_for_generation(new_gen);
                        Err(err)
                    }
                }
            }
        }
    }

    pub async fn apply_two_phase(&self, mut req: ApplyRequest) -> Result<ApplyResponse> {
        req.worktree_root = Some(self.root.clone());
        if req.op_id.as_deref().is_none_or(|s| s.trim().is_empty()) {
            req.op_id = Some(next_client_op_id());
        }
        let verify_scope = req.verify;
        let effective_root = self.root.clone();

        let (op_id, mut response, post_apply_hashes) =
            match self.send(&DaemonRequest::ApplyCommit(req)).await? {
                DaemonResponse::ApplyCommitted {
                    op_id,
                    response,
                    post_apply_hashes,
                } => (op_id, response, post_apply_hashes),
                DaemonResponse::Error { message } => anyhow::bail!("{message}"),
                other => anyhow::bail!("unexpected daemon response: {other:?}"),
            };

        if response.edit_status == EditStatus::Committed
            && let Some(scope) = verify_scope
        {
            let (current_snap, current_plan) = if crate::engine::verify_status_and_scope_reusable(
                response.verify_status,
                response.verify_report.as_ref(),
                scope,
            ) {
                let prev_snap_id = response
                    .verify_report
                    .as_ref()
                    .map(|r| r.input_snapshot_id.clone())
                    .unwrap_or_default();
                let snap_root = effective_root.clone();
                let expected_keys: Vec<String> = post_apply_hashes.keys().cloned().collect();
                let changed_files: Vec<String> =
                    response.files.iter().map(|f| f.path.clone()).collect();
                tokio::task::spawn_blocking(move || {
                    let snap =
                        olem_verify::compute_input_snapshot_id(&snap_root, &expected_keys).ok();
                    let plan_id = if snap.as_deref() == Some(prev_snap_id.as_str()) {
                        let plan_req = VerifyRequest {
                            worktree_root: Some(snap_root.clone()),
                            scope,
                            changed_files,
                            commands: vec![],
                            ..Default::default()
                        };
                        olem_verify::compute_verify_plan_id(&snap_root, &snap_root, &plan_req)
                    } else {
                        None
                    };
                    (snap, plan_id)
                })
                .await
                .unwrap_or((None, None))
            } else {
                (None, None)
            };
            let already_verified = crate::engine::verify_satisfies_requested_scope(
                response.verify_status,
                response.verify_report.as_ref(),
                scope,
                current_snap.as_deref(),
                current_plan.as_deref(),
            );
            if !already_verified {
                let changed_files: Vec<String> =
                    response.files.iter().map(|f| f.path.clone()).collect();
                let vreq = VerifyRequest {
                    worktree_root: Some(effective_root),
                    scope,
                    changed_files,
                    commands: vec![],
                    expected_post_apply_hashes: post_apply_hashes,
                    op_id: Some(op_id.clone()),
                    client_env: olem_proto::capture_client_toolchain_env(),
                    ..Default::default()
                };
                let commit_warning = response.error.clone();
                let merge_warning = |msg: String| -> Option<String> {
                    match commit_warning.as_deref() {
                        Some(prev) if !prev.is_empty() => Some(format!("{prev}; {msg}")),
                        _ => Some(msg),
                    }
                };
                match self.send(&DaemonRequest::Verify(vreq)).await {
                    Ok(DaemonResponse::Verify(mut vresp)) => {
                        let persist_warn = vresp.persistence_warning.take();
                        response.verify_status = if vresp.tainted_by_concurrent_edit {
                            VerifyStatus::TaintedByConcurrentEdit
                        } else if vresp.passed {
                            VerifyStatus::Passed
                        } else if vresp.zero_tests_executed {
                            VerifyStatus::UncoveredZeroTests
                        } else {
                            VerifyStatus::Failed
                        };
                        response.error = match (commit_warning, persist_warn) {
                            (Some(a), Some(b)) if !a.is_empty() && !b.is_empty() => {
                                Some(format!("{a}; {b}"))
                            }
                            (Some(a), _) if !a.is_empty() => Some(a),
                            (_, Some(b)) if !b.is_empty() => Some(b),
                            _ => None,
                        };
                        response.verify_report = Some(vresp);
                    }
                    Ok(DaemonResponse::Error { message }) => {
                        response.verify_status = VerifyStatus::InfraError;
                        response.error = merge_warning(format!(
                            "edits committed durably on disk (op_id={op_id}), but inline verification failed: {message}; re-run olem_verify without re-applying edits"
                        ));
                        response.verify_report = None;
                    }
                    Ok(other) => {
                        response.verify_status = VerifyStatus::InfraError;
                        response.error = merge_warning(format!(
                            "edits committed durably on disk (op_id={op_id}), but received unexpected verification response: {other:?}"
                        ));
                        response.verify_report = None;
                    }
                    Err(err) => {
                        response.verify_status = VerifyStatus::InfraError;
                        response.error = merge_warning(format!(
                            "edits committed durably on disk (op_id={op_id}), but inline verification timed out or disconnected: {err}; query `olem status --op {op_id}` or re-run olem_verify without re-applying edits"
                        ));
                        response.verify_report = None;
                    }
                }
            }
        }

        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use tempfile::tempdir;

    #[tokio::test]
    async fn request_frames_bound_bytes_and_partial_read_time() {
        let mut oversized = BufReader::new(&b"123456789"[..]);
        assert_eq!(
            read_request_frame(&mut oversized, 8, Duration::from_secs(1))
                .await
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData
        );
        let mut exact = BufReader::new(&b"1234567\nnext\n"[..]);
        assert_eq!(
            read_request_frame(&mut exact, 8, Duration::from_secs(1))
                .await
                .unwrap()
                .as_deref(),
            Some("1234567\n")
        );
        assert_eq!(
            read_request_frame(&mut exact, 8, Duration::from_secs(1))
                .await
                .unwrap()
                .as_deref(),
            Some("next\n")
        );
        assert!(
            read_request_frame(&mut exact, 8, Duration::from_secs(1))
                .await
                .unwrap()
                .is_none()
        );
        let mut invalid = BufReader::new(&b"\xff\n"[..]);
        assert_eq!(
            read_request_frame(&mut invalid, 8, Duration::from_secs(1))
                .await
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData
        );
        let (mut writer, reader) = tokio::io::duplex(64);
        writer.write_all(b"{\"op\":").await.unwrap();
        let mut reader = BufReader::new(reader);
        assert_eq!(
            read_request_frame(&mut reader, 1024, Duration::from_millis(20))
                .await
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::TimedOut
        );
    }

    #[tokio::test]
    async fn request_frames_accept_large_apply_and_do_not_time_business_work() {
        let request = DaemonRequest::ApplyCommit(ApplyRequest {
            edits: vec![olem_proto::FileEdit::CreateFile {
                path: "large.txt".into(),
                create: "x".repeat(9 * 1024 * 1024),
                overwrite: false,
            }],
            ..Default::default()
        });
        let mut encoded = serde_json::to_vec(&request).unwrap();
        encoded.push(b'\n');
        let mut reader = BufReader::new(encoded.as_slice());
        let frame = read_request_frame(
            &mut reader,
            DEFAULT_MAX_REQUEST_FRAME_BYTES,
            REQUEST_FRAME_TIMEOUT,
        )
        .await
        .unwrap()
        .unwrap();
        assert!(matches!(
            serde_json::from_str::<DaemonRequest>(&frame).unwrap(),
            DaemonRequest::ApplyCommit(_)
        ));
        let (mut writer, reader) = tokio::io::duplex(64);
        writer.write_all(b"{\"op\":\"ping\"}\n").await.unwrap();
        let mut reader = BufReader::new(reader);
        read_request_frame(&mut reader, 64, Duration::from_millis(20))
            .await
            .unwrap()
            .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        writer.write_all(b"{\"op\":\"status\"}\n").await.unwrap();
        assert!(
            read_request_frame(&mut reader, 64, Duration::from_millis(20))
                .await
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn maintenance_is_singleflight_nonblocking_and_drains_on_shutdown() {
        let mut maintenance = BackgroundMaintenance::default();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let completed = Arc::new(AtomicBool::new(false));
        let done = completed.clone();
        assert!(maintenance.start(async move {
            release_rx.await.unwrap();
            tokio::task::spawn_blocking(move || done.store(true, Ordering::Release))
                .await
                .unwrap();
        }));
        assert!(!maintenance.start(async { panic!("duplicate maintenance") }));
        assert_eq!(tokio::task::spawn(async { 42 }).await.unwrap(), 42);
        let mut finish = Box::pin(maintenance.finish());
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut finish)
                .await
                .is_err()
        );
        release_tx.send(()).unwrap();
        finish.await;
        assert!(completed.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn recovery_shares_success_and_failure_per_generation() {
        let recovery = Arc::new(ConnectionRecovery::default());
        let calls = Arc::new(AtomicUsize::new(0));
        for generation in 0..2 {
            let mut tasks = Vec::new();
            for _ in 0..16 {
                let recovery = recovery.clone();
                let calls = calls.clone();
                tasks.push(tokio::spawn(async move {
                    recovery
                        .recover(generation, || async {
                            calls.fetch_add(1, Ordering::Relaxed);
                            tokio::task::yield_now().await;
                            if generation == 1 {
                                anyhow::bail!("recovery failed");
                            }
                            Ok(())
                        })
                        .await
                }));
            }
            for task in tasks {
                assert_eq!(task.await.unwrap().is_ok(), generation == 0);
            }
        }
        assert_eq!(calls.load(Ordering::Relaxed), 2);
        assert_eq!(recovery.generation.load(Ordering::Acquire), 2);
    }

    #[test]
    fn apply_replay_assigns_once_and_preserves_explicit_op_ids() {
        for request in [
            DaemonRequest::Apply(ApplyRequest::default()),
            DaemonRequest::ApplyCommit(ApplyRequest::default()),
        ] {
            let replay = replayable_request(&request);
            let again = replayable_request(&replay);
            let (DaemonRequest::Apply(req) | DaemonRequest::ApplyCommit(req)) = replay.as_ref()
            else {
                panic!()
            };
            assert!(req.op_id.as_deref().is_some_and(|id| !id.is_empty()));
            assert_eq!(
                serde_json::to_string(replay.as_ref()).unwrap(),
                serde_json::to_string(again.as_ref()).unwrap()
            );
        }
        let request = DaemonRequest::ApplyCommit(ApplyRequest {
            op_id: Some("explicit".into()),
            ..Default::default()
        });
        assert!(matches!(
            replayable_request(&request),
            std::borrow::Cow::Borrowed(_)
        ));
    }

    #[tokio::test]
    async fn session_deadline_includes_recovery_wait() {
        let dir = tempdir().unwrap();
        let socket = dir.path().join("deadline.sock");
        let mut listener = IpcListener::bind(&socket).unwrap();
        let server = tokio::spawn(async move {
            let stream = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
        });
        let client = DaemonSessionClient::new(
            dir.path().into(),
            socket.clone(),
            Some(PathBuf::from("unused-test-binary")),
            "session".into(),
            None,
            None,
            None,
        );
        let guard = client.recovery.result.lock().await;
        let error = client
            .send_with_timeout(&DaemonRequest::Ping, Duration::from_millis(100))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("timed out"));
        assert_eq!(client.recovery.generation.load(Ordering::Acquire), 0);
        drop(guard);
        server.await.unwrap();
        cleanup_endpoint_file(&socket);
    }

    #[tokio::test]
    async fn session_replays_do_not_hold_recovery_lock() {
        let dir = tempdir().unwrap();
        let socket = dir.path().join("mock.sock");
        let mut listener = IpcListener::bind(&socket).unwrap();
        let first_requests = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let attaches = Arc::new(AtomicUsize::new(0));
        let release_slow = Arc::new(Notify::new());
        let slow_started = Arc::new(Notify::new());
        let attach_count = attaches.clone();
        let release = release_slow.clone();
        let started = slow_started.clone();
        let server = tokio::spawn(async move {
            let mut handlers = tokio::task::JoinSet::new();
            loop {
                let stream = listener.accept().await.unwrap();
                let first_requests = first_requests.clone();
                let barrier = barrier.clone();
                let attaches = attach_count.clone();
                let release = release.clone();
                let started = started.clone();
                handlers.spawn(async move {
                    let mut reader = BufReader::new(stream);
                    let mut line = String::new();
                    reader.read_line(&mut line).await.unwrap();
                    let request: DaemonRequest = serde_json::from_str(&line).unwrap();
                    let response = match request {
                        DaemonRequest::KvGet { key } => {
                            if first_requests.fetch_add(1, Ordering::Relaxed) < 2 {
                                barrier.wait().await;
                                return;
                            }
                            if key == "slow" {
                                started.notify_one();
                                release.notified().await;
                            } else {
                                started.notified().await;
                            }
                            DaemonResponse::KvValue { value: Some(key) }
                        }
                        DaemonRequest::Ping => DaemonResponse::Pong {
                            pid: std::process::id(),
                            repo_id: "mock".into(),
                            worktree_root: PathBuf::new(),
                            version: env!("CARGO_PKG_VERSION").into(),
                            protocol_version: DAEMON_PROTOCOL_VERSION,
                        },
                        DaemonRequest::AttachSession { .. } => {
                            attaches.fetch_add(1, Ordering::Relaxed);
                            DaemonResponse::SessionAck { active_sessions: 1 }
                        }
                        _ => panic!("unexpected mock request"),
                    };
                    let mut encoded = serde_json::to_vec(&response).unwrap();
                    encoded.push(b'\n');
                    reader.get_mut().write_all(&encoded).await.unwrap();
                });
            }
        });
        let client = DaemonSessionClient::new(
            dir.path().into(),
            socket.clone(),
            Some(PathBuf::from("unused-test-binary")),
            "session".into(),
            None,
            None,
            None,
        );
        let slow_client = client.clone();
        let slow = tokio::spawn(async move {
            slow_client
                .send(&DaemonRequest::KvGet { key: "slow".into() })
                .await
        });
        let fast = tokio::time::timeout(
            Duration::from_secs(2),
            client.send(&DaemonRequest::KvGet { key: "fast".into() }),
        )
        .await;
        release_slow.notify_one();
        let slow_result = slow.await.unwrap();
        server.abort();
        let _ = server.await;
        cleanup_endpoint_file(&socket);
        assert!(
            matches!(fast.unwrap().unwrap(), DaemonResponse::KvValue { value: Some(value) } if value == "fast")
        );
        assert!(slow_result.is_ok());
        assert_eq!(attaches.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn daemon_uds_protocol_persists_data_and_survives_multi_host_detach_across_worktrees() {
        let dir = tempdir().unwrap();
        let main_ws = dir.path().join("main");
        let linked_ws = dir.path().join("linked");
        std::fs::create_dir_all(&main_ws).unwrap();

        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&main_ws)
            .status()
            .unwrap();
        Command::new("git")
            .args(["config", "user.name", "T"])
            .current_dir(&main_ws)
            .status()
            .unwrap();
        Command::new("git")
            .args(["config", "user.email", "t@t"])
            .current_dir(&main_ws)
            .status()
            .unwrap();
        std::fs::write(main_ws.join("f.rs"), "pub fn main_fn() {}\n").unwrap();
        Command::new("git")
            .args(["add", "."])
            .current_dir(&main_ws)
            .status()
            .unwrap();
        Command::new("git")
            .args(["commit", "-q", "-m", "init"])
            .current_dir(&main_ws)
            .status()
            .unwrap();
        Command::new("git")
            .args([
                "worktree",
                "add",
                "-q",
                "-b",
                "wt",
                linked_ws.to_str().unwrap(),
            ])
            .current_dir(&main_ws)
            .status()
            .unwrap();

        // Start daemon from `.git`-file linked worktree!
        assert!(linked_ws.join(".git").is_file());
        let sock = dir.path().join("shared.sock");

        {
            let engine = OlemEngine::open(&linked_ws).unwrap();
            let server = DaemonServer::new(engine, sock.clone());
            let handle = tokio::spawn(async move { server.serve().await });

            for _ in 0..50 {
                if DaemonClient::send(&sock, &DaemonRequest::Ping)
                    .await
                    .is_ok()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }

            // Contender daemon from main worktree must exit immediately due to shared LeaderLock!
            let contender = OlemEngine::open(&main_ws).unwrap();
            let contender_srv = DaemonServer::new(contender, dir.path().join("other.sock"));
            contender_srv.serve().await.unwrap();

            // Attach two hosts simultaneously (Host 1 on main, Host 2 on linked worktree)
            let ack1 = DaemonClient::send(
                &sock,
                &DaemonRequest::AttachSession {
                    session_id: "host-claude".into(),
                    worktree_root: main_ws.clone(),
                    client_pid: Some(std::process::id()),
                    parent_pid: None,
                    host_session_id: None,
                },
            )
            .await
            .unwrap();
            assert!(matches!(
                ack1,
                DaemonResponse::SessionAck { active_sessions: 1 }
            ));

            let ack2 = DaemonClient::send(
                &sock,
                &DaemonRequest::AttachSession {
                    session_id: "host-agy".into(),
                    worktree_root: linked_ws.clone(),
                    client_pid: Some(std::process::id()),
                    parent_pid: None,
                    host_session_id: None,
                },
            )
            .await
            .unwrap();
            assert!(matches!(
                ack2,
                DaemonResponse::SessionAck { active_sessions: 2 }
            ));

            // Attach a session with an already-dead child PID and verify `Status` immediately reaps it!
            let mut dead_child = Command::new("true").spawn().unwrap();
            let dead_pid = dead_child.id();
            let _ = dead_child.wait();
            let _ = DaemonClient::send(
                &sock,
                &DaemonRequest::AttachSession {
                    session_id: "dead-zombie-session".into(),
                    worktree_root: main_ws.clone(),
                    client_pid: Some(dead_pid),
                    parent_pid: None,
                    host_session_id: None,
                },
            )
            .await
            .unwrap();
            let st = DaemonClient::send(&sock, &DaemonRequest::Status)
                .await
                .unwrap();
            match st {
                DaemonResponse::Status {
                    active_sessions, ..
                } => {
                    assert_eq!(
                        active_sessions, 2,
                        "dead client PID must be reaped immediately on Status"
                    );
                }
                other => panic!("unexpected status: {other:?}"),
            }

            // Host 1 exits/detaches -> daemon MUST stay alive serving Host 2!
            let det1 = DaemonClient::send(
                &sock,
                &DaemonRequest::DetachSession {
                    session_id: "host-claude".into(),
                },
            )
            .await
            .unwrap();
            assert!(matches!(
                det1,
                DaemonResponse::SessionAck { active_sessions: 1 }
            ));

            let put = DaemonClient::send(
                &sock,
                &DaemonRequest::KvPut {
                    key: "m2_01_shared".into(),
                    value: "alive_after_host1_exit".into(),
                },
            )
            .await
            .unwrap();
            assert!(matches!(put, DaemonResponse::KvOk));

            let _ = DaemonClient::send(&sock, &DaemonRequest::Shutdown).await;
            handle.await.unwrap().unwrap();
        }

        // Restart from main worktree and confirm persisted WAL state!
        {
            let engine2 = OlemEngine::open(&main_ws).unwrap();
            let server2 = DaemonServer::new(engine2, sock.clone());
            let handle2 = tokio::spawn(async move { server2.serve().await });

            for _ in 0..50 {
                if DaemonClient::send(&sock, &DaemonRequest::Ping)
                    .await
                    .is_ok()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }

            let val = DaemonClient::send(
                &sock,
                &DaemonRequest::KvGet {
                    key: "m2_01_shared".into(),
                },
            )
            .await
            .unwrap();
            match val {
                DaemonResponse::KvValue { value } => {
                    assert_eq!(value.as_deref(), Some("alive_after_host1_exit"));
                }
                other => panic!("unexpected: {other:?}"),
            }

            let _ = DaemonClient::send(&sock, &DaemonRequest::Shutdown).await;
            handle2.await.unwrap().unwrap();
        }
    }

    fn init_test_git_repo(dir: &Path) {
        std::fs::create_dir_all(dir.join("src")).unwrap();
        for args in [
            vec!["init", "-q"],
            vec!["config", "user.name", "T"],
            vec!["config", "user.email", "t@t"],
        ] {
            assert!(
                Command::new("git")
                    .args(args)
                    .current_dir(dir)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        std::fs::write(dir.join("src/lib.rs"), "pub fn sample() -> i32 { 1 }\n").unwrap();
        assert!(
            Command::new("git")
                .args(["add", "."])
                .current_dir(dir)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("git")
                .args(["commit", "-q", "-m", "init"])
                .current_dir(dir)
                .status()
                .unwrap()
                .success()
        );
    }

    fn create_spawn_sentinel_script(dir: &Path, sentinel_file: &Path) -> PathBuf {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let script = dir.join("fake-olem.sh");
            std::fs::write(
                &script,
                format!("#!/bin/sh\necho spawned > \"{}\"\n", sentinel_file.display()),
            )
            .unwrap();
            let mut perms = std::fs::metadata(&script).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&script, perms).unwrap();
            script
        }
        #[cfg(not(unix))]
        {
            let script = dir.join("fake-olem.cmd");
            std::fs::write(
                &script,
                format!("@echo spawned > \"{}\"\r\n", sentinel_file.display()),
            )
            .unwrap();
            script
        }
    }

    #[tokio::test]
    async fn overload_connection_cap_returns_busy_error_without_client_respawn() {
        let dir = tempdir().unwrap();
        let repo_dir = dir.path().join("repo");
        init_test_git_repo(&repo_dir);
        let sock = dir.path().join("cap1.sock");
        let sentinel = dir.path().join("spawned.marker");
        let fake_bin = create_spawn_sentinel_script(dir.path(), &sentinel);

        let admission = Arc::new(DaemonAdmission::with_limits(
            1,
            4,
            2,
            2,
            Duration::from_millis(80),
        ));
        let engine = OlemEngine::open(&repo_dir).unwrap();
        let server = DaemonServer::new(engine, sock.clone()).with_admission(admission);
        let handle = tokio::spawn(async move { server.serve().await });

        // Open and hold the sole connection permit open via a live persistent IPC stream.
        let mut held_reader = None;
        for _ in 0..100 {
            if let Ok(mut held) = IpcStream::connect(&sock).await
                && held.write_all(b"{\"op\":\"ping\"}\n").await.is_ok()
                && held.flush().await.is_ok()
            {
                let mut reader = BufReader::new(held);
                let mut pong_line = String::new();
                if reader.read_line(&mut pong_line).await.is_ok()
                    && matches!(
                        serde_json::from_str::<DaemonResponse>(pong_line.trim()),
                        Ok(DaemonResponse::Pong { .. })
                    )
                {
                    held_reader = Some(reader);
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let held_reader = held_reader.expect("daemon never answered initial Pong on held stream");

        let client = DaemonSessionClient::new(
            repo_dir.clone(),
            sock.clone(),
            Some(fake_bin.clone()),
            "sess-overload".into(),
            Some(std::process::id()),
            None,
            None,
        );
        let resp = client.send(&DaemonRequest::Ping).await.unwrap();
        match resp {
            DaemonResponse::Error { message } => {
                assert!(
                    message.starts_with("daemon busy:"),
                    "expected daemon busy error, got: {message}"
                );
                assert!(
                    !DaemonClient::is_recoverable_transport_error(&anyhow::anyhow!(message)),
                    "busy error must never be treated as recoverable transport failure"
                );
            }
            other => panic!("expected explicit DaemonResponse::Error, got: {other:?}"),
        }
        assert_eq!(client.recovery.generation.load(Ordering::Acquire), 0);
        assert!(
            !sentinel.exists(),
            "client must never respawn daemon on overload"
        );

        let ensure_err = DaemonClient::ensure_running(&fake_bin, &repo_dir, &sock)
            .await
            .unwrap_err();
        assert!(
            ensure_err.to_string().contains("daemon busy:"),
            "unexpected ensure_running error: {ensure_err}"
        );
        assert!(
            !sentinel.exists(),
            "ensure_running must not spawn duplicate daemon when busy"
        );

        drop(held_reader);
        let mut recovered = false;
        for _ in 0..50 {
            if matches!(
                client.send(&DaemonRequest::Ping).await,
                Ok(DaemonResponse::Pong { .. })
            ) {
                recovered = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            recovered,
            "daemon should accept normal requests once connection drops"
        );

        let shutdown_resp = client.send(&DaemonRequest::Shutdown).await.unwrap();
        assert!(matches!(shutdown_resp, DaemonResponse::ShutdownAck));
        assert!(client.idle_stream.lock().unwrap().is_none());
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn heavy_request_queue_timeout_exempts_control_frames_and_preserves_codemode_headroom() {
        let dir = tempdir().unwrap();
        let repo_dir = dir.path().join("repo");
        init_test_git_repo(&repo_dir);
        let sock = dir.path().join("heavy.sock");
        let sentinel = dir.path().join("spawned-heavy.marker");
        let fake_bin = create_spawn_sentinel_script(dir.path(), &sentinel);

        let admission = Arc::new(DaemonAdmission::with_limits(
            16,
            1,
            1,
            1,
            Duration::from_millis(60),
        ));
        let engine = OlemEngine::open(&repo_dir).unwrap();
        let server = DaemonServer::new(engine, sock.clone()).with_admission(Arc::clone(&admission));
        let handle = tokio::spawn(async move { server.serve().await });

        for _ in 0..50 {
            if DaemonClient::send(&sock, &DaemonRequest::Ping)
                .await
                .is_ok()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Deterministically saturate the heavy business semaphore.
        let held_heavy = admission.heavy_permits.clone().try_acquire_owned().unwrap();

        // 1. Control frames bypass the heavy queue immediately.
        assert!(matches!(
            DaemonClient::send(&sock, &DaemonRequest::Ping)
                .await
                .unwrap(),
            DaemonResponse::Pong { .. }
        ));
        assert!(matches!(
            DaemonClient::send(&sock, &DaemonRequest::Status)
                .await
                .unwrap(),
            DaemonResponse::Status { .. }
        ));
        assert!(matches!(
            DaemonClient::send(
                &sock,
                &DaemonRequest::AttachSession {
                    session_id: "ctrl-s".into(),
                    worktree_root: repo_dir.clone(),
                    client_pid: Some(std::process::id()),
                    parent_pid: None,
                    host_session_id: None,
                },
            )
            .await
            .unwrap(),
            DaemonResponse::SessionAck { .. }
        ));
        assert!(matches!(
            DaemonClient::send(
                &sock,
                &DaemonRequest::DetachSession {
                    session_id: "ctrl-s".into(),
                },
            )
            .await
            .unwrap(),
            DaemonResponse::SessionAck { .. }
        ));

        // 2. Heavy business request hits queue timeout -> explicit DaemonResponse::Error, no respawn.
        let client = DaemonSessionClient::new(
            repo_dir.clone(),
            sock.clone(),
            Some(fake_bin),
            "sess-heavy".into(),
            Some(std::process::id()),
            None,
            None,
        );
        let busy_resp = client
            .send(&DaemonRequest::ExploreSession {
                session_id: "sess-heavy".into(),
                request: olem_proto::ExploreRequest::default(),
            })
            .await
            .unwrap();
        match busy_resp {
            DaemonResponse::Error { message } => {
                assert!(
                    message.starts_with("daemon busy:"),
                    "expected queue timeout busy error, got: {message}"
                );
            }
            other => panic!("expected DaemonResponse::Error, got: {other:?}"),
        }
        assert_eq!(client.recovery.generation.load(Ordering::Acquire), 0);
        assert!(!sentinel.exists());

        // 3. While CodeMode is active and heavy_permits is still 100% full, nested Explore
        //    callbacks succeed immediately via reserved callback headroom (no self-deadlock).
        admission.active_code_mode.fetch_add(1, Ordering::AcqRel);
        let cb_resp = DaemonClient::send(
            &sock,
            &DaemonRequest::Explore(olem_proto::ExploreRequest {
                worktree_root: Some(repo_dir.clone()),
                ..Default::default()
            }),
        )
        .await
        .unwrap();
        assert!(
            matches!(cb_resp, DaemonResponse::Explore(_)),
            "CodeMode callback should succeed via headroom, got: {cb_resp:?}"
        );
        admission.active_code_mode.fetch_sub(1, Ordering::AcqRel);
        drop(held_heavy);

        // 4. Once heavy permit is freed, ExploreSession succeeds normally.
        let ok_resp = client
            .send(&DaemonRequest::ExploreSession {
                session_id: "sess-heavy".into(),
                request: olem_proto::ExploreRequest {
                    worktree_root: Some(repo_dir.clone()),
                    ..Default::default()
                },
            })
            .await
            .unwrap();
        assert!(matches!(ok_resp, DaemonResponse::Explore(_)));

        let shutdown_resp = client.send(&DaemonRequest::Shutdown).await.unwrap();
        assert!(matches!(shutdown_resp, DaemonResponse::ShutdownAck));
        assert!(client.idle_stream.lock().unwrap().is_none());
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn pooled_persistent_stream_reuses_connection_and_retries_once_on_stale_eof() {
        let dir = tempdir().unwrap();
        let sock = dir.path().join("pooled.sock");
        let mut listener = IpcListener::bind(&sock).unwrap();
        let accept_count = Arc::new(AtomicUsize::new(0));
        let conn1_closed = Arc::new(Notify::new());
        let accept_c = Arc::clone(&accept_count);
        let closed_c = Arc::clone(&conn1_closed);

        let server = tokio::spawn(async move {
            loop {
                let Ok(stream) = listener.accept().await else {
                    break;
                };
                let conn_idx = accept_c.fetch_add(1, Ordering::AcqRel) + 1;
                let closed_notify = Arc::clone(&closed_c);
                tokio::spawn(async move {
                    let (read_half, mut write_half) = tokio::io::split(stream);
                    let mut reader = BufReader::new(read_half);
                    let mut served = 0usize;
                    loop {
                        let mut line = String::new();
                        match reader.read_line(&mut line).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                        let req: DaemonRequest = serde_json::from_str(line.trim()).unwrap();
                        let resp = match req {
                            DaemonRequest::KvGet { key } => {
                                DaemonResponse::KvValue { value: Some(key) }
                            }
                            DaemonRequest::DetachSession { .. } => {
                                DaemonResponse::SessionAck { active_sessions: 0 }
                            }
                            other => panic!("unexpected mock request: {other:?}"),
                        };
                        let mut encoded = serde_json::to_vec(&resp).unwrap();
                        encoded.push(b'\n');
                        write_half.write_all(&encoded).await.unwrap();
                        write_half.flush().await.unwrap();
                        served += 1;
                        // Simulate server closing the idle keepalive socket after 3 requests.
                        if conn_idx == 1 && served == 3 {
                            drop(write_half);
                            drop(reader);
                            closed_notify.notify_one();
                            return;
                        }
                    }
                });
            }
        });

        let client = DaemonSessionClient::new(
            dir.path().to_path_buf(),
            sock.clone(),
            Some(PathBuf::from("unused-test-binary")),
            "sess-pool".into(),
            None,
            None,
            None,
        );

        // First 3 sequential calls reuse a single persistent IPC stream.
        for key in ["k1", "k2", "k3"] {
            let resp = client
                .send(&DaemonRequest::KvGet {
                    key: key.to_string(),
                })
                .await
                .unwrap();
            assert!(matches!(
                resp,
                DaemonResponse::KvValue { value: Some(ref v) } if v == key
            ));
        }
        assert_eq!(
            accept_count.load(Ordering::Acquire),
            1,
            "sequential requests must reuse the pooled persistent IpcStream"
        );
        assert!(
            client.endpoint_cache.lock().unwrap().is_some(),
            "verified endpoint should be cached"
        );

        // Wait until mock server closes connection #1 so the pooled idle stream is stale.
        conn1_closed.notified().await;
        tokio::time::sleep(Duration::from_millis(15)).await;

        // Request 4 hits stale EOF on the pooled stream and transparently retries once on a fresh stream.
        let resp4 = client
            .send(&DaemonRequest::KvGet { key: "k4".into() })
            .await
            .unwrap();
        assert!(matches!(
            resp4,
            DaemonResponse::KvValue { value: Some(ref v) } if v == "k4"
        ));
        assert_eq!(accept_count.load(Ordering::Acquire), 2);
        assert_eq!(
            client.recovery.generation.load(Ordering::Acquire),
            0,
            "stale pooled EOF retry must not trigger daemon recovery/respawn"
        );

        // Request 5 reuses the newly pooled connection #2.
        let resp5 = client
            .send(&DaemonRequest::KvGet { key: "k5".into() })
            .await
            .unwrap();
        assert!(matches!(
            resp5,
            DaemonResponse::KvValue { value: Some(ref v) } if v == "k5"
        ));
        assert_eq!(accept_count.load(Ordering::Acquire), 2);

        // DetachSession clears the pooled stream.
        let det = client
            .send(&DaemonRequest::DetachSession {
                session_id: "sess-pool".into(),
            })
            .await
            .unwrap();
        assert!(matches!(det, DaemonResponse::SessionAck { .. }));
        assert!(client.idle_stream.lock().unwrap().is_none());

        server.abort();
        let _ = server.await;
        cleanup_endpoint_file(&sock);
    }

    #[tokio::test]
    async fn recovery_probe_recovers_after_back_to_back_double_crash() {
        let recovery = ConnectionRecovery::default();
        let calls = AtomicUsize::new(0);

        // Caller 1 observes gen=0 and recovers Daemon #1 -> Daemon #2 (gen becomes 1).
        recovery
            .recover_with_probe(
                0,
                || async { true },
                || async {
                    calls.fetch_add(1, Ordering::AcqRel);
                    Ok(())
                },
            )
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::Acquire), 1);
        assert_eq!(recovery.generation.load(Ordering::Acquire), 1);

        // Caller 2 also observed gen=0, arrives after Daemon #2 ALREADY crashed again
        // (`is_alive` returns false): must NOT skip recovery!
        recovery
            .recover_with_probe(
                0,
                || async { false },
                || async {
                    calls.fetch_add(1, Ordering::AcqRel);
                    Ok(())
                },
            )
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::Acquire), 2);
        assert_eq!(recovery.generation.load(Ordering::Acquire), 2);

        // Caller 3 observed gen=0, arrives while Daemon #3 IS alive (`is_alive` returns true):
        // skips duplicate recovery cleanly.
        recovery
            .recover_with_probe(
                0,
                || async { true },
                || async {
                    calls.fetch_add(1, Ordering::AcqRel);
                    Ok(())
                },
            )
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::Acquire), 2);
        assert_eq!(recovery.generation.load(Ordering::Acquire), 2);
    }
}
