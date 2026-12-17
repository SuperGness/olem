use anyhow::{Context, Result};
use olem_proto::{
    ApplyRequest, ApplyResponse, CodeModeStatus, DAEMON_PROTOCOL_VERSION, DaemonDiagnostics,
    DaemonDiscoveryRecord, DaemonRequest, DaemonResponse, DiskIoBucket, EditStatus, FlightEntry,
    IpcListener, IpcStream, LeaderLock, Lock, MAX_IPC_REQUEST_BYTES, MAX_IPC_RESPONSE_BYTES,
    TxLock, VerifyRequest, VerifyStatus, cleanup_endpoint_file, current_disk_io_bucket,
    endpoint_exists, init_flight_log_file, log_daemon_event, next_req_id, now_epoch_ms,
    read_ipc_frame_async, recent_flights, record_flight, snapshot_disk_io,
    sweep_stale_ipc_endpoints, with_request_disk_io, write_ipc_frame_async,
};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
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
const SLOW_REQUEST_WARN_AFTER: Duration = Duration::from_secs(10);
const HIGH_DISK_IO_WARN_BYTES: u64 = 64 * 1024 * 1024;
const DEFAULT_REQUEST_QUEUE_TIMEOUT: Duration = Duration::from_secs(5);
const OVERLOAD_ERROR_WRITE_TIMEOUT: Duration = Duration::from_millis(500);
const IDLE_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(15);
const REQUEST_FRAME_TIMEOUT: Duration = Duration::from_secs(60);
const ENDPOINT_CACHE_TTL: Duration = Duration::from_secs(5);
const IDLE_STREAM_TTL: Duration = Duration::from_secs(10);
const LEGACY_V2_PROBE_TIMEOUT: Duration = Duration::from_millis(750);
const LEGACY_RETIRE_WAIT_TIMEOUT: Duration = Duration::from_millis(2_500);
const LEGACY_SIGTERM_WAIT_TIMEOUT: Duration = Duration::from_millis(1_500);
const LEGACY_MAX_LINE_BYTES: usize = 64 * 1024;
const DAEMON_START_WAIT_TIMEOUT: Duration = Duration::from_secs(5);

fn is_daemon_busy_message(message: &str) -> bool {
    message.starts_with("daemon busy:")
}

fn default_request_queue_timeout() -> Duration {
    std::env::var("OLEM_DAEMON_QUEUE_TIMEOUT_MS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&ms| ms > 0)
        .map_or(DEFAULT_REQUEST_QUEUE_TIMEOUT, Duration::from_millis)
}

fn max_request_frame_bytes() -> usize {
    std::env::var("OLEM_DAEMON_MAX_FRAME_BYTES")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&cap| cap > 0)
        .unwrap_or(MAX_IPC_REQUEST_BYTES)
}

async fn read_request_frame<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
    timeout: Duration,
) -> std::io::Result<Option<Vec<u8>>> {
    tokio::time::timeout(timeout, read_ipc_frame_async(reader, max_bytes))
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
    tokio::time::timeout(
        timeout,
        write_ipc_frame_async(writer, encoded, MAX_IPC_RESPONSE_BYTES),
    )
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
    if let Ok(encoded) = serde_json::to_vec(&DaemonResponse::Error {
        message: message.to_string(),
    }) {
        let _ =
            write_response_with_timeout(&mut stream, &encoded, OVERLOAD_ERROR_WRITE_TIMEOUT).await;
        let _ = tokio::time::timeout(Duration::from_millis(100), stream.shutdown()).await;
        let mut scratch = [0u8; 256];
        let _ = tokio::time::timeout(Duration::from_millis(50), async {
            while matches!(stream.read(&mut scratch).await, Ok(n) if n > 0) {}
        })
        .await;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequestAdmissionClass {
    Exempt,
    HeavyCallbackEligible,
    Heavy,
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
        | DaemonRequest::ExploreSessionAck { .. }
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
    max_connections: usize,
    max_heavy: usize,
    max_code_mode: usize,
}

impl DaemonAdmission {
    fn default_limits() -> Self {
        Self {
            connection_permits: Arc::new(Semaphore::new(MAX_DAEMON_CONNECTIONS)),
            callback_connection_permits: Arc::new(Semaphore::new(CALLBACK_HEADROOM_REQUESTS)),
            reject_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_REJECTORS)),
            heavy_permits: Arc::new(Semaphore::new(MAX_HEAVY_REQUESTS)),
            code_mode_permits: Arc::new(Semaphore::new(MAX_CODE_MODE_REQUESTS)),
            callback_headroom_permits: Arc::new(Semaphore::new(CALLBACK_HEADROOM_REQUESTS)),
            active_code_mode: Arc::new(AtomicUsize::new(0)),
            request_queue_timeout: default_request_queue_timeout(),
            max_connections: MAX_DAEMON_CONNECTIONS,
            max_heavy: MAX_HEAVY_REQUESTS,
            max_code_mode: MAX_CODE_MODE_REQUESTS,
        }
    }

    fn diagnostics(&self, engine: &OlemEngine) -> Option<DaemonDiagnostics> {
        let path = engine.repo.tx_lock_path();
        let tx_lock_held = match TxLock::is_held(&path) {
            Ok(held) => held,
            Err(err) => {
                log_daemon_event(
                    "error",
                    "tx_lock_probe_failed",
                    &format!("{}: {err}", path.display()),
                );
                return None;
            }
        };
        Some(DaemonDiagnostics {
            heavy_permits_avail: self.heavy_permits.available_permits(),
            heavy_permits_max: self.max_heavy,
            light_permits_avail: self.connection_permits.available_permits(),
            light_permits_max: self.max_connections,
            code_mode_permits_avail: self.code_mode_permits.available_permits(),
            code_mode_permits_max: self.max_code_mode,
            tx_lock_held,
            active_explore_scans: engine.active_explore_scans(),
            recent_flights: recent_flights(25),
            process_disk_io: snapshot_disk_io(),
        })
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
                if let Ok(p) = self.heavy_permits.clone().try_acquire_owned() {
                    return Some(RequestPermit::Heavy(p));
                }
                if self.active_code_mode.load(Ordering::Acquire) > 0 {
                    if let Ok(p) = self.callback_headroom_permits.clone().try_acquire_owned() {
                        return Some(RequestPermit::CallbackHeadroom(p));
                    }
                    let (heavy, headroom) = (
                        self.heavy_permits.clone(),
                        self.callback_headroom_permits.clone(),
                    );
                    tokio::select! {
                        biased;
                        r = heavy.acquire_owned() => r.ok().map(RequestPermit::Heavy),
                        r = headroom.acquire_owned() => r.ok().map(RequestPermit::CallbackHeadroom),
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
        let mut watch_eof = true;
        let acquire_fut = self.acquire_class(class);
        tokio::pin!(acquire_fut);
        let sleep = tokio::time::sleep(self.request_queue_timeout);
        tokio::pin!(sleep);
        loop {
            tokio::select! {
                permit = &mut acquire_fut => {
                    return match permit {
                        Some(p) => PermitAcquireOutcome::Acquired(p),
                        None => PermitAcquireOutcome::Busy("daemon busy: server shutting down"),
                    };
                }
                _ = &mut sleep => return PermitAcquireOutcome::Busy("daemon busy: request queue timed out; retry shortly"),
                peek = reader.fill_buf(), if watch_eof => match peek {
                    Ok(buf) if !buf.is_empty() => watch_eof = false,
                    _ => return PermitAcquireOutcome::ClientDisconnected,
                }
            }
        }
    }

    async fn reject_stream(&self, stream: IpcStream) {
        const MSG: &str = "daemon busy: connection limit reached; retry shortly";
        if let Ok(rp) = Arc::clone(&self.reject_permits).try_acquire_owned() {
            tokio::spawn(async move {
                let _rp = rp;
                reject_overloaded_connection(stream, MSG).await;
            });
        } else {
            let _ = tokio::time::timeout(
                Duration::from_millis(50),
                reject_overloaded_connection(stream, MSG),
            )
            .await;
        }
    }
}

#[derive(Default)]
struct BackgroundMaintenance(Option<tokio::task::JoinHandle<()>>);

impl BackgroundMaintenance {
    fn start<F: std::future::Future<Output = ()> + Send + 'static>(&mut self, work: F) -> bool {
        if self.0.as_ref().is_some_and(|t| !t.is_finished()) {
            return false;
        }
        self.0 = Some(tokio::spawn(work));
        true
    }

    async fn finish(&mut self) {
        if let Some(task) = self.0.take()
            && let Err(err) = task.await
        {
            log_daemon_event("warn", "daemon_maintenance_failed", &err.to_string());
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
    Duration::from_secs(match req {
        DaemonRequest::Ping
        | DaemonRequest::Status
        | DaemonRequest::Shutdown
        | DaemonRequest::AttachSession { .. }
        | DaemonRequest::DetachSession { .. }
        | DaemonRequest::ClearSessionReads { .. }
        | DaemonRequest::ExploreSessionAck { .. } => DEFAULT_PING_TIMEOUT_SECS,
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
    })
}

fn panic_payload_message(payload: &(dyn std::any::Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|s| (*s).to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "unknown panic payload".to_string())
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn next_client_op_id() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    format!(
        "mcp-op-{}-{}-{}",
        std::process::id(),
        now_epoch_secs(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    )
}

#[derive(Debug, Clone, Copy)]
struct SessionRecord {
    last_seen: u64,
    client_pid: Option<u32>,
}

fn reap_dead_or_expired_sessions(
    sessions: &Lock<HashMap<String, SessionRecord>>,
    engine: &OlemEngine,
    now: u64,
) -> usize {
    let mut reaped = Vec::new();
    let live = {
        let mut g = sessions.lock();
        g.retain(|sid, rec| {
            let dead = match rec.client_pid {
                Some(pid) => !olem_proto::is_pid_alive(pid),
                None => now.saturating_sub(rec.last_seen) >= ORPHAN_SESSION_TTL_SECS,
            };
            if dead {
                reaped.push(sid.clone());
            }
            !dead
        });
        g.len()
    };
    for sid in reaped {
        engine.remove_session(&sid);
    }
    live
}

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

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub async fn serve(self) -> Result<()> {
        let Some(leader_lock) = LeaderLock::try_acquire(self.engine.repo.lock_path())? else {
            self.engine.shutdown().await;
            return Ok(());
        };
        self.serve_with_leader_lock(leader_lock).await
    }

    pub async fn serve_with_leader_lock(self, _leader_lock: LeaderLock) -> Result<()> {
        let log_path = self.engine.repo.olem_data_dir().join("daemon.jsonl");
        if let Err(err) = init_flight_log_file(&log_path) {
            log_daemon_event(
                "error",
                "flight_log_open_failed",
                &format!("{}: {err}", log_path.display()),
            );
        }
        match self.engine.recover_journals_locked().await {
            Ok(notes) => {
                for note in notes {
                    log_daemon_event("warn", "apply_recovery", &note);
                }
            }
            Err(err) => {
                log_daemon_event(
                    "error",
                    "apply_recovery_failed",
                    &format!("stage=startup error={err:#}"),
                );
                self.engine.shutdown().await;
                return Err(err).context("daemon startup journal recovery failed");
            }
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
        let _ = self
            .engine
            .repo
            .write_daemon_discovery(&DaemonDiscoveryRecord {
                endpoint: self.socket_path.to_string_lossy().into_owned(),
                pid: self_pid,
                version: env!("CARGO_PKG_VERSION").to_string(),
                protocol_version: DAEMON_PROTOCOL_VERSION,
                repo_id: self.engine.repo.repo_id.clone(),
                started_at_epoch_secs: now_epoch_secs(),
            });
        olem_sandbox::spawn_worker_warmup_background();

        let shutdown_notify = Arc::new(Notify::new());
        let (shutdown_tx, _) = watch::channel(false);
        {
            let (sig_notify, sig_tx) = (Arc::clone(&shutdown_notify), shutdown_tx.clone());
            tokio::spawn(async move {
                #[cfg(unix)]
                {
                    use tokio::signal::unix::{SignalKind, signal};
                    let mut sigterm = signal(SignalKind::terminate()).ok();
                    let mut sigint = signal(SignalKind::interrupt()).ok();
                    tokio::select! {
                        _ = async { if let Some(s) = sigterm.as_mut() { let _ = s.recv().await; } else { std::future::pending::<()>().await; } } => {}
                        _ = async { if let Some(s) = sigint.as_mut() { let _ = s.recv().await; } else { let _ = tokio::signal::ctrl_c().await; } } => {}
                    }
                    let _ = sig_tx.send(true);
                    sig_notify.notify_one();
                }
                #[cfg(not(unix))]
                if tokio::signal::ctrl_c().await.is_ok() {
                    let _ = sig_tx.send(true);
                    sig_notify.notify_one();
                }
            });
        }

        let last_active = Arc::new(AtomicU64::new(now_epoch_secs()));
        let last_pid_sweep = Arc::new(AtomicU64::new(0));
        let active_conns = Arc::new(AtomicUsize::new(0));
        let sessions = Arc::new(Lock::new(HashMap::<String, SessionRecord>::new()));
        let (engine, started_at, idle_secs, sock_cleanup, admission) = (
            self.engine,
            self.started_at,
            self.idle_timeout.as_secs().max(5),
            self.socket_path,
            self.admission,
        );

        let mut idle_tick = tokio::time::interval(Duration::from_secs(15));
        idle_tick.tick().await;
        let mut last_maintenance = now_epoch_secs();
        let mut maintenance = BackgroundMaintenance::default();

        loop {
            tokio::select! {
                _ = shutdown_notify.notified() => break,
                _ = idle_tick.tick() => {
                    let now = now_epoch_secs();
                    let live_conns = active_conns.load(Ordering::Relaxed);
                    let live_sessions = reap_dead_or_expired_sessions(&sessions, &engine, now);
                    let elapsed = now.saturating_sub(last_active.load(Ordering::Relaxed));
                    let maint_due = live_conns == 0 && if live_sessions == 0 {
                        elapsed >= 60 && now.saturating_sub(last_maintenance) >= 60
                    } else {
                        engine.active_explore_scans() == 0 && now.saturating_sub(last_maintenance) >= 600
                    };
                    if maint_due {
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
                accept_res = listener.accept() => match accept_res {
                    Ok(stream) => {
                        let conn_slot = match Arc::clone(&admission.connection_permits).try_acquire_owned() {
                            Ok(p) => Some((p, false)),
                            Err(_) if admission.active_code_mode.load(Ordering::Acquire) > 0 => {
                                Arc::clone(&admission.callback_connection_permits).try_acquire_owned().ok().map(|p| (p, true))
                            }
                            Err(_) => None,
                        };
                        let Some((permit, callback_only)) = conn_slot else {
                            admission.reject_stream(stream).await;
                            continue;
                        };
                        last_active.store(now_epoch_secs(), Ordering::Relaxed);
                        active_conns.fetch_add(1, Ordering::Relaxed);
                        let (eng, notify, tx, rx, active_r, sweep_r, conns_r, sess_r, sock_c, adm_r) = (
                            engine.clone(),
                            Arc::clone(&shutdown_notify),
                            shutdown_tx.clone(),
                            shutdown_tx.subscribe(),
                            Arc::clone(&last_active),
                            Arc::clone(&last_pid_sweep),
                            Arc::clone(&active_conns),
                            Arc::clone(&sessions),
                            sock_cleanup.clone(),
                            Arc::clone(&admission),
                        );
                        tokio::spawn(async move {
                            let _permit = permit;
                            match tokio::spawn(handle_connection(
                                stream, eng, sock_c, started_at, notify, tx, rx, active_r.clone(), sweep_r, sess_r, adm_r, callback_only,
                            )).await {
                                Ok(Ok(())) => {}
                                Ok(Err(err)) => log_daemon_event("warn", "daemon_client_conn_err", &err.to_string()),
                                Err(j) if j.is_panic() => log_daemon_event("error", "daemon_conn_panic", &panic_payload_message(j.into_panic().as_ref())),
                                Err(_) => {}
                            }
                            conns_r.fetch_sub(1, Ordering::Relaxed);
                            active_r.store(now_epoch_secs(), Ordering::Relaxed);
                        });
                    }
                    Err(err) => log_daemon_event("warn", "daemon_accept_err", &err.to_string()),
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

fn request_flight_label(req: &DaemonRequest) -> (&'static str, Option<String>) {
    match req {
        DaemonRequest::Ping => ("ping", None),
        DaemonRequest::Status => ("status", None),
        DaemonRequest::Shutdown => ("shutdown", None),
        DaemonRequest::AttachSession { .. } => ("attach_session", None),
        DaemonRequest::DetachSession { .. } => ("detach_session", None),
        DaemonRequest::ClearSessionReads { .. } => ("clear_reads", None),
        DaemonRequest::ExploreSessionAck { .. } => ("explore_session_ack", None),
        DaemonRequest::IndexWorktree { .. } => ("index_worktree", None),
        DaemonRequest::KvPut { .. } => ("kv_put", None),
        DaemonRequest::KvGet { .. } => ("kv_get", None),
        DaemonRequest::Explore(_) | DaemonRequest::ExploreSession { .. } => ("olem_explore", None),
        DaemonRequest::Apply(r) | DaemonRequest::ApplyCommit(r) => ("olem_apply", r.op_id.clone()),
        DaemonRequest::Verify(r) => ("olem_verify", r.op_id.clone()),
        DaemonRequest::Impact(_) => ("olem_impact", None),
        DaemonRequest::CodeMode(_) => ("olem_code_mode", None),
        DaemonRequest::GetOperation { op_id } => ("get_op", Some(op_id.clone())),
        DaemonRequest::RecordOpVerify { op_id, .. } => ("record_op_verify", Some(op_id.clone())),
    }
}

fn request_flight_shape(req: &DaemonRequest) -> Option<String> {
    match req {
        DaemonRequest::Explore(r) | DaemonRequest::ExploreSession { request: r, .. } => {
            Some(format!(
                "queries={} outlines={} reads={}",
                r.queries.len(),
                r.outline_paths.len(),
                r.read_slices.len() + r.read_files.len()
            ))
        }
        DaemonRequest::Apply(r) | DaemonRequest::ApplyCommit(r) => {
            Some(format!("edits={} verify={:?}", r.edits.len(), r.verify))
        }
        DaemonRequest::Verify(r) => Some(format!(
            "scope={:?} changed={} commands={}",
            r.scope,
            r.changed_files.len(),
            r.commands.len()
        )),
        DaemonRequest::Impact(r) => Some(format!(
            "symbols={} paths={} line={}",
            r.symbols.len(),
            r.paths.len(),
            r.line.is_some()
        )),
        DaemonRequest::CodeMode(r) => Some(format!("code_bytes={}", r.code.len())),
        _ => None,
    }
}

struct SlowRequestWatch(Option<tokio::task::JoinHandle<()>>);

impl SlowRequestWatch {
    fn arm(req_id: u64, tool: &'static str, shape: Option<&str>) -> Self {
        if !matches!(tool, "olem_explore" | "olem_impact" | "olem_code_mode") {
            return Self(None);
        }
        let shape = shape.unwrap_or("").to_string();
        Self(Some(tokio::spawn(async move {
            tokio::time::sleep(SLOW_REQUEST_WARN_AFTER).await;
            log_daemon_event(
                "warn",
                "request_slow",
                &format!(
                    "req_id={req_id} tool={tool} shape={shape} still running after {}s",
                    SLOW_REQUEST_WARN_AFTER.as_secs()
                ),
            );
        })))
    }
}

impl Drop for SlowRequestWatch {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

fn format_join_error(tag: &'static str, j: tokio::task::JoinError) -> String {
    let msg = if j.is_panic() {
        panic_payload_message(j.into_panic().as_ref())
    } else {
        j.to_string()
    };
    log_daemon_event("error", tag, &msg);
    format!("daemon request panicked: {msg}")
}

fn verify_status_from_report(v: &olem_proto::VerifyResponse) -> VerifyStatus {
    if v.tainted_by_concurrent_edit {
        VerifyStatus::TaintedByConcurrentEdit
    } else if v.passed {
        VerifyStatus::Passed
    } else if v.zero_tests_executed {
        VerifyStatus::UncoveredZeroTests
    } else {
        VerifyStatus::Failed
    }
}

async fn write_busy_and_close<W: AsyncWrite + Unpin>(write_half: &mut W, msg: &str) -> Result<()> {
    let encoded = serde_json::to_vec(&DaemonResponse::Error {
        message: msg.to_string(),
    })?;
    let _ = write_response_with_timeout(write_half, &encoded, OVERLOAD_ERROR_WRITE_TIMEOUT).await;
    let _ = tokio::time::timeout(Duration::from_millis(100), write_half.shutdown()).await;
    Ok(())
}

async fn spawn_watch_eof<T, R>(
    panic_tag: &'static str,
    reader: &mut R,
    mut task: tokio::task::JoinHandle<Result<T>>,
    on_eof: impl FnOnce(
        tokio::task::JoinHandle<Result<T>>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>,
) -> Option<std::result::Result<T, String>>
where
    T: Send + 'static,
    R: AsyncBufRead + Unpin,
{
    let joined = tokio::select! {
        r = &mut task => Some(r),
        peek = reader.fill_buf() => match peek {
            Ok(buf) if !buf.is_empty() => Some(task.await),
            _ => {
                on_eof(task).await;
                None
            }
        }
    }?;
    Some(match joined {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(e.to_string()),
        Err(j) => Err(format_join_error(panic_tag, j)),
    })
}

fn spawn_with_disk_io<F>(fut: F) -> tokio::task::JoinHandle<F::Output>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    let bucket = current_disk_io_bucket();
    tokio::spawn(async move {
        match bucket {
            Some(b) => with_request_disk_io(b, fut).await,
            None => fut.await,
        }
    })
}

async fn spawn_abort_on_eof<T, F, R>(
    panic_tag: &'static str,
    reader: &mut R,
    fut: F,
) -> Option<std::result::Result<T, String>>
where
    T: Send + 'static,
    F: std::future::Future<Output = Result<T>> + Send + 'static,
    R: AsyncBufRead + Unpin,
{
    spawn_watch_eof(panic_tag, reader, spawn_with_disk_io(fut), |t| {
        Box::pin(async move {
            t.abort();
        })
    })
    .await
}

async fn spawn_cancel_bool_on_eof<T, F, R>(
    panic_tag: &'static str,
    reader: &mut R,
    make_fut: impl FnOnce(Arc<AtomicBool>) -> F,
) -> Option<std::result::Result<T, String>>
where
    T: Send + 'static,
    F: std::future::Future<Output = Result<T>> + Send + 'static,
    R: AsyncBufRead + Unpin,
{
    let cancel = Arc::new(AtomicBool::new(false));
    let task = spawn_with_disk_io(make_fut(Arc::clone(&cancel)));
    spawn_watch_eof(panic_tag, reader, task, move |_| {
        Box::pin(async move {
            cancel.store(true, Ordering::Release);
        })
    })
    .await
}

async fn spawn_cancel_apply_on_eof<T, F, R>(
    panic_tag: &'static str,
    reader: &mut R,
    make_fut: impl FnOnce(Arc<AtomicU8>) -> F,
) -> Option<std::result::Result<T, String>>
where
    T: Send + 'static,
    F: std::future::Future<Output = Result<T>> + Send + 'static,
    R: AsyncBufRead + Unpin,
{
    let cancel = Arc::new(AtomicU8::new(crate::engine::APPLY_CANCEL_ARMED));
    let task = spawn_with_disk_io(make_fut(Arc::clone(&cancel)));
    spawn_watch_eof(panic_tag, reader, task, move |t| {
        Box::pin(async move {
            if cancel
                .compare_exchange(
                    crate::engine::APPLY_CANCEL_ARMED,
                    crate::engine::APPLY_CANCELLED,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_err()
            {
                let _ = t.await;
            }
        })
    })
    .await
}

fn refresh_anonymous_session_liveness<F>(
    sessions: &Lock<HashMap<String, SessionRecord>>,
    last_pid_sweep: &AtomicU64,
    now: u64,
    mut is_alive: F,
) where
    F: FnMut(u32) -> bool,
{
    let prev = last_pid_sweep.load(Ordering::Relaxed);
    if now <= prev
        || last_pid_sweep
            .compare_exchange(prev, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
    {
        return;
    }
    let mut g = sessions.lock();
    for rec in g.values_mut() {
        if rec.client_pid.is_some_and(&mut is_alive) {
            rec.last_seen = now;
        }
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
    last_pid_sweep: Arc<AtomicU64>,
    sessions: Arc<Lock<HashMap<String, SessionRecord>>>,
    admission: Arc<DaemonAdmission>,
    callback_only: bool,
) -> Result<()> {
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);
    let mut conn_session_id: Option<String> = None;
    let frame_cap = max_request_frame_bytes();
    let mut requests_served = 0u64;
    // Each stream serves one request at a time. Only the very next frame can
    // confirm that response. EOF, a failed write or a new request drops it.
    let mut awaiting_ack = None;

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
                Ok(Err(err)) => return Err(err.into()),
                _ => break,
            }
        }
        let Some(frame) = read_request_frame(&mut reader, frame_cap, REQUEST_FRAME_TIMEOUT).await?
        else {
            break;
        };
        requests_served += 1;
        let now = now_epoch_secs();
        last_active.store(now, Ordering::Relaxed);
        if let Some(ref sid) = conn_session_id {
            if let Some(rec) = sessions.lock().get_mut(sid) {
                rec.last_seen = now;
            }
        } else {
            refresh_anonymous_session_liveness(
                &sessions,
                &last_pid_sweep,
                now,
                olem_proto::is_pid_alive,
            );
        }
        let previous = awaiting_ack.take();
        if frame.iter().all(u8::is_ascii_whitespace) {
            continue;
        }

        let mut should_shutdown = false;
        let req_id = next_req_id();
        let req_started = Instant::now();
        let req_io = Arc::new(DiskIoBucket::default());
        enum DispatchControl {
            Respond(Box<DaemonResponse>),
            ContinueLoop,
            CloseConn,
        }
        let (mut flight_tool, mut flight_op_id) = ("invalid_json", None);
        let mut flight_shape = None;
        let response = match serde_json::from_slice::<DaemonRequest>(&frame) {
            Ok(req) => {
                (flight_tool, flight_op_id) = request_flight_label(&req);
                flight_shape = request_flight_shape(&req);
                let _slow_request_watch =
                    SlowRequestWatch::arm(req_id, flight_tool, flight_shape.as_deref());
                let class = classify_request(&req);
                if callback_only
                    && !matches!(
                        class,
                        RequestAdmissionClass::Exempt
                            | RequestAdmissionClass::HeavyCallbackEligible
                    )
                {
                    write_busy_and_close(
                        &mut write_half,
                        "daemon busy: connection limit reached; retry shortly",
                    )
                    .await?;
                    break;
                }
                let _request_permit =
                    match admission.acquire_or_disconnect(class, &mut reader).await {
                        PermitAcquireOutcome::Acquired(p) => p,
                        PermitAcquireOutcome::ClientDisconnected => return Ok(()),
                        PermitAcquireOutcome::Busy(msg) => {
                            write_busy_and_close(&mut write_half, msg).await?;
                            break;
                        }
                    };
                let dispatch = with_request_disk_io(Arc::clone(&req_io), async {
                let resp = match req {
                    DaemonRequest::Ping => DaemonResponse::Pong {
                        pid: std::process::id(),
                        repo_id: engine.repo.repo_id.clone(),
                        worktree_root: engine.repo.worktree_root.clone(),
                        version: env!("CARGO_PKG_VERSION").to_string(),
                        protocol_version: DAEMON_PROTOCOL_VERSION,
                    },
                    DaemonRequest::Status => DaemonResponse::Status {
                        pid: std::process::id(),
                        repo_id: engine.repo.repo_id.clone(),
                        common_dir: engine.repo.common_dir.clone(),
                        db_path: engine.store.db_path().to_path_buf(),
                        active_sessions: reap_dead_or_expired_sessions(&sessions, &engine, now),
                        uptime_ms: started_at.elapsed().as_millis() as u64,
                        diagnostics: admission.diagnostics(&engine),
                    },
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
                            let mut g = sessions.lock();
                            g.insert(
                                session_id,
                                SessionRecord {
                                    last_seen: now,
                                    client_pid,
                                },
                            );
                            DaemonResponse::SessionAck {
                                active_sessions: g.len(),
                            }
                        }
                        Err(e) => DaemonResponse::Error {
                            message: e.to_string(),
                        },
                    },
                    DaemonRequest::DetachSession { session_id } => {
                        engine.remove_session(&session_id);
                        let mut g = sessions.lock();
                        g.remove(&session_id);
                        DaemonResponse::SessionAck {
                            active_sessions: g.len(),
                        }
                    }
                    DaemonRequest::ExploreSessionAck {
                        session_id,
                        token,
                        delivered,
                    } => match previous {
                        Some((sid, id, pending)) if id == token && sid == session_id => {
                            if let Some(spans) = delivered {
                                engine.commit_attached_slices(pending, &spans);
                            } else {
                                engine.commit_slice_dedup(pending);
                            }
                            DaemonResponse::SessionAck {
                                active_sessions: sessions.lock().len(),
                            }
                        }
                        _ => DaemonResponse::Error {
                            message: "unexpected explore acknowledgement".into(),
                        },
                    },
                    DaemonRequest::ClearSessionReads {
                        session_id,
                        worktree_root,
                        caller_parent_pid,
                        drop_spans,
                    } => {
                        let valid_wt = match worktree_root {
                            Some(ref wt) => match engine.validate_worktree_root(wt) {
                                Ok(v) => Some(v),
                                Err(e) => {
                                    let encoded = serde_json::to_vec(&DaemonResponse::Error {
                                        message: e.to_string(),
                                    })?;
                                    write_response(&mut write_half, &encoded).await?;
                                    return Ok::<_, anyhow::Error>(DispatchControl::ContinueLoop);
                                }
                            },
                            None => None,
                        };
                        if !drop_spans.is_empty() {
                            if let Some(sid) = session_id.as_deref().or(conn_session_id.as_deref())
                            {
                                let root_ref =
                                    valid_wt.as_deref().unwrap_or(&engine.repo.worktree_root);
                                engine.drop_session_read_spans(root_ref, sid, &drop_spans);
                            }
                        } else {
                            engine.clear_session_reads_scoped(
                                session_id.as_deref(),
                                valid_wt.as_deref(),
                                caller_parent_pid,
                            );
                        }
                        DaemonResponse::ReadsCleared
                    }
                    DaemonRequest::IndexWorktree { worktree_root } => {
                        match engine.index_worktree(&worktree_root).await {
                            Ok(stats) => DaemonResponse::WorktreeIndexed(stats),
                            Err(e) => DaemonResponse::Error {
                                message: format_concise_error(&e),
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
                    DaemonRequest::KvGet { key } => match engine.store.kv_get(key).await {
                        Ok(value) => DaemonResponse::KvValue { value },
                        Err(e) => DaemonResponse::Error {
                            message: e.to_string(),
                        },
                    },
                    DaemonRequest::Explore(er) => {
                        let eng_c = engine.clone();
                        match spawn_cancel_bool_on_eof(
                            "explore_req_panic",
                            &mut reader,
                            |c| async move {
                                eng_c
                                    .explore_with_session_cancellable(er, None, Some(c))
                                    .await
                            },
                        )
                        .await
                        {
                            Some(Ok(r)) => DaemonResponse::Explore(r),
                            Some(Err(message)) => DaemonResponse::Error { message },
                            None => return Ok(DispatchControl::CloseConn),
                        }
                    }
                    DaemonRequest::ExploreSession {
                        session_id,
                        mut request,
                    } => {
                        if let Some(rec) = sessions.lock().get_mut(&session_id) {
                            rec.last_seen = now;
                        }
                        let eng_c = engine.clone();
                        request.defer_session_commit = true;
                        let request_session = session_id.clone();
                        match spawn_cancel_bool_on_eof(
                            "explore_session_req_panic",
                            &mut reader,
                            |c| async move {
                                eng_c
                                    .prepare_explore(request, Some(&request_session), Some(c))
                                    .await
                            },
                        )
                        .await
                        {
                            Some(Ok((mut r, pending))) => {
                                if let Some(pending) = pending {
                                    r.session_commit_token = Some(req_id);
                                    awaiting_ack = Some((session_id, req_id, pending));
                                }
                                DaemonResponse::Explore(r)
                            }
                            Some(Err(message)) => DaemonResponse::Error { message },
                            None => return Ok(DispatchControl::CloseConn),
                        }
                    }
                    DaemonRequest::Apply(ar) => {
                        let eng_c = engine.clone();
                        match spawn_cancel_apply_on_eof(
                            "apply_req_panic",
                            &mut reader,
                            |c| async move { eng_c.apply_cancellable(ar, Some(c)).await },
                        )
                        .await
                        {
                            Some(Ok(r)) => DaemonResponse::Apply(r),
                            Some(Err(message)) => DaemonResponse::Error { message },
                            None => return Ok(DispatchControl::CloseConn),
                        }
                    }
                    DaemonRequest::ApplyCommit(ar) => {
                        let eng_c = engine.clone();
                        match spawn_cancel_apply_on_eof("apply_commit_req_panic", &mut reader, |c| async move {
                            eng_c.apply_commit_only_cancellable(ar, Some(c)).await
                        }).await {
                            Some(Ok((op_id, response, post_apply_hashes, _))) => {
                                DaemonResponse::ApplyCommitted { op_id, response, post_apply_hashes }
                            }
                            Some(Err(message)) => DaemonResponse::Error { message },
                            None => return Ok(DispatchControl::CloseConn),
                        }
                    }
                    DaemonRequest::RecordOpVerify {
                        op_id,
                        verify_attempt,
                        verify_status,
                        verify_report,
                        error,
                    } => {
                        if verify_attempt.is_none_or(|attempt| attempt == 0) {
                            DaemonResponse::Error {
                                message: format!("op_id={op_id} requires verify_attempt >= 1"),
                            }
                        } else if let Some(message) = engine
                            .record_op_verify_attempt(
                                &op_id,
                                verify_attempt,
                                verify_status,
                                verify_report,
                                error,
                            )
                            .await
                        {
                            log_daemon_event("error", "verify_receipt_failed", &message);
                            DaemonResponse::Error { message }
                        } else {
                            DaemonResponse::KvOk
                        }
                    }
                    DaemonRequest::GetOperation { op_id } => {
                        match engine.get_operation(&op_id).await {
                            Ok(Some((in_progress, response))) => DaemonResponse::Operation {
                                op_id,
                                found: true,
                                in_progress,
                                response: Some(response),
                            },
                            Ok(None) => DaemonResponse::Operation {
                                op_id,
                                found: false,
                                in_progress: false,
                                response: None,
                            },
                            Err(err) => DaemonResponse::Error {
                                message: err.to_string(),
                            },
                        }
                    }
                    DaemonRequest::Verify(vr) => 'verify: {
                        let op_id_opt = vr.op_id.clone();
                        let (verify_attempt, start_warn) = match op_id_opt.as_deref() {
                            Some(oid) => match engine.begin_op_verify(oid).await {
                                crate::engine::VerifyStartOutcome::Allocated(n) => (Some(n), None),
                                crate::engine::VerifyStartOutcome::Unpersisted(w) => {
                                    (None, Some(w))
                                }
                                crate::engine::VerifyStartOutcome::NotFound => {
                                    break 'verify DaemonResponse::Error {
                                        message: format!(
                                            "unknown op_id={oid}. Use a committed apply op_id or omit op_id for standalone verification"
                                        ),
                                    };
                                }
                                crate::engine::VerifyStartOutcome::Superseded => (
                                    None,
                                    Some(format!(
                                        "op_id={oid} has a newer verification attempt. This result is returned to the caller only"
                                    )),
                                ),
                            },
                            None => (None, None),
                        };
                        let (op_id_panic, start_warn_panic, eng_c) =
                            (op_id_opt.clone(), start_warn.clone(), engine.clone());
                        let mut handle = spawn_with_disk_io(async move {
                            let mut res = eng_c.verify(vr).await;
                            if let Some(oid) = op_id_opt {
                                match &mut res {
                                    Ok(vresp) => {
                                        if let Some(att) = verify_attempt {
                                            vresp.persistence_warning = eng_c
                                                .record_op_verify_attempt(
                                                    &oid,
                                                    Some(att),
                                                    verify_status_from_report(vresp),
                                                    Some(vresp.clone()),
                                                    None,
                                                )
                                                .await;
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
                                            if let Some(pw) = eng_c
                                                .record_op_verify_attempt(
                                                    &oid,
                                                    Some(att),
                                                    VerifyStatus::InfraError,
                                                    None,
                                                    Some(msg),
                                                )
                                                .await
                                            {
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
                        let joined = if op_id_panic.is_none() {
                            tokio::select! {
                                r = &mut handle => Some(r),
                                peek = reader.fill_buf() => match peek {
                                    Ok(buf) if !buf.is_empty() => Some(handle.await),
                                    _ => { handle.abort(); None }
                                }
                            }
                        } else {
                            Some(handle.await)
                        };
                        let Some(joined) = joined else {
                            return Ok(DispatchControl::CloseConn);
                        };
                        match joined {
                            Ok(Ok(r)) => DaemonResponse::Verify(r),
                            Ok(Err(e)) => DaemonResponse::Error {
                                message: e.to_string(),
                            },
                            Err(e) => {
                                let mut msg = format!("verify worker panicked: {e}");
                                if let Some(oid) = op_id_panic {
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
                                    } else if let Some(sw) = start_warn_panic {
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
                        match spawn_abort_on_eof("impact_req_panic", &mut reader, async move {
                            eng_c.impact(ir).await
                        })
                        .await
                        {
                            Some(Ok(r)) => DaemonResponse::Impact(Box::new(r)),
                            Some(Err(message)) => DaemonResponse::Error { message },
                            None => return Ok(DispatchControl::CloseConn),
                        }
                    }
                    DaemonRequest::CodeMode(cm) => {
                        let (eng_c, sock_c) = (engine.clone(), socket_path.clone());
                        match spawn_abort_on_eof("code_mode_req_panic", &mut reader, async move {
                            eng_c.code_mode(cm, Some(&sock_c)).await
                        })
                        .await
                        {
                            Some(Ok(result)) => DaemonResponse::CodeMode { result },
                            Some(Err(message)) => DaemonResponse::Error { message },
                            None => return Ok(DispatchControl::CloseConn),
                        }
                    }
                };
                    Ok(DispatchControl::Respond(Box::new(resp)))
                })
                .await?;
                match dispatch {
                    DispatchControl::Respond(resp) => *resp,
                    DispatchControl::ContinueLoop => continue,
                    DispatchControl::CloseConn => return Ok(()),
                }
            }
            Err(e) => DaemonResponse::Error {
                message: format!("invalid daemon request JSON: {e}"),
            },
        };

        if !matches!(flight_tool, "status" | "ping" | "explore_session_ack") {
            let (status, error_code, op_id_override) = classify_flight_outcome(&response);
            if let Some(id) = op_id_override {
                flight_op_id = Some(id);
            }
            let dur_ms = req_started.elapsed().as_millis() as u64;
            let io_delta = req_io.snapshot();
            let io = (!io_delta.is_empty()).then_some(io_delta);
            if io_delta.total_bytes() >= HIGH_DISK_IO_WARN_BYTES {
                log_daemon_event(
                    "warn",
                    "high_disk_io",
                    &format!(
                        "req_id={req_id} tool={flight_tool} worktree={} dur_ms={dur_ms} read_files={} read_bytes={} write_files={} write_bytes={} skipped_oversize={} skipped_binary={}",
                        engine.repo.worktree_root.display(),
                        io_delta.read_files,
                        io_delta.read_bytes,
                        io_delta.write_files,
                        io_delta.write_bytes,
                        io_delta.skipped_oversize,
                        io_delta.skipped_binary,
                    ),
                );
            }
            record_flight(FlightEntry {
                ts_ms: now_epoch_ms(),
                req_id,
                tool: flight_tool.to_string(),
                op_id: flight_op_id,
                worktree: engine.repo.worktree_root.to_string_lossy().into_owned(),
                status: status.into(),
                dur_ms,
                shape: flight_shape,
                error_code,
                io,
            });
        }

        let encoded = serde_json::to_vec(&response)?;
        write_response(&mut write_half, &encoded).await?;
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

fn format_concise_error(err: &anyhow::Error) -> String {
    let mut parts: Vec<String> = Vec::new();
    for cause in err.chain() {
        let s = cause.to_string();
        let trimmed = s.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(prev) = parts.last_mut() {
            if *prev == trimmed
                || prev.contains(trimmed)
                || (trimmed.starts_with("Error code ") && trimmed.ends_with(prev.as_str()))
            {
                continue;
            }
            if trimmed.starts_with(prev.as_str()) {
                *prev = trimmed.to_string();
                continue;
            }
        }
        parts.push(trimmed.to_string());
    }
    if parts.is_empty() {
        err.to_string()
    } else {
        parts.join(": ")
    }
}

fn summarize_flight_error(raw: &str) -> String {
    let (redacted, _) = olem_firewall::redact_secrets(raw);
    let collapsed = redacted.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.chars().take(120).collect()
}

fn classify_flight_outcome(
    response: &DaemonResponse,
) -> (&'static str, Option<String>, Option<String>) {
    match response {
        DaemonResponse::Error { message } => {
            ("error", Some(summarize_flight_error(message)), None)
        }
        DaemonResponse::Apply(result)
        | DaemonResponse::ApplyCommitted {
            response: result, ..
        } => {
            let op_id = result.op_id.clone();
            if result.edit_status != EditStatus::Committed {
                ("error", Some(format!("{:?}", result.edit_status)), op_id)
            } else if !matches!(
                result.verify_status,
                VerifyStatus::NotRequested | VerifyStatus::Passed
            ) {
                ("error", Some(format!("{:?}", result.verify_status)), op_id)
            } else if result.error.is_some() {
                ("warn", Some("committed_with_warning".into()), op_id)
            } else {
                ("ok", None, op_id)
            }
        }
        DaemonResponse::Verify(report)
            if !report.passed || report.tainted_by_concurrent_edit =>
        {
            (
                "error",
                Some(format!("{:?}", verify_status_from_report(report))),
                None,
            )
        }
        DaemonResponse::Verify(report) if report.persistence_warning.is_some() => {
            ("warn", Some("verify_receipt_warning".into()), None)
        }
        DaemonResponse::CodeMode { result } if result.status != CodeModeStatus::Ok => {
            let detail = result
                .error
                .as_deref()
                .map(summarize_flight_error)
                .filter(|s| !s.is_empty());
            let code = match detail {
                Some(msg) => format!("{:?}: {msg}", result.status),
                None => format!("{:?}", result.status),
            };
            ("error", Some(code), None)
        }
        _ => ("ok", None, None),
    }
}

async fn execute_apply_two_phase<F, Fut>(
    effective_root: PathBuf,
    mut req: ApplyRequest,
    mut send_fn: F,
) -> Result<ApplyResponse>
where
    F: FnMut(DaemonRequest) -> Fut,
    Fut: std::future::Future<Output = Result<DaemonResponse>>,
{
    if req.worktree_root.is_none() {
        req.worktree_root = Some(effective_root.clone());
    }
    let verify_scope = req.verify;
    let effective_root = req.worktree_root.clone().unwrap_or(effective_root);

    let (op_id, mut response, post_apply_hashes) =
        match send_fn(DaemonRequest::ApplyCommit(req)).await? {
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
        let (cur_snap, cur_plan) = if crate::engine::verify_status_and_scope_reusable(
            response.verify_status,
            response.verify_report.as_ref(),
            scope,
        ) {
            let prev_snap = response
                .verify_report
                .as_ref()
                .map(|r| r.input_snapshot_id.clone())
                .unwrap_or_default();
            let snap_root = effective_root.clone();
            let keys: Vec<String> = post_apply_hashes.keys().cloned().collect();
            let changed: Vec<String> = response.files.iter().map(|f| f.path.clone()).collect();
            tokio::task::spawn_blocking(move || {
                let snap = olem_verify::compute_input_snapshot_id(&snap_root, &keys).ok();
                let plan = (snap.as_deref() == Some(prev_snap.as_str()))
                    .then(|| {
                        olem_verify::compute_verify_plan_id(
                            &snap_root,
                            &snap_root,
                            &VerifyRequest {
                                worktree_root: Some(snap_root.clone()),
                                scope,
                                changed_files: changed,
                                ..Default::default()
                            },
                        )
                    })
                    .flatten();
                (snap, plan)
            })
            .await
            .unwrap_or((None, None))
        } else {
            (None, None)
        };
        if !crate::engine::verify_satisfies_requested_scope(
            response.verify_status,
            response.verify_report.as_ref(),
            scope,
            cur_snap.as_deref(),
            cur_plan.as_deref(),
        ) {
            let vreq = VerifyRequest {
                worktree_root: Some(effective_root),
                scope,
                changed_files: response.files.iter().map(|f| f.path.clone()).collect(),
                expected_post_apply_hashes: post_apply_hashes,
                op_id: Some(op_id.clone()),
                client_env: olem_proto::capture_client_toolchain_env(),
                ..Default::default()
            };
            let commit_warn = response.error.clone();
            let join_warn = |prev: Option<String>, next: Option<String>| match (prev, next) {
                (Some(a), Some(b)) if !a.is_empty() && !b.is_empty() => Some(format!("{a}; {b}")),
                (Some(a), _) if !a.is_empty() => Some(a),
                (_, Some(b)) if !b.is_empty() => Some(b),
                _ => None,
            };
            match send_fn(DaemonRequest::Verify(vreq)).await {
                Ok(DaemonResponse::Verify(mut vresp)) => {
                    let pw = vresp.persistence_warning.take();
                    response.verify_status = verify_status_from_report(&vresp);
                    response.error = join_warn(commit_warn, pw);
                    response.verify_report = Some(vresp);
                }
                Ok(DaemonResponse::Error { message }) => {
                    response.verify_status = VerifyStatus::InfraError;
                    response.error = join_warn(
                        commit_warn,
                        Some(format!(
                            "edits committed durably on disk (op_id={op_id}), but inline verification failed: {message}; re-run olem_verify without re-applying edits"
                        )),
                    );
                    response.verify_report = None;
                }
                Ok(other) => {
                    response.verify_status = VerifyStatus::InfraError;
                    response.error = join_warn(
                        commit_warn,
                        Some(format!(
                            "edits committed durably on disk (op_id={op_id}), but received unexpected verification response: {other:?}"
                        )),
                    );
                    response.verify_report = None;
                }
                Err(err) => {
                    response.verify_status = VerifyStatus::InfraError;
                    response.error = join_warn(
                        commit_warn,
                        Some(format!(
                            "edits committed durably on disk (op_id={op_id}), but inline verification timed out or disconnected: {err}; query `olem status --op {op_id}` or re-run olem_verify without re-applying edits"
                        )),
                    );
                    response.verify_report = None;
                }
            }
        }
    }
    Ok(response)
}

pub struct DaemonClient;

#[derive(Debug)]
struct UnconfirmedVerify(String);

impl std::fmt::Display for UnconfirmedVerify {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl DaemonClient {
    pub async fn apply_two_phase(
        socket_path: &Path,
        root: &Path,
        req: ApplyRequest,
    ) -> Result<ApplyResponse> {
        let sock = socket_path.to_path_buf();
        execute_apply_two_phase(root.to_path_buf(), req, move |r| {
            let sock = sock.clone();
            async move { Self::send(&sock, &r).await }
        })
        .await
    }

    pub async fn send(socket_path: &Path, request: &DaemonRequest) -> Result<DaemonResponse> {
        let timeout_dur = timeout_for_request(request);
        let deadline = tokio::time::Instant::now() + timeout_dur;
        let (mut response, mut stream) = tokio::time::timeout_at(deadline, async {
            let mut stream = IpcStream::connect(socket_path).await?;
            let response = Self::send_on_stream(&mut stream, request).await?;
            Ok::<_, anyhow::Error>((response, stream))
        })
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "daemon request timed out after {}s on {}",
                timeout_dur.as_secs(),
                socket_path.display()
            )
        })??;
        if let Some(ack) = response.take_explore_ack(request) {
            Self::acknowledge_explore(&mut stream, &ack, deadline).await;
        }
        Ok(response)
    }

    async fn send_on_stream(
        stream: &mut IpcStream,
        request: &DaemonRequest,
    ) -> Result<DaemonResponse> {
        let encoded = serde_json::to_vec(request)?;
        write_ipc_frame_async(stream, &encoded, MAX_IPC_REQUEST_BYTES).await?;
        let response = read_ipc_frame_async(stream, MAX_IPC_RESPONSE_BYTES)
            .await
            .context("failed to read daemon response")
            .and_then(|frame| frame.context("daemon closed connection without replying"))
            .and_then(|bytes| {
                serde_json::from_slice(&bytes).context("failed to parse daemon response JSON")
            });
        response.map_err(|err| {
            let DaemonRequest::Verify(verify) = request else {
                return err;
            };
            let action = verify.op_id.as_deref().map_or_else(
                || "check the running command before retrying".to_owned(),
                |id| format!("check `olem status --op {id}` before retrying"),
            );
            let message = format!("olem_verify outcome unknown after dispatch: {err:#}. {action}");
            log_daemon_event("warn", "verify_response_lost", &message);
            err.context(UnconfirmedVerify(message))
        })
    }

    // Once the response is decoded, neither a timeout nor a lost receipt
    // may replace it with an error or send the original request again.
    // Return whether the stream can safely go back into the pool.
    async fn acknowledge_explore(
        stream: &mut IpcStream,
        ack: &DaemonRequest,
        deadline: tokio::time::Instant,
    ) -> bool {
        let deadline = deadline.min(tokio::time::Instant::now() + timeout_for_request(ack));
        let error = match tokio::time::timeout_at(deadline, Self::send_on_stream(stream, ack)).await
        {
            Ok(Ok(DaemonResponse::SessionAck { .. })) => return true,
            Ok(Ok(DaemonResponse::Error { message })) => message,
            Ok(Ok(_)) => "unexpected response to explore acknowledgement".into(),
            Ok(Err(err)) => format!("{err:#}"),
            Err(err) => err.to_string(),
        };
        log_daemon_event("warn", "explore_ack_failed", &error);
        false
    }

    /// Legacy v2 (newline-delimited JSON) single-request helper used strictly during
    /// protocol upgrade retirement, `olem stop`, and `olem doctor` inspection.
    async fn send_legacy_v2(
        socket_path: &Path,
        request: &DaemonRequest,
        timeout_dur: Duration,
    ) -> Result<DaemonResponse> {
        tokio::time::timeout(timeout_dur, async {
            let mut stream = IpcStream::connect(socket_path).await?;
            let mut encoded = serde_json::to_string(request)?;
            encoded.push('\n');
            stream.write_all(encoded.as_bytes()).await?;
            stream.flush().await?;
            let mut reader = BufReader::new(stream).take(LEGACY_MAX_LINE_BYTES as u64);
            let mut line = String::new();
            let n = reader.read_line(&mut line).await?;
            if n == 0 {
                anyhow::bail!("legacy daemon closed connection without replying");
            }
            if !line.ends_with('\n') && n >= LEGACY_MAX_LINE_BYTES {
                anyhow::bail!("legacy daemon response line exceeded {LEGACY_MAX_LINE_BYTES} bytes");
            }
            serde_json::from_str::<DaemonResponse>(line.trim())
                .context("failed to parse legacy v2 daemon response JSON")
        })
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "legacy v2 daemon request timed out after {}ms on {}",
                timeout_dur.as_millis(),
                socket_path.display()
            )
        })?
    }

    fn legacy_v2_candidates(
        repo: &olem_proto::RepoIdentity,
        extra_endpoint: Option<&Path>,
    ) -> (Vec<PathBuf>, Option<DaemonDiscoveryRecord>) {
        let mut endpoints = Vec::new();
        let legacy_disc = repo
            .read_any_live_daemon_discovery()
            .filter(|rec| rec.protocol_version < DAEMON_PROTOCOL_VERSION);
        if let Some(ref disc) = legacy_disc {
            let ep = PathBuf::from(&disc.endpoint);
            if endpoint_exists(&ep) {
                endpoints.push(ep);
            }
        }
        let legacy_default = repo.legacy_v2_ipc_endpoint();
        if endpoint_exists(&legacy_default) && !endpoints.contains(&legacy_default) {
            endpoints.push(legacy_default);
        }
        if let Some(extra) = extra_endpoint
            && extra != repo.default_ipc_endpoint()
            && endpoint_exists(extra)
            && !endpoints.iter().any(|p| p == extra)
        {
            endpoints.push(extra.to_path_buf());
        }
        (endpoints, legacy_disc)
    }

    fn is_any_repo_leader_lock_held(repo: &olem_proto::RepoIdentity) -> bool {
        LeaderLock::is_locked(repo.lock_path())
            || repo
                .legacy_in_tree_olem_data_dir()
                .is_some_and(|d| LeaderLock::is_locked(d.join("daemon.lock")))
    }

    /// Probes whether an older-protocol (v2) daemon is actively serving this repository.
    pub async fn probe_legacy_daemon(repo: &olem_proto::RepoIdentity) -> Option<DaemonResponse> {
        let (candidates, legacy_disc) = Self::legacy_v2_candidates(repo, None);
        for ep in candidates {
            if let Ok(resp) =
                Self::send_legacy_v2(&ep, &DaemonRequest::Ping, LEGACY_V2_PROBE_TIMEOUT).await
                && matches!(&resp, DaemonResponse::Pong { repo_id, .. } if repo_id == &repo.repo_id)
            {
                return Some(resp);
            }
        }
        if let Some(disc) = legacy_disc
            && Self::is_any_repo_leader_lock_held(repo)
        {
            return Some(DaemonResponse::Pong {
                pid: disc.pid,
                repo_id: disc.repo_id,
                worktree_root: repo.worktree_root.clone(),
                version: disc.version,
                protocol_version: disc.protocol_version,
            });
        }
        None
    }

    async fn wait_for_leader_lock_release(
        repo: &olem_proto::RepoIdentity,
        timeout: Duration,
    ) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if !Self::is_any_repo_leader_lock_held(repo) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        !Self::is_any_repo_leader_lock_held(repo)
    }

    async fn retire_legacy_daemon_for_repo(
        repo: &olem_proto::RepoIdentity,
        extra_endpoint: Option<&Path>,
    ) -> Result<bool> {
        let (candidates, legacy_disc) = Self::legacy_v2_candidates(repo, extra_endpoint);
        for ep in candidates {
            let Ok(DaemonResponse::Pong {
                pid,
                repo_id,
                version,
                protocol_version,
                ..
            }) = Self::send_legacy_v2(&ep, &DaemonRequest::Ping, LEGACY_V2_PROBE_TIMEOUT).await
            else {
                continue;
            };
            if repo_id != repo.repo_id {
                continue;
            }
            let _ =
                Self::send_legacy_v2(&ep, &DaemonRequest::Shutdown, LEGACY_V2_PROBE_TIMEOUT).await;
            if Self::wait_for_leader_lock_release(repo, LEGACY_RETIRE_WAIT_TIMEOUT).await {
                return Ok(true);
            }
            if olem_proto::is_pid_alive(pid)
                && olem_proto::terminate_pid_gracefully(pid)
                && Self::wait_for_leader_lock_release(repo, LEGACY_SIGTERM_WAIT_TIMEOUT).await
            {
                return Ok(true);
            }
            anyhow::bail!(
                "legacy olem daemon (pid={pid}, version={version}, proto={protocol_version}, endpoint={}) failed to exit and still holds {} for repo {} (repo_id={}); stop pid {pid} and retry",
                ep.display(),
                repo.lock_path().display(),
                repo.worktree_root.display(),
                repo.repo_id,
            );
        }

        if let Some(disc) = legacy_disc
            && Self::is_any_repo_leader_lock_held(repo)
            && !Self::wait_for_leader_lock_release(repo, Duration::from_millis(500)).await
            && olem_proto::is_pid_alive(disc.pid)
        {
            anyhow::bail!(
                "legacy olem daemon (pid={}, version={}, proto={}, endpoint={}) did not respond to v2 upgrade handshake and still holds {} for repo {} (repo_id={}); stop pid {} and retry",
                disc.pid,
                disc.version,
                disc.protocol_version,
                disc.endpoint,
                repo.lock_path().display(),
                repo.worktree_root.display(),
                repo.repo_id,
                disc.pid,
            );
        }
        Ok(false)
    }

    pub async fn ensure_running(olem_bin: &Path, root: &Path, socket_path: &Path) -> Result<()> {
        let mut repo = olem_proto::discover_repo(root);
        let _ = repo.ensure_olem_data_dir_in_place();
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
                let _ = Self::send(&candidate_sock, &DaemonRequest::Shutdown).await;
                let _ = Self::wait_for_leader_lock_release(&repo, Duration::from_secs(3)).await;
            }
            Ok(DaemonResponse::Error { message }) if is_daemon_busy_message(&message) => {
                anyhow::bail!("{message}")
            }
            _ => {}
        }

        let active_sock = || {
            if socket_path == repo.default_ipc_endpoint() {
                repo.socket_path()
            } else {
                socket_path.to_path_buf()
            }
        };
        if let Ok(Some(_spawn_lock)) = LeaderLock::try_acquire(repo.spawn_lock_path()) {
            match Self::send(&active_sock(), &DaemonRequest::Ping).await {
                Ok(DaemonResponse::Pong {
                    version,
                    protocol_version,
                    ..
                }) if version == env!("CARGO_PKG_VERSION")
                    && protocol_version == DAEMON_PROTOCOL_VERSION =>
                {
                    return Ok(());
                }
                Ok(DaemonResponse::Error { message }) if is_daemon_busy_message(&message) => {
                    anyhow::bail!("{message}");
                }
                _ => {}
            }
            Self::retire_legacy_daemon_for_repo(&repo, Some(socket_path)).await?;
            if Self::send(&active_sock(), &DaemonRequest::Ping)
                .await
                .is_err()
            {
                olem_proto::spawn_detached_daemon(
                    olem_bin,
                    root,
                    socket_path,
                    &repo.daemon_log_path(),
                )?;
            }
        }

        let deadline = Instant::now() + DAEMON_START_WAIT_TIMEOUT;
        let mut poll_ms = 5u64;
        while Instant::now() < deadline {
            match Self::send(&active_sock(), &DaemonRequest::Ping).await {
                Ok(DaemonResponse::Pong {
                    protocol_version, ..
                }) if protocol_version == DAEMON_PROTOCOL_VERSION => {
                    return Ok(());
                }
                Ok(DaemonResponse::Error { message }) if is_daemon_busy_message(&message) => {
                    return Ok(());
                }
                _ => {
                    tokio::time::sleep(Duration::from_millis(poll_ms)).await;
                    poll_ms = (poll_ms * 2).min(30);
                }
            }
        }
        if Self::is_any_repo_leader_lock_held(&repo) {
            let lock_pid = repo
                .read_daemon_lock_pid()
                .or_else(|| repo.read_any_live_daemon_discovery().map(|d| d.pid));
            anyhow::bail!(
                "timed out waiting for olem v{DAEMON_PROTOCOL_VERSION} daemon on {} for repo {} (repo_id={}); {} is still held (pid={:?})",
                socket_path.display(),
                repo.worktree_root.display(),
                repo.repo_id,
                repo.lock_path().display(),
                lock_pid,
            );
        }
        anyhow::bail!(
            "timed out waiting for olem daemon on {} for repo {}",
            socket_path.display(),
            repo.worktree_root.display()
        )
    }

    pub async fn shutdown_if_running(socket_path: &Path) {
        if endpoint_exists(socket_path)
            && Self::send(socket_path, &DaemonRequest::Shutdown)
                .await
                .is_err()
        {
            let _ = Self::send_legacy_v2(
                socket_path,
                &DaemonRequest::Shutdown,
                LEGACY_V2_PROBE_TIMEOUT,
            )
            .await;
        }
    }

    /// Stops any active v3 or legacy v2 daemon belonging to `repo` (or listening on `explicit_socket`).
    pub async fn shutdown_for_repo(
        repo: &olem_proto::RepoIdentity,
        explicit_socket: Option<&Path>,
    ) {
        if let Some(sock) = explicit_socket {
            Self::shutdown_if_running(sock).await;
            let _ = Self::wait_for_leader_lock_release(repo, Duration::from_secs(2)).await;
            return;
        }
        let v3_sock = repo.socket_path();
        if endpoint_exists(&v3_sock) {
            let _ = Self::send(&v3_sock, &DaemonRequest::Shutdown).await;
            let _ = Self::wait_for_leader_lock_release(repo, Duration::from_secs(2)).await;
        }
        let _ = Self::retire_legacy_daemon_for_repo(repo, None).await;
    }

    pub fn is_recoverable_transport_error(err: &anyhow::Error) -> bool {
        if err.is::<UnconfirmedVerify>() {
            return false;
        }
        err.chain().any(|c| {
            c.downcast_ref::<std::io::Error>().is_some_and(|e| {
                #[cfg(windows)]
                if matches!(e.raw_os_error(), Some(231 | 233)) {
                    // ERROR_PIPE_BUSY (231) / ERROR_PIPE_NOT_CONNECTED (233)
                    return true;
                }
                matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound
                        | std::io::ErrorKind::ConnectionRefused
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::UnexpectedEof
                )
            })
        }) || {
            let msg = err.to_string();
            msg.contains("failed to connect to daemon socket")
                || msg.contains("failed to connect to daemon pipe")
                || msg.contains("daemon closed connection without replying")
        }
    }
}

#[derive(Default)]
struct ConnectionRecovery {
    generation: AtomicU64,
    result: tokio::sync::Mutex<Option<std::result::Result<(), String>>>,
}

impl ConnectionRecovery {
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
        let cur = self.generation.load(Ordering::Acquire);
        if cur == observed || (matches!(result.as_ref(), Some(Ok(()))) && !is_alive().await) {
            *result = Some(recovery().await.map_err(|err| format!("{err:#}")));
            self.generation.fetch_add(1, Ordering::Release);
        }
        match result.as_ref() {
            Some(Ok(())) => Ok(()),
            Some(Err(msg)) => anyhow::bail!("{msg}"),
            None => anyhow::bail!("daemon recovery did not complete"),
        }
    }
}

#[derive(Clone)]
struct CachedEndpoint {
    endpoint: PathBuf,
    verified_at: Instant,
}

struct PooledIpcStream {
    endpoint: PathBuf,
    generation: u64,
    stream: IpcStream,
    idle_since: Instant,
}

/// Dropping an unconfirmed response closes its stream and discards the
/// server's pending read. No connection is pooled until the receipt arrives.
pub(crate) struct PendingExploreAck {
    client: DaemonSessionClient,
    pooled: PooledIpcStream,
    session_id: String,
    token: u64,
    deadline: tokio::time::Instant,
}

impl PendingExploreAck {
    pub(crate) async fn confirm(mut self, selected: Option<&[(String, usize, usize)]>) {
        let ack = DaemonRequest::ExploreSessionAck {
            session_id: self.session_id,
            token: self.token,
            delivered: selected.map(<[_]>::to_vec),
        };
        if DaemonClient::acknowledge_explore(&mut self.pooled.stream, &ack, self.deadline).await {
            self.client.return_if_current(self.pooled);
        }
    }
}

fn replayable_request(request: &DaemonRequest) -> std::borrow::Cow<'_, DaemonRequest> {
    let mut request = std::borrow::Cow::Borrowed(request);
    if matches!(request.as_ref(), DaemonRequest::Apply(r) | DaemonRequest::ApplyCommit(r) if r.op_id.as_deref().is_none_or(|s| s.trim().is_empty()))
        && let DaemonRequest::Apply(r) | DaemonRequest::ApplyCommit(r) = request.to_mut()
    {
        r.op_id = Some(next_client_op_id());
    }
    request
}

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
    endpoint_cache: Arc<Lock<Option<CachedEndpoint>>>,
    idle_stream: Arc<Lock<Option<PooledIpcStream>>>,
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
            endpoint_cache: Arc::new(Lock::new(None)),
            idle_stream: Arc::new(Lock::new(None)),
        }
    }

    fn resolve_endpoint_uncached(&self) -> (olem_proto::RepoIdentity, PathBuf) {
        let repo = olem_proto::discover_repo(&self.root);
        let endpoint = if self.socket_path == repo.default_ipc_endpoint() {
            repo.socket_path()
        } else if !endpoint_exists(&self.socket_path)
            && let Some(disc) = repo.read_live_daemon_discovery()
        {
            PathBuf::from(disc.endpoint)
        } else {
            self.socket_path.clone()
        };
        (repo, endpoint)
    }

    fn resolve_endpoint(&self) -> (Option<olem_proto::RepoIdentity>, PathBuf) {
        if let Some(ref c) = *self.endpoint_cache.lock()
            && c.verified_at.elapsed() < ENDPOINT_CACHE_TTL
        {
            return (None, c.endpoint.clone());
        }
        let (repo, ep) = self.resolve_endpoint_uncached();
        (Some(repo), ep)
    }

    pub(crate) fn seed_verified_endpoint(
        &self,
        _repo: olem_proto::RepoIdentity,
        endpoint: PathBuf,
    ) {
        *self.endpoint_cache.lock() = Some(CachedEndpoint {
            endpoint,
            verified_at: Instant::now(),
        });
    }

    pub(crate) fn clear_pooled_stream(&self) {
        *self.idle_stream.lock() = None;
    }

    fn clear_pooled_if(&self, pred: impl FnOnce(u64) -> bool) {
        let mut g = self.idle_stream.lock();
        if g.as_ref().is_some_and(|p| pred(p.generation)) {
            *g = None;
        }
    }

    fn take_pooled_stream(&self, endpoint: &Path, generation: u64) -> Option<IpcStream> {
        let p = self.idle_stream.lock().take()?;
        (p.endpoint == endpoint
            && p.generation == generation
            && p.idle_since.elapsed() < IDLE_STREAM_TTL)
            .then_some(p.stream)
    }

    fn maybe_return_pooled_stream(
        &self,
        request: &DaemonRequest,
        resp: &DaemonResponse,
        pooled: PooledIpcStream,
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
        self.return_if_current(pooled);
    }

    fn return_if_current(&self, mut pooled: PooledIpcStream) {
        if self.recovery.generation.load(Ordering::Acquire) == pooled.generation {
            pooled.idle_since = Instant::now();
            *self.idle_stream.lock() = Some(pooled);
        }
    }

    async fn send_once(
        &self,
        endpoint: &Path,
        generation: u64,
        request: &DaemonRequest,
    ) -> Result<(DaemonResponse, PooledIpcStream)> {
        let pooled = |stream| PooledIpcStream {
            endpoint: endpoint.to_path_buf(),
            generation,
            stream,
            idle_since: Instant::now(),
        };
        if let Some(mut stream) = self.take_pooled_stream(endpoint, generation) {
            match DaemonClient::send_on_stream(&mut stream, request).await {
                Ok(resp) => return Ok((resp, pooled(stream))),
                Err(err) if DaemonClient::is_recoverable_transport_error(&err) => {}
                Err(err) => return Err(err),
            }
        }
        let mut stream = IpcStream::connect(endpoint).await?;
        let resp = DaemonClient::send_on_stream(&mut stream, request).await?;
        Ok((resp, pooled(stream)))
    }

    pub async fn send(&self, request: &DaemonRequest) -> Result<DaemonResponse> {
        let (response, ack) = self.receive(request).await?;
        if let Some(ack) = ack {
            ack.confirm(None).await;
        }
        Ok(response)
    }

    pub(crate) async fn receive(
        &self,
        request: &DaemonRequest,
    ) -> Result<(DaemonResponse, Option<PendingExploreAck>)> {
        let timeout = timeout_for_request(request);
        let request = replayable_request(request);
        let deadline = tokio::time::Instant::now() + timeout;
        let (mut resp, pooled) =
            tokio::time::timeout_at(deadline, self.send_with_recovery(&request))
                .await
                .map_err(|_| {
                    anyhow::anyhow!(
                        "daemon request timed out after {}s on {}",
                        timeout.as_secs(),
                        self.socket_path.display()
                    )
                })??;
        if let Some(DaemonRequest::ExploreSessionAck {
            session_id, token, ..
        }) = resp.take_explore_ack(&request)
        {
            Ok((
                resp,
                Some(PendingExploreAck {
                    client: self.clone(),
                    pooled,
                    session_id,
                    token,
                    deadline,
                }),
            ))
        } else {
            self.maybe_return_pooled_stream(&request, &resp, pooled);
            Ok((resp, None))
        }
    }

    async fn send_with_recovery(
        &self,
        request: &DaemonRequest,
    ) -> Result<(DaemonResponse, PooledIpcStream)> {
        let observed = self.recovery.generation.load(Ordering::Acquire);
        let (uncached_repo, initial_ep) = self.resolve_endpoint();
        match self.send_once(&initial_ep, observed, request).await {
            Ok(resp) => {
                if let Some(repo) = uncached_repo {
                    self.seed_verified_endpoint(repo, initial_ep);
                }
                Ok(resp)
            }
            Err(first_err) => {
                *self.endpoint_cache.lock() = None;
                self.clear_pooled_if(|g| g == observed);
                if !DaemonClient::is_recoverable_transport_error(&first_err) {
                    return Err(first_err);
                }
                let Some(ref bin) = self.olem_bin else {
                    if uncached_repo.is_none() {
                        let (fresh_repo, fresh_ep) = self.resolve_endpoint_uncached();
                        if fresh_ep != initial_ep {
                            let resp = self.send_once(&fresh_ep, observed, request).await?;
                            self.seed_verified_endpoint(fresh_repo, fresh_ep);
                            return Ok(resp);
                        }
                    }
                    return Err(first_err);
                };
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
                            *self.endpoint_cache.lock() = None;
                            let (_, desired_ep) = self.resolve_endpoint_uncached();
                            DaemonClient::ensure_running(bin, &self.root, &desired_ep).await?;
                            let (active_repo, active_ep) = self.resolve_endpoint_uncached();
                            let attach = DaemonRequest::AttachSession {
                                session_id: self.session_id.clone(),
                                worktree_root: self.root.clone(),
                                client_pid: self.client_pid,
                                parent_pid: self.parent_pid,
                                host_session_id: self.host_session_id.clone(),
                            };
                            match DaemonClient::send(&active_ep, &attach).await? {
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
                self.clear_pooled_if(|g| g != new_gen);
                let (replay_repo, replay_ep) = self.resolve_endpoint();
                match self.send_once(&replay_ep, new_gen, request).await {
                    Ok(resp) => {
                        if let Some(repo) = replay_repo {
                            self.seed_verified_endpoint(repo, replay_ep);
                        }
                        Ok(resp)
                    }
                    Err(err) => {
                        *self.endpoint_cache.lock() = None;
                        self.clear_pooled_if(|g| g == new_gen);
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
        let client = self.clone();
        execute_apply_two_phase(self.root.clone(), req, move |r| {
            let client = client.clone();
            async move { client.send(&r).await }
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jsonrpc::McpCallOutcome;
    use crate::mcp::OlemMcpServer;
    use serde_json::json;
    use tempfile::tempdir;

    #[tokio::test]
    async fn lost_verify_response_on_pooled_stream_does_not_run_the_command_twice() {
        let dir = tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let endpoint = olem_proto::discover_repo(&root).default_ipc_endpoint();
        let mut listener = IpcListener::bind(&endpoint).unwrap();
        let client =
            DaemonSessionClient::new(root, endpoint, None, "test".into(), None, None, None);
        let server = tokio::spawn(async move {
            let mut socket = listener.accept().await.unwrap();
            read_ipc_frame_async(&mut socket, MAX_IPC_REQUEST_BYTES)
                .await
                .unwrap()
                .unwrap();
            let ack = serde_json::to_vec(&DaemonResponse::KvOk).unwrap();
            write_ipc_frame_async(&mut socket, &ack, MAX_IPC_RESPONSE_BYTES)
                .await
                .unwrap();
            let frame = read_ipc_frame_async(&mut socket, MAX_IPC_REQUEST_BYTES)
                .await
                .unwrap()
                .unwrap();
            assert!(matches!(
                serde_json::from_slice(&frame).unwrap(),
                DaemonRequest::Verify(_)
            ));
            socket.write_all(&64u32.to_le_bytes()).await.unwrap();
            tokio::task::yield_now().await;
            socket.write_all(b"{\"status\":").await.unwrap();
            drop(socket);
            assert!(
                tokio::time::timeout(Duration::from_millis(200), listener.accept())
                    .await
                    .is_err()
            );
        });
        client.send(&DaemonRequest::Ping).await.unwrap();
        let request = DaemonRequest::Verify(VerifyRequest {
            op_id: Some("lost-ack".into()),
            ..Default::default()
        });
        let err = client.send(&request).await.unwrap_err();
        assert!(
            err.to_string().contains("olem status --op lost-ack"),
            "{err:#}"
        );
        assert!(!DaemonClient::is_recoverable_transport_error(&err));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn request_frames_enforce_cap_and_reject_truncated_payloads() {
        let mut oversized = (1024u32).to_le_bytes().to_vec();
        oversized.extend_from_slice(&vec![b'a'; 1024]);
        let mut r = BufReader::new(&oversized[..]);
        assert!(
            read_request_frame(&mut r, 64, Duration::from_secs(1))
                .await
                .is_err()
        );

        let mut truncated = (64u32).to_le_bytes().to_vec();
        truncated.extend_from_slice(b"{\"op\":\"pin");
        let mut r2 = BufReader::new(&truncated[..]);
        let err = read_request_frame(&mut r2, 1024, Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("EOF")
                || err.to_string().contains("eof")
                || err.to_string().contains("early")
        );
    }

    #[tokio::test]
    async fn test_concurrent_jitter_failfast_api_and_taint_detection() {
        let dir = tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("src/a.rs"),
            "pub fn cond(a: bool, b: bool) -> bool { a || b }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/only_a.rs"),
            "pub fn only(a: bool) -> bool { a }\n",
        )
        .unwrap();
        std::fs::write(root.join("src/unrelated.rs"), "pub fn u() -> i32 { 1 }\n").unwrap();

        let mut half_frame = (64u32).to_le_bytes().to_vec();
        half_frame.extend_from_slice(&[b'x'; 10]);
        let mut rd = BufReader::new(&half_frame[..]);
        assert_eq!(
            read_request_frame(&mut rd, 4096, Duration::from_secs(1))
                .await
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::UnexpectedEof
        );

        let sock = root.join("olem-test.sock");
        let srv_task =
            tokio::spawn(DaemonServer::new(OlemEngine::open(&root).unwrap(), sock.clone()).serve());
        let mut leader_pid = 0u32;
        for _ in 0..80 {
            if let Ok(DaemonResponse::Pong { pid, .. }) =
                DaemonClient::send(&sock, &DaemonRequest::Ping).await
            {
                leader_pid = pid;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_ne!(leader_pid, 0);
        DaemonServer::new(OlemEngine::open(&root).unwrap(), sock.clone())
            .serve()
            .await
            .unwrap();

        let unknown = DaemonRequest::Verify(VerifyRequest {
            op_id: Some("nonexistent-op".into()),
            commands: vec!["echo unexpected".into()],
            ..Default::default()
        });
        let reply = DaemonClient::send(&sock, &unknown).await.unwrap();
        assert!(
            matches!(reply, DaemonResponse::Error { message } if message.contains("unknown op_id=nonexistent-op"))
        );
        let conflict = DaemonRequest::ApplyCommit(olem_proto::ApplyRequest {
            edits: vec![olem_proto::FileEdit::CreateFile {
                path: "src/a.rs".into(),
                create: "overwrite".into(),
                overwrite: false,
            }],
            ..Default::default()
        });
        let DaemonResponse::ApplyCommitted {
            op_id, response, ..
        } = DaemonClient::send(&sock, &conflict).await.unwrap()
        else {
            panic!("expected a structured apply conflict")
        };
        assert_eq!(response.edit_status, EditStatus::AbortedConflict);
        assert!(olem_proto::recent_flights(32).iter().any(|entry| {
            entry.op_id.as_ref() == Some(&op_id)
                && entry.status == "error"
                && entry.error_code.as_deref() == Some("AbortedConflict")
        }));

        let mut futs = Vec::new();
        for _ in 0..10 {
            let s = sock.clone();
            futs.push(tokio::spawn(async move {
                DaemonClient::send(&s, &DaemonRequest::Ping).await
            }));
        }
        for f in futs {
            match f.await.unwrap().unwrap() {
                DaemonResponse::Pong { pid, .. } => assert_eq!(pid, leader_pid),
                other => panic!("expected Pong, got {other:?}"),
            }
        }
        match DaemonClient::send(&sock, &DaemonRequest::Status)
            .await
            .unwrap()
        {
            DaemonResponse::Status {
                diagnostics: Some(d),
                ..
            } => assert!(d.heavy_permits_max >= 1 && d.light_permits_max >= 1),
            other => panic!("expected Status with diagnostics, got {other:?}"),
        }
        DaemonClient::shutdown_if_running(&sock).await;
        let _ = srv_task.await;

        let mcp = OlemMcpServer::direct(OlemEngine::open(&root).unwrap());
        let bad_apply = mcp
            .handle_tool_call(
                "olem_apply",
                serde_json::from_value(json!({
                    "edits": [{ "path": "src/a.rs", "start_line": 1, "end_line": 1, "content": "clobber", "overwrite": true }]
                })).unwrap(),
            )
            .await;
        assert!(
            matches!(bad_apply, McpCallOutcome::ToolError(ref m) if m.contains("[E_AMBIGUOUS_APPLY_EDIT]"))
        );
        assert!(
            std::fs::read_to_string(root.join("src/a.rs"))
                .unwrap()
                .contains("a || b")
        );

        let exp = mcp
            .handle_tool_call(
                "olem_explore",
                serde_json::from_value(json!({ "queries": [{ "pattern": "a || b" }] })).unwrap(),
            )
            .await;
        assert!(
            matches!(exp, McpCallOutcome::Ok(ref txt) if txt.contains("src/a.rs") && txt.contains("a || b") && !txt.contains("only_a.rs"))
        );

        let taint = olem_verify::run_verify_with_hook(
            &root,
            &VerifyRequest {
                scope: olem_proto::VerifyScope::Affected,
                changed_files: vec!["src/a.rs".into()],
                commands: vec!["echo ok".into()],
                ..Default::default()
            },
            None,
            Some(&|r| {
                std::fs::write(r.join("src/unrelated.rs"), "pub fn u() -> i32 { 99999 }\n").unwrap()
            }),
        )
        .await
        .unwrap();
        assert!(taint.tainted_by_concurrent_edit && !taint.passed);
    }

    async fn spawn_mock_v2_daemon(
        repo: olem_proto::RepoIdentity,
        endpoint: PathBuf,
        release_lock_delay: Option<Duration>,
    ) -> (tokio::task::JoinHandle<()>, Arc<AtomicBool>) {
        let lock = LeaderLock::try_acquire(repo.lock_path())
            .unwrap()
            .expect("mock v2 daemon should acquire leader lock");
        cleanup_endpoint_file(&endpoint);
        let mut listener = IpcListener::bind(&endpoint).unwrap();
        let pid = std::process::id();
        repo.write_daemon_discovery(&DaemonDiscoveryRecord {
            endpoint: endpoint.to_string_lossy().into_owned(),
            pid,
            version: "0.1.5".to_string(),
            protocol_version: 2,
            repo_id: repo.repo_id.clone(),
            started_at_epoch_secs: now_epoch_secs(),
        })
        .unwrap();
        let shutdown_seen = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&shutdown_seen);
        let handle = tokio::spawn(async move {
            let _hold_lock = lock;
            loop {
                let Ok(stream) = listener.accept().await else {
                    break;
                };
                let (r, mut w) = tokio::io::split(stream);
                let mut br = BufReader::new(r);
                let mut line = String::new();
                if br.read_line(&mut line).await.unwrap_or(0) == 0 {
                    continue;
                }
                let Ok(req) = serde_json::from_str::<DaemonRequest>(line.trim()) else {
                    continue;
                };
                match req {
                    DaemonRequest::Ping => {
                        let resp = DaemonResponse::Pong {
                            pid,
                            repo_id: repo.repo_id.clone(),
                            worktree_root: repo.worktree_root.clone(),
                            version: "0.1.5".to_string(),
                            protocol_version: 2,
                        };
                        let mut out = serde_json::to_string(&resp).unwrap();
                        out.push('\n');
                        let _ = w.write_all(out.as_bytes()).await;
                        let _ = w.flush().await;
                    }
                    DaemonRequest::Shutdown => {
                        flag.store(true, Ordering::Release);
                        let mut out = serde_json::to_string(&DaemonResponse::ShutdownAck).unwrap();
                        out.push('\n');
                        let _ = w.write_all(out.as_bytes()).await;
                        let _ = w.flush().await;
                        if let Some(delay) = release_lock_delay {
                            drop(listener);
                            cleanup_endpoint_file(&endpoint);
                            tokio::time::sleep(delay).await;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            cleanup_endpoint_file(&endpoint);
        });
        (handle, shutdown_seen)
    }

    #[tokio::test]
    async fn legacy_v2_daemon_is_probed_and_retired_waiting_for_lock_release() {
        let dir = tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let repo = olem_proto::discover_repo(&root);
        let v2_ep = repo.legacy_v2_ipc_endpoint();

        // Simulate a v2 daemon that unlinks its socket first and releases daemon.lock 150ms later.
        let (task, shutdown_seen) = spawn_mock_v2_daemon(
            repo.clone(),
            v2_ep.clone(),
            Some(Duration::from_millis(150)),
        )
        .await;

        assert!(LeaderLock::is_locked(repo.lock_path()));
        // New v3 socket_path ignores v2 discovery and points at v3 endpoint.
        assert_eq!(repo.socket_path(), repo.default_ipc_endpoint());

        // Doctor-style probe still detects the running v2 daemon.
        match DaemonClient::probe_legacy_daemon(&repo).await {
            Some(DaemonResponse::Pong {
                protocol_version,
                repo_id,
                ..
            }) => {
                assert_eq!(protocol_version, 2);
                assert_eq!(repo_id, repo.repo_id);
            }
            other => panic!("expected legacy v2 Pong, got {other:?}"),
        }

        // Retiring the legacy daemon sends v2 Shutdown and waits until daemon.lock is truly freed.
        let retired = DaemonClient::retire_legacy_daemon_for_repo(&repo, None)
            .await
            .unwrap();
        assert!(retired);
        assert!(shutdown_seen.load(Ordering::Acquire));
        assert!(
            !LeaderLock::is_locked(repo.lock_path()),
            "daemon.lock must already be released when retire returns"
        );
        let _ = task.await;
    }

    #[tokio::test]
    async fn stuck_legacy_v2_daemon_reports_actionable_repo_and_pid_error() {
        let dir = tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let repo = olem_proto::discover_repo(&root);
        let v2_ep = repo.legacy_v2_ipc_endpoint();

        // release_lock_delay = None -> mock v2 daemon refuses to exit and keeps daemon.lock held.
        let (task, shutdown_seen) = spawn_mock_v2_daemon(repo.clone(), v2_ep.clone(), None).await;
        let err = DaemonClient::retire_legacy_daemon_for_repo(&repo, None)
            .await
            .expect_err("stuck legacy daemon must return diagnostic error");
        let msg = err.to_string();
        assert!(shutdown_seen.load(Ordering::Acquire));
        assert!(
            msg.contains(&repo.repo_id),
            "error should include repo_id: {msg}"
        );
        assert!(
            msg.contains(&std::process::id().to_string()),
            "error should include pid: {msg}"
        );
        assert!(
            msg.contains("daemon.lock"),
            "error should include lock path: {msg}"
        );
        task.abort();
        let _ = task.await;
        cleanup_endpoint_file(&v2_ep);
    }

    #[test]
    fn anonymous_session_pid_liveness_sweep_throttles_to_once_per_second() {
        let sessions = Lock::new(HashMap::new());
        for i in 0..8 {
            sessions.lock().insert(
                format!("sess-{i}"),
                SessionRecord {
                    last_seen: 100,
                    client_pid: Some(10_000 + i),
                },
            );
        }
        let last_sweep = AtomicU64::new(0);
        let probe_calls = std::cell::Cell::new(0usize);

        // 100 anonymous requests within epoch second 200 -> probes each session PID exactly once (8 total).
        for _ in 0..100 {
            refresh_anonymous_session_liveness(&sessions, &last_sweep, 200, |_pid| {
                probe_calls.set(probe_calls.get() + 1);
                true
            });
        }
        assert_eq!(probe_calls.get(), 8);
        assert!(sessions.lock().values().all(|r| r.last_seen == 200));

        // Next second (201) -> allows one fresh sweep across the 8 sessions (16 total across 200 requests).
        for _ in 0..100 {
            refresh_anonymous_session_liveness(&sessions, &last_sweep, 201, |_pid| {
                probe_calls.set(probe_calls.get() + 1);
                true
            });
        }
        assert_eq!(probe_calls.get(), 16);
        assert!(sessions.lock().values().all(|r| r.last_seen == 201));
    }

    #[test]
    fn flight_shape_reports_sizes_only() {
        use olem_proto::{ExploreQuery, ExploreRequest, ImpactRequest};
        let explore = DaemonRequest::Explore(ExploreRequest {
            queries: vec![ExploreQuery::Lexical {
                pattern: "sk-live-SECRETSECRET1234".into(),
                path: None,
                glob: None,
                case_sensitive: None,
                word: None,
                output_mode: None,
                max_results: None,
            }],
            read_files: vec!["secrets/prod.env".into()],
            ..Default::default()
        });
        let shape = request_flight_shape(&explore).unwrap();
        assert_eq!(shape, "queries=1 outlines=0 reads=1");
        assert!(!shape.contains("SECRET") && !shape.contains("prod.env"));

        let impact = DaemonRequest::Impact(ImpactRequest {
            symbols: vec!["a".into(), "b".into()],
            paths: vec!["src/lib.rs".into()],
            line: Some(3),
            ..Default::default()
        });
        assert_eq!(
            request_flight_shape(&impact).as_deref(),
            Some("symbols=2 paths=1 line=true")
        );
        assert_eq!(request_flight_shape(&DaemonRequest::Ping), None);
    }

    #[test]
    fn flight_outcome_records_code_mode_failures_and_redacts_secrets() {
        use olem_proto::CodeModeResponse;

        let ok = DaemonResponse::CodeMode {
            result: CodeModeResponse {
                status: CodeModeStatus::Ok,
                output: "1".into(),
                truncated: false,
                js_heap_peak_bytes: 0,
                managed_heap_peak_bytes: 0,
                rss_bytes: 0,
                duration_ms: 12,
                sdk_calls: 1,
                error: None,
            },
        };
        assert_eq!(classify_flight_outcome(&ok), ("ok", None, None));

        let secret = format!("ghp_{}", "A1b2C3d4E5f6".repeat(3));
        let timed_out = DaemonResponse::CodeMode {
            result: CodeModeResponse {
                status: CodeModeStatus::TimedOutKilled,
                output: String::new(),
                truncated: false,
                js_heap_peak_bytes: 0,
                managed_heap_peak_bytes: 0,
                rss_bytes: 0,
                duration_ms: 660,
                sdk_calls: 0,
                error: Some(format!("worker failed\ntoken={secret}")),
            },
        };
        let (status, code, op_id) = classify_flight_outcome(&timed_out);
        assert_eq!(status, "error");
        assert!(op_id.is_none());
        let code = code.expect("expected flight error code");
        assert!(code.starts_with("TimedOutKilled: worker failed"), "{code}");
        assert!(!code.contains('\n'), "error_code must stay single-line: {code}");
        assert!(!code.contains(&secret), "secret leaked into flight log: {code}");

        let err_resp = DaemonResponse::Error {
            message: format!("boom {secret}"),
        };
        let (err_status, err_code, _) = classify_flight_outcome(&err_resp);
        assert_eq!(err_status, "error");
        let err_code = err_code.unwrap();
        assert!(!err_code.contains(&secret), "secret leaked: {err_code}");
    }

    #[test]
    fn format_concise_error_deduplicates_sqlite_suffix_and_preserves_context() {
        #[derive(Debug)]
        struct FakeSqliteLeaf(&'static str);
        impl std::fmt::Display for FakeSqliteLeaf {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.0)
            }
        }
        impl std::error::Error for FakeSqliteLeaf {}

        #[derive(Debug)]
        struct FakeSqliteOuter {
            msg: &'static str,
            src: FakeSqliteLeaf,
        }
        impl std::fmt::Display for FakeSqliteOuter {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.msg)
            }
        }
        impl std::error::Error for FakeSqliteOuter {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.src)
            }
        }

        let raw_lock = anyhow::Error::new(FakeSqliteOuter {
            msg: "database is locked",
            src: FakeSqliteLeaf("Error code 5: database is locked"),
        });
        assert_eq!(format_concise_error(&raw_lock), "database is locked");

        let wrapped = anyhow::Error::new(FakeSqliteOuter {
            msg: "attempt to write a readonly database",
            src: FakeSqliteLeaf("Error code 8: attempt to write a readonly database"),
        })
        .context("failed to persist worktree index manifest");
        assert_eq!(
            format_concise_error(&wrapped),
            "failed to persist worktree index manifest: attempt to write a readonly database"
        );
    }
}
