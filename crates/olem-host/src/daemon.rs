use anyhow::{Context, Result};
use olem_proto::{
    ApplyRequest, ApplyResponse, CodeModeStatus, DAEMON_PROTOCOL_VERSION, DaemonDiagnostics,
    DaemonDiscoveryRecord, DaemonRequest, DaemonResponse, DiskIoBucket, EditStatus, ExecRequest,
    ExecResponse, ExploreRequest,
    FlightEntry, IpcListener, IpcStream, LeaderLock, Lock, MAX_IPC_REQUEST_BYTES,
    MAX_IPC_RESPONSE_BYTES, OlemMode, TxLock, VerifyRequest, VerifyScope, VerifyStatus,
    cleanup_endpoint_file,
    current_disk_io_bucket, endpoint_exists, init_flight_log_file, log_daemon_event, next_req_id,
    now_epoch_ms, read_ipc_frame_async, recent_flights, record_flight, snapshot_disk_io,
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
use tokio::sync::{OwnedSemaphorePermit, Semaphore, SemaphorePermit, watch};

use crate::engine::{
    DEFAULT_SESSION_ID, OlemEngine, PendingExploreCommit, VerifyStartOutcome,
    merge_optional_errors, verification_after_commit,
};

const DEFAULT_DAEMON_IDLE_TIMEOUT: Duration = Duration::from_secs(600);
const DEFAULT_VERIFY_TIMEOUT_SECS: u64 = 180;
const DEFAULT_QUERY_TIMEOUT_SECS: u64 = 45;
const DEFAULT_META_TIMEOUT_SECS: u64 = 10;
const DEFAULT_PING_TIMEOUT_SECS: u64 = 3;
const ORPHAN_SESSION_TTL_SECS: u64 = 1800;
const MAX_DAEMON_CONNECTIONS: usize = 256;
// Limit simultaneous frame materialization so many slow clients cannot multiply the byte cap.
const MAX_CONCURRENT_FRAME_READS: usize = 8;
const FRAME_BUDGET_GRANULARITY: usize = 64 * 1024;
const GLOBAL_FRAME_BUDGET_BYTES: usize = 512 * 1024 * 1024;
const GLOBAL_FRAME_BUDGET_PERMITS: usize = GLOBAL_FRAME_BUDGET_BYTES / FRAME_BUDGET_GRANULARITY;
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
const LEGACY_PROBE_TIMEOUT: Duration = Duration::from_millis(750);
const LEGACY_RETIRE_WAIT_TIMEOUT: Duration = Duration::from_millis(2_500);
const LEGACY_SIGTERM_WAIT_TIMEOUT: Duration = Duration::from_millis(1_500);
const LEGACY_MAX_LINE_BYTES: usize = 64 * 1024;
const DAEMON_START_WAIT_TIMEOUT: Duration = Duration::from_secs(5);
// Keep the daemon-side override bounded even when a custom client uses larger frames.
const MAX_DAEMON_FRAME_BYTES: usize = 64 * 1024 * 1024;
static QUEUE_TIMEOUT_WARNED: AtomicBool = AtomicBool::new(false);
static FRAME_BYTES_WARNED: AtomicBool = AtomicBool::new(false);

fn is_daemon_busy_message(message: &str) -> bool {
    message.starts_with("daemon busy:")
}

fn parse_request_queue_timeout(raw: Option<&str>) -> Result<Duration, String> {
    let Some(raw) = raw else {
        return Ok(DEFAULT_REQUEST_QUEUE_TIMEOUT);
    };
    let millis = raw
        .parse::<u64>()
        .map_err(|_| "must be an unsigned integer number of milliseconds".to_string())?;
    if millis == 0 {
        return Err("must be greater than zero milliseconds".to_string());
    }
    Ok(Duration::from_millis(millis))
}

fn parse_max_request_frame_bytes(raw: Option<&str>) -> Result<usize, String> {
    let Some(raw) = raw else {
        return Ok(MAX_IPC_REQUEST_BYTES);
    };
    let bytes = raw
        .parse::<usize>()
        .map_err(|_| "must be an unsigned integer number of bytes".to_string())?;
    if bytes == 0 {
        return Err("must be greater than zero bytes".to_string());
    }
    if bytes > MAX_DAEMON_FRAME_BYTES {
        return Err(format!(
            "must be no greater than {MAX_DAEMON_FRAME_BYTES} bytes"
        ));
    }
    Ok(bytes)
}

fn daemon_env_value(name: &str) -> Result<Option<String>, String> {
    match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err("must contain valid UTF-8 text".to_string()),
    }
}

fn warn_invalid_daemon_setting_once(
    name: &'static str,
    reason: &str,
    fallback: impl std::fmt::Display,
) {
    let warned = match name {
        "OLEM_DAEMON_QUEUE_TIMEOUT_MS" => &QUEUE_TIMEOUT_WARNED,
        "OLEM_DAEMON_MAX_FRAME_BYTES" => &FRAME_BYTES_WARNED,
        _ => return,
    };
    if warned
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
        .is_ok()
    {
        log_daemon_event(
            "warn",
            "daemon_config_invalid",
            &format!("setting={name} reason={reason}; using fallback={fallback}"),
        );
    }
}

fn default_request_queue_timeout() -> Duration {
    match daemon_env_value("OLEM_DAEMON_QUEUE_TIMEOUT_MS")
        .and_then(|raw| parse_request_queue_timeout(raw.as_deref()))
    {
        Ok(timeout) => timeout,
        Err(reason) => {
            warn_invalid_daemon_setting_once(
                "OLEM_DAEMON_QUEUE_TIMEOUT_MS",
                &reason,
                format!("{}ms", DEFAULT_REQUEST_QUEUE_TIMEOUT.as_millis()),
            );
            DEFAULT_REQUEST_QUEUE_TIMEOUT
        }
    }
}

fn max_request_frame_bytes() -> usize {
    match daemon_env_value("OLEM_DAEMON_MAX_FRAME_BYTES")
        .and_then(|raw| parse_max_request_frame_bytes(raw.as_deref()))
    {
        Ok(bytes) => bytes,
        Err(reason) => {
            warn_invalid_daemon_setting_once(
                "OLEM_DAEMON_MAX_FRAME_BYTES",
                &reason,
                format!("{} bytes", MAX_IPC_REQUEST_BYTES),
            );
            MAX_IPC_REQUEST_BYTES
        }
    }
}

#[cfg(test)]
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

async fn read_request_frame_budgeted<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
    timeout: Duration,
    budget: Arc<Semaphore>,
) -> std::io::Result<Option<(Vec<u8>, OwnedSemaphorePermit)>> {
    tokio::time::timeout(timeout, async {
        let mut header = [0u8; 4];
        let mut filled = 0;
        while filled < header.len() {
            let n = reader.read(&mut header[filled..]).await?;
            if n == 0 {
                if filled == 0 {
                    return Ok(None);
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    format!(
                        "stage=ipc_header received={filled} expected=4 error=unexpected EOF"
                    ),
                ));
            }
            filled += n;
        }
        let len = u32::from_le_bytes(header) as usize;
        let max = max_bytes.min(u32::MAX as usize).min(usize::MAX - 4);
        if len == 0 || len > max {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("stage=ipc_header IPC frame length {len} out of bounds (1..={max})"),
            ));
        }
        let units = len.saturating_add(FRAME_BUDGET_GRANULARITY - 1)
            / FRAME_BUDGET_GRANULARITY;
        let permit = budget
            .acquire_many_owned(units as u32)
            .await
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "daemon frame budget is closed",
                )
            })?;
        // Match the reservation to the materialized payload and avoid growth
        // reallocations that can temporarily exceed the byte budget.
        let mut payload = Vec::with_capacity(len);
        let received = reader.take(len as u64).read_to_end(&mut payload).await?;
        if received != len {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!(
                    "stage=ipc_payload received={received} expected={len} error=unexpected EOF"
                ),
            ));
        }
        Ok(Some((payload, permit)))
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
    if write_busy_and_close(&mut stream, message).await.is_ok() {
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

fn request_policy(req: &DaemonRequest) -> (RequestAdmissionClass, u64) {
    use RequestAdmissionClass::{CodeMode, Exempt, Heavy, HeavyCallbackEligible};

    match req {
        DaemonRequest::Ping
        | DaemonRequest::Status
        | DaemonRequest::Shutdown
        | DaemonRequest::AttachSession { .. }
        | DaemonRequest::DetachSession { .. }
        | DaemonRequest::ClearSessionReads { .. }
        | DaemonRequest::ExploreSessionAck { .. } => (Exempt, DEFAULT_PING_TIMEOUT_SECS),
        DaemonRequest::KvPut { .. }
        | DaemonRequest::KvGet { .. }
        | DaemonRequest::GetOperation { .. }
        | DaemonRequest::RecordOpVerify { .. } => (Exempt, DEFAULT_META_TIMEOUT_SECS),
        DaemonRequest::Explore(_) | DaemonRequest::Impact(_) => {
            (HeavyCallbackEligible, DEFAULT_QUERY_TIMEOUT_SECS)
        }
        DaemonRequest::ExploreSession { .. }
        | DaemonRequest::ApplyCommit(_)
        | DaemonRequest::IndexWorktree { .. } => (Heavy, DEFAULT_QUERY_TIMEOUT_SECS),
        DaemonRequest::Apply(_) | DaemonRequest::Verify(_) | DaemonRequest::Exec(_) => {
            (Heavy, DEFAULT_VERIFY_TIMEOUT_SECS)
        }
        DaemonRequest::CodeMode(_) => (CodeMode, DEFAULT_QUERY_TIMEOUT_SECS),
    }
}

enum RequestPermit<'a> {
    Exempt,
    Worker {
        _slot: SemaphorePermit<'a>,
    },
    CodeMode {
        _code_mode: SemaphorePermit<'a>,
        _heavy: SemaphorePermit<'a>,
        active: &'a AtomicUsize,
    },
}

impl Drop for RequestPermit<'_> {
    fn drop(&mut self) {
        if let Self::CodeMode { active, .. } = self {
            active.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

enum PermitAcquireOutcome<'a> {
    Acquired(RequestPermit<'a>),
    Busy(&'static str),
    ClientDisconnected,
}

// A pipelined frame belongs to the next dispatch. Leave it in the reader.
async fn disconnected(reader: &mut (impl AsyncBufRead + Unpin)) {
    if matches!(reader.fill_buf().await, Ok(buf) if !buf.is_empty()) {
        std::future::pending::<()>().await;
    }
}

async fn acquire_frame_read_permit<'a, R: AsyncBufRead + Unpin>(
    admission: &'a DaemonAdmission,
    shutdown_rx: &mut watch::Receiver<bool>,
    reader: &mut R,
) -> Result<Option<SemaphorePermit<'a>>> {
    if *shutdown_rx.borrow() {
        return Ok(None);
    }

    // Wait for the first byte before consuming one of the bounded read slots.
    // Idle clients must not be able to reserve all frame readers.
    tokio::select! {
        _ = shutdown_rx.changed() => return Ok(None),
        result = tokio::time::timeout(REQUEST_FRAME_TIMEOUT, reader.fill_buf()) => {
            match result {
                Ok(Ok(buf)) if !buf.is_empty() => {}
                Ok(Ok(_)) => return Ok(None),
                Ok(Err(error)) => return Err(error.into()),
                Err(_) => anyhow::bail!(
                    "stage=ipc_read frame header timed out after {}s",
                    REQUEST_FRAME_TIMEOUT.as_secs()
                ),
            }
        }
    }

    tokio::select! {
        _ = shutdown_rx.changed() => Ok(None),
        result = tokio::time::timeout(REQUEST_FRAME_TIMEOUT, admission.frame_read_permits.acquire()) => {
            match result {
                Ok(Ok(permit)) => Ok(Some(permit)),
                Ok(Err(error)) => Err(error.into()),
                Err(_) => anyhow::bail!(
                    "stage=ipc_read frame admission timed out after {}s",
                    REQUEST_FRAME_TIMEOUT.as_secs()
                ),
            }
        }
    }
}

struct DaemonAdmission {
    connection_permits: Arc<Semaphore>,
    callback_connection_permits: Arc<Semaphore>,
    reject_permits: Arc<Semaphore>,
    frame_read_permits: Semaphore,
    frame_budget: Arc<Semaphore>,
    heavy_permits: Semaphore,
    code_mode_permits: Semaphore,
    callback_headroom_permits: Semaphore,
    active_code_mode: AtomicUsize,
    request_queue_timeout: Duration,
}

impl DaemonAdmission {
    fn default_limits() -> Self {
        Self {
            connection_permits: Arc::new(Semaphore::new(MAX_DAEMON_CONNECTIONS)),
            callback_connection_permits: Arc::new(Semaphore::new(CALLBACK_HEADROOM_REQUESTS)),
            reject_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_REJECTORS)),
            frame_read_permits: Semaphore::new(MAX_CONCURRENT_FRAME_READS),
            frame_budget: Arc::new(Semaphore::new(GLOBAL_FRAME_BUDGET_PERMITS)),
            heavy_permits: Semaphore::new(MAX_HEAVY_REQUESTS),
            code_mode_permits: Semaphore::new(MAX_CODE_MODE_REQUESTS),
            callback_headroom_permits: Semaphore::new(CALLBACK_HEADROOM_REQUESTS),
            active_code_mode: AtomicUsize::new(0),
            request_queue_timeout: default_request_queue_timeout(),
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
            heavy_permits_max: MAX_HEAVY_REQUESTS,
            light_permits_avail: self.connection_permits.available_permits(),
            light_permits_max: MAX_DAEMON_CONNECTIONS,
            code_mode_permits_avail: self.code_mode_permits.available_permits(),
            code_mode_permits_max: MAX_CODE_MODE_REQUESTS,
            tx_lock_held,
            active_explore_scans: engine.active_explore_scans(),
            recent_flights: recent_flights(25),
            process_disk_io: snapshot_disk_io(),
        })
    }

    async fn acquire_class(&self, class: RequestAdmissionClass) -> Option<RequestPermit<'_>> {
        use RequestAdmissionClass::{CodeMode, Exempt, Heavy, HeavyCallbackEligible};

        let slot = match class {
            Exempt => return Some(RequestPermit::Exempt),
            CodeMode => {
                let code = self.code_mode_permits.acquire().await.ok()?;
                let heavy = self.heavy_permits.acquire().await.ok()?;
                self.active_code_mode.fetch_add(1, Ordering::AcqRel);
                return Some(RequestPermit::CodeMode {
                    _code_mode: code,
                    _heavy: heavy,
                    active: &self.active_code_mode,
                });
            }
            HeavyCallbackEligible if self.active_code_mode.load(Ordering::Acquire) > 0 => {
                tokio::select! {
                    biased;
                    slot = self.heavy_permits.acquire() => slot,
                    slot = self.callback_headroom_permits.acquire() => slot,
                }
            }
            Heavy | HeavyCallbackEligible => self.heavy_permits.acquire().await,
        };
        Some(RequestPermit::Worker { _slot: slot.ok()? })
    }

    async fn acquire_or_disconnect(
        &self,
        class: RequestAdmissionClass,
        reader: &mut (impl AsyncBufRead + Unpin),
    ) -> PermitAcquireOutcome<'_> {
        use PermitAcquireOutcome::{Acquired, Busy, ClientDisconnected};

        if class == RequestAdmissionClass::Exempt {
            return Acquired(RequestPermit::Exempt);
        }
        tokio::select! {
            result = tokio::time::timeout(self.request_queue_timeout, self.acquire_class(class)) => match result {
                Ok(Some(permit)) => Acquired(permit),
                Ok(None) => Busy("daemon busy: server shutting down"),
                Err(_) => Busy("daemon busy: request queue timed out; retry shortly"),
            },
            _ = disconnected(reader) => ClientDisconnected,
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

// All repository daemons scan the same cache. Only throttle automatic scans.
fn verify_gc_if_due(
    cache_root: &Path,
    collect: impl FnOnce() -> Result<olem_verify::VerifyCacheGcReport>,
) -> Result<()> {
    const INTERVAL: Duration = Duration::from_secs(10 * 60);
    let Some(_lock) = olem_proto::try_lock_file(&cache_root.join("verify-gc.lock"))? else {
        return Ok(());
    };
    let stamp = cache_root.join("last-verify-gc");
    if stamp.try_exists()?
        && std::fs::metadata(&stamp)?
            .modified()?
            .elapsed()
            .is_ok_and(|age| age < INTERVAL)
    {
        return Ok(());
    }
    collect()?;
    std::fs::write(&stamp, []).with_context(|| format!("update {}", stamp.display()))
}

async fn maintain(engine: OlemEngine) {
    if let Err(error) = engine.store.maintain_retention_default().await {
        log_daemon_event(
            "warn",
            "daemon_maintenance_failed",
            &format!("stage=store_retention error={error:#}"),
        );
    }
    let repo = engine.repo.clone();
    let gc = tokio::task::spawn_blocking(move || {
        crate::session::gc_if_due(&repo);
        verify_gc_if_due(
            &olem_proto::olem_cache_root(),
            olem_verify::gc_verify_cache_default,
        )
    })
    .await;
    let message = match gc {
        Ok(Ok(_)) => return,
        Ok(Err(err)) => format!("stage=verify_gc error={err:#}"),
        Err(err) => format!("stage=gc_worker error={err}"),
    };
    log_daemon_event("warn", "daemon_maintenance_failed", &message);
}

fn timeout_for_request(req: &DaemonRequest) -> Duration {
    if let Ok(raw) = std::env::var("OLEM_DAEMON_CLIENT_TIMEOUT_SECS")
        && let Ok(secs) = raw.parse::<u64>()
        && secs >= 1
    {
        return Duration::from_secs(secs);
    }
    Duration::from_secs(request_policy(req).1)
}

use olem_proto::{format_concise_error, panic_payload_message};

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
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

async fn termination_signal() {
    let interrupt = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            log_daemon_event(
                "warn",
                "daemon_signal_error",
                &format!("signal=SIGINT error={err}"),
            );
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                return tokio::select! {
                    _ = term.recv() => (),
                    _ = interrupt => (),
                };
            }
            Err(err) => log_daemon_event(
                "warn",
                "daemon_signal_error",
                &format!("signal=SIGTERM error={err}"),
            ),
        }
    }
    interrupt.await;
}

const MAX_DAEMON_SESSIONS: usize = 512;
const SHUTDOWN_DRAIN_GRACE: Duration = Duration::from_secs(5);

#[derive(Default)]
struct CommitActivity {
    active: AtomicUsize,
    done: tokio::sync::Notify,
}

impl CommitActivity {
    fn enter(self: &Arc<Self>) -> CommitActivityGuard {
        self.active.fetch_add(1, Ordering::AcqRel);
        CommitActivityGuard(Arc::clone(self))
    }

    async fn drain(&self, deadline: tokio::time::Instant) -> bool {
        loop {
            let notified = self.done.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.active.load(Ordering::Acquire) == 0 {
                return true;
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return self.active.load(Ordering::Acquire) == 0;
            }
        }
    }
}

struct CommitActivityGuard(Arc<CommitActivity>);

impl Drop for CommitActivityGuard {
    fn drop(&mut self) {
        if self.0.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.done.notify_waiters();
        }
    }
}

pub struct DaemonServer {
    engine: OlemEngine,
    socket_path: PathBuf,
    started_at: Instant,
    admission: DaemonAdmission,
    shutdown: watch::Sender<bool>,
    last_active: AtomicU64,
    sessions: Lock<HashMap<String, SessionRecord>>,
    commits: Arc<CommitActivity>,
}

impl DaemonServer {
    pub fn new(engine: OlemEngine, socket_path: PathBuf) -> Self {
        Self {
            engine,
            socket_path,
            started_at: Instant::now(),
            admission: DaemonAdmission::default_limits(),
            shutdown: watch::Sender::new(false),
            last_active: AtomicU64::new(0),
            sessions: Lock::new(HashMap::new()),
            commits: Arc::new(CommitActivity::default()),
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
        let started_at = Instant::now();
        log_daemon_event(
            "info",
            "daemon_started",
            &format!(
                "pid={} version={} protocol={} socket={} worktree={}",
                std::process::id(),
                env!("CARGO_PKG_VERSION"),
                DAEMON_PROTOCOL_VERSION,
                self.socket_path.display(),
                self.engine.repo.worktree_root.display(),
            ),
        );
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
        if let Err(err) = self
            .engine
            .repo
            .write_daemon_discovery(&DaemonDiscoveryRecord {
                endpoint: self.socket_path.to_string_lossy().into_owned(),
                pid: self_pid,
                version: env!("CARGO_PKG_VERSION").to_string(),
                protocol_version: DAEMON_PROTOCOL_VERSION,
                repo_id: self.engine.repo.repo_id.clone(),
                started_at_epoch_secs: now_epoch_secs(),
            })
        {
            log_daemon_event("warn", "daemon_discovery_write_failed", &format!("{err:#}"));
        }
        olem_sandbox::spawn_worker_warmup_background();

        let server = Arc::new(self);
        let admission = &server.admission;
        let engine = &server.engine;
        server
            .last_active
            .store(now_epoch_secs(), Ordering::Relaxed);
        let mut shutdown = server.shutdown.subscribe();
        let mut connections = tokio::task::JoinSet::new();
        let signal = termination_signal();
        tokio::pin!(signal);

        let mut idle_tick = tokio::time::interval(Duration::from_secs(15));
        idle_tick.tick().await;
        let mut last_maintenance = now_epoch_secs();
        let mut maintenance = tokio::task::JoinSet::new();

        loop {
            tokio::select! {
                _ = &mut signal => break,
                _ = shutdown.changed() => break,
                Some(result) = connections.join_next(), if !connections.is_empty() => {
                    server.last_active.store(now_epoch_secs(), Ordering::Relaxed);
                    match result {
                        Ok(Ok(())) => {}
                        Ok(Err(err)) => log_daemon_event("warn", "daemon_client_conn_err", &format!("{err:#}")),
                        Err(err) if err.is_panic() => log_daemon_event("error", "daemon_conn_panic", &panic_payload_message(err.into_panic().as_ref())),
                        Err(err) => log_daemon_event("warn", "daemon_conn_cancelled", &err.to_string()),
                    }
                }
                Some(result) = maintenance.join_next(), if !maintenance.is_empty() => {
                    if let Err(err) = result {
                        log_daemon_event("warn", "daemon_maintenance_failed", &err.to_string());
                    }
                }
                _ = idle_tick.tick() => {
                    let now = now_epoch_secs();
                    let live_conns = connections.len();
                    let live_sessions = reap_dead_or_expired_sessions(&server.sessions, engine, now);
                    let elapsed = now.saturating_sub(server.last_active.load(Ordering::Relaxed));
                    let maint_due = live_conns == 0 && if live_sessions == 0 {
                        elapsed >= 60 && now.saturating_sub(last_maintenance) >= 60
                    } else {
                        engine.active_explore_scans() == 0 && now.saturating_sub(last_maintenance) >= 600
                    };
                    if maint_due && maintenance.is_empty() {
                        maintenance.spawn(maintain(engine.clone()));
                        last_maintenance = now;
                    }
                    if live_conns == 0 && live_sessions == 0 && elapsed >= DEFAULT_DAEMON_IDLE_TIMEOUT.as_secs() {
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
                        server.last_active.store(now_epoch_secs(), Ordering::Relaxed);
                        let server = Arc::clone(&server);
                        connections.spawn(async move {
                            let _permit = permit;
                            handle_connection(stream, &server, callback_only).await
                        });
                    }
                    Err(err) => {
                        log_daemon_event("warn", "daemon_accept_err", &err.to_string());
                        tokio::select! {
                            _ = tokio::time::sleep(Duration::from_millis(100)) => {}
                            _ = shutdown.changed() => break,
                            _ = &mut signal => break,
                        }
                    }
                }
            }
        }

        server.shutdown.send_replace(true);
        drop(listener);
        engine.repo.remove_daemon_discovery_if_pid(self_pid);
        // Drain in-flight connections before closing SQLite and releasing the leader lock.
        let drain_deadline = tokio::time::Instant::now() + SHUTDOWN_DRAIN_GRACE;
        while !connections.is_empty() {
            match tokio::time::timeout_at(drain_deadline, connections.join_next()).await {
                Ok(Some(Ok(Ok(())))) => {}
                Ok(Some(Ok(Err(err)))) => {
                    log_daemon_event("warn", "daemon_conn_drain_err", &err.to_string());
                }
                Ok(Some(Err(err))) => {
                    log_daemon_event("warn", "daemon_conn_join_err", &err.to_string());
                }
                Ok(None) => break,
                Err(_) => {
                    log_daemon_event(
                        "warn",
                        "daemon_shutdown_drain_timeout",
                        &format!("aborting {} remaining connection(s)", connections.len()),
                    );
                    connections.abort_all();
                    let aborted = async { while connections.join_next().await.is_some() {} };
                    if tokio::time::timeout(Duration::from_secs(2), aborted).await.is_err() {
                        log_daemon_event(
                            "warn",
                            "daemon_shutdown_abort_timeout",
                            "connection tasks did not exit after abort",
                        );
                    }
                    break;
                }
            }
        }
        // Aborted connection tasks may still have detached commits that already passed the
        // cancel boundary; give their receipts a bounded window before closing the store.
        let commit_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        if !server.commits.drain(commit_deadline).await {
            log_daemon_event(
                "warn",
                "daemon_shutdown_commit_drain_timeout",
                &format!(
                    "{} apply task(s) still active after drain grace",
                    server.commits.active.load(Ordering::Acquire)
                ),
            );
        }
        match tokio::time::timeout(Duration::from_secs(2), maintenance.join_next()).await {
            Ok(Some(Err(err))) => {
                log_daemon_event("warn", "daemon_maintenance_failed", &err.to_string());
            }
            Ok(_) => {}
            Err(_) => {
                log_daemon_event(
                    "warn",
                    "daemon_maintenance_drain_timeout",
                    "aborting unfinished maintenance task",
                );
                maintenance.abort_all();
            }
        }
        engine.shutdown().await;
        log_daemon_event(
            "info",
            "daemon_stopped",
            &format!(
                "pid={} uptime_ms={} worktree={}",
                self_pid,
                started_at.elapsed().as_millis(),
                engine.repo.worktree_root.display(),
            ),
        );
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
        DaemonRequest::Exec(_) => ("olem_exec", None),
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
        DaemonRequest::Exec(r) => Some(format!(
            "argv={} workdir={}",
            r.command.len(),
            r.workdir.is_some()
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
        if !matches!(tool, "olem_explore" | "olem_impact" | "olem_code_mode" | "olem_exec") {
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

fn inline_verify_error(id: &str, error: impl std::fmt::Display) -> String {
    format!(
        "edits committed durably on disk (op_id={id}), but inline verification failed: {error}; re-run olem_verify without re-applying edits"
    )
}

fn with_verify_warning(mut message: String, warning: Option<String>) -> String {
    if let Some(warning) = warning {
        message.push_str("; ");
        message.push_str(&warning);
    }
    message
}

/// An edit is already committed, so a client disconnect must not cancel its verification.
async fn verify_committed_operation(
    engine: &OlemEngine,
    id: String,
    request: VerifyRequest,
) -> DaemonResponse {
    let start = engine.begin_op_verify(&id).await;
    if start == VerifyStartOutcome::NotFound {
        return DaemonResponse::Error {
            message: format!(
                "unknown op_id={id}. Use a committed apply op_id or omit op_id for standalone verification"
            ),
        };
    }
    let (worker, op, allocation) = (engine.clone(), id.clone(), start.clone());
    let task = spawn_with_disk_io(async move {
        let result = if matches!(allocation, VerifyStartOutcome::Unpersisted(_)) {
            worker.verify(request).await
        } else {
            worker
                .verify_before_fix_clues(&request)
                .await
                .map(|(_, report)| report)
        };
        let error = result
            .as_ref()
            .err()
            .map(|err| inline_verify_error(&op, err));
        let warning = worker
            .finish_op_verify(&op, allocation, result.as_ref().ok(), error)
            .await;
        match result {
            Ok(mut report) => {
                report.persistence_warning =
                    merge_optional_errors(report.persistence_warning, warning);
                DaemonResponse::Verify(report)
            }
            Err(err) => DaemonResponse::Error {
                message: with_verify_warning(olem_proto::format_concise_error(&err), warning),
            },
        }
    });
    match task.await {
        Ok(response) => response,
        Err(err) => {
            let detail = if err.is_panic() {
                olem_proto::panic_payload_message(err.into_panic().as_ref())
            } else {
                err.to_string()
            };
            let message = format!("verify worker panicked: {detail}");
            log_daemon_event("error", "verify_worker_panic", &format!("op_id={id} {message}"));
            let warning = engine
                .finish_op_verify(&id, start, None, Some(message.clone()))
                .await;
            DaemonResponse::Error {
                message: with_verify_warning(message, warning),
            }
        }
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

struct Connection<'a> {
    server: &'a DaemonServer,
    reader: BufReader<tokio::io::ReadHalf<IpcStream>>,
    session_id: Option<String>,
    // Only the very next frame on this stream can confirm a response.
    pending: Option<(String, u64, PendingExploreCommit)>,
}

enum WatchCancel {
    Explore(Arc<AtomicBool>),
    Apply(Arc<AtomicU8>),
    Standalone,
}

struct WatchTask<T> {
    handle: Option<tokio::task::JoinHandle<Result<T>>>,
    cancel: Option<WatchCancel>,
}

impl<T> Drop for WatchTask<T> {
    fn drop(&mut self) {
        let (Some(handle), Some(cancel)) = (self.handle.as_ref(), self.cancel.as_ref()) else {
            return;
        };
        match cancel {
            WatchCancel::Explore(flag) => {
                flag.store(true, Ordering::Release);
                handle.abort();
            }
            WatchCancel::Apply(state) => {
                // Aborting is only safe before commit phase starts; after the commit CAS
                // fails, leaving handle running lets the detached commit and receipt finish.
                if state
                    .compare_exchange(
                        crate::engine::APPLY_CANCEL_ARMED,
                        crate::engine::APPLY_CANCELLED,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                {
                    handle.abort();
                }
            }
            WatchCancel::Standalone => handle.abort(),
        }
    }
}

impl Connection<'_> {
    async fn watch<T: Send + 'static, F: Future<Output = ()>>(
        &mut self,
        tag: &'static str,
        cancel: WatchCancel,
        work: impl Future<Output = Result<T>> + Send + 'static,
        on_disconnect: impl FnOnce(tokio::task::JoinHandle<Result<T>>) -> F,
    ) -> Result<Option<T>> {
        // Outer abort (e.g. shutdown drain timeout) drops `watch` without running on_disconnect.
        let mut guard = WatchTask {
            handle: Some(spawn_with_disk_io(work)),
            cancel: Some(cancel),
        };
        let joined = {
            let handle = guard.handle.as_mut().expect("watch task handle");
            tokio::select! {
                result = handle => Some(result),
                _ = disconnected(&mut self.reader) => None,
            }
        };
        let Some(joined) = joined else {
            let task = guard.handle.take().expect("watch task handle");
            guard.cancel = None;
            on_disconnect(task).await;
            return Ok(None);
        };
        guard.cancel = None;
        joined
            .map_err(|err| anyhow::anyhow!(format_join_error(tag, err)))?
            .map(Some)
    }

    async fn explore(
        &mut self,
        mut request: ExploreRequest,
        session: Option<String>,
        req_id: u64,
    ) -> Result<Option<DaemonResponse>> {
        let tag = if session.is_some() {
            request.defer_session_commit = true;
            "explore_session_req_panic"
        } else {
            "explore_req_panic"
        };
        let engine = self.server.engine.clone();
        let cancel = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&cancel);
        let work = async move {
            let (response, pending) = engine
                .prepare_explore(request, session.as_deref(), Some(flag))
                .await?;
            Ok((response, session.zip(pending)))
        };
        let Some((mut response, pending)) = self
            .watch(
                tag,
                WatchCancel::Explore(Arc::clone(&cancel)),
                work,
                |_| async move {
                    cancel.store(true, Ordering::Release);
                },
            )
            .await?
        else {
            return Ok(None);
        };
        if let Some((sid, commit)) = pending {
            response.session_commit_token = Some(req_id);
            self.pending = Some((sid, req_id, commit));
        }
        Ok(Some(DaemonResponse::Explore(response)))
    }

    async fn apply(
        &mut self,
        request: ApplyRequest,
        commit_only: bool,
        req_id: u64,
    ) -> Result<Option<DaemonResponse>> {
        use crate::engine::{APPLY_CANCEL_ARMED, APPLY_CANCELLED};

        let tag = if commit_only {
            "apply_commit_req_panic"
        } else {
            "apply_req_panic"
        };
        let engine = self.server.engine.clone();
        let cancel = Arc::new(AtomicU8::new(APPLY_CANCEL_ARMED));
        let flag = Arc::clone(&cancel);
        let activity = self.server.commits.enter();
        let work = async move {
            let _activity = activity;
            if commit_only {
                let (op_id, response, post_apply_hashes, _) = engine
                    .apply_commit_only_cancellable(request, Some(flag))
                    .await?;
                Ok(DaemonResponse::ApplyCommitted {
                    op_id,
                    response,
                    post_apply_hashes,
                })
            } else {
                engine
                    .apply_cancellable(request, Some(flag), OlemMode::default())
                    .await
                    .map(DaemonResponse::Apply)
            }
        };
        self.watch(
            tag,
            WatchCancel::Apply(Arc::clone(&cancel)),
            work,
            |task| async move {
                // After the commit starts the disk write and its receipt must finish together.
                if cancel
                    .compare_exchange(
                        APPLY_CANCEL_ARMED,
                        APPLY_CANCELLED,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_err()
                {
                    match task.await {
                        Ok(Ok(DaemonResponse::Apply(response) | DaemonResponse::ApplyCommitted { response, .. })) => {
                            log_daemon_event("warn", "apply_client_disconnected", &format!(
                                "req_id={req_id} stage=apply_commit op_id={} edit={:?} verify={:?}",
                                crate::diagnostic_id(response.op_id.as_deref()).unwrap_or("unavailable"),
                                response.edit_status, response.verify_status,
                            ));
                        }
                        _ => log_daemon_event("error", "apply_client_disconnected", &format!(
                            "req_id={req_id} stage=apply_commit outcome=unknown check_receipt_and_files=true"
                        )),
                    }
                }
            },
        )
        .await
    }

    async fn standalone(
        &mut self,
        request: DaemonRequest,
        tag: &'static str,
    ) -> Result<Option<DaemonResponse>> {
        let engine = self.server.engine.clone();
        let socket = self.server.socket_path.clone();
        let work = async move { engine.run_worktree_request(request, Some(&socket)).await };
        self.watch(tag, WatchCancel::Standalone, work, |task| async move {
            task.abort()
        })
        .await
    }

    async fn dispatch(
        &mut self,
        request: DaemonRequest,
        now: u64,
        req_id: u64,
    ) -> Result<Option<DaemonResponse>> {
        let server = self.server;
        let engine = &server.engine;
        let sessions = &server.sessions;
        let previous = self.pending.take();
        let response = match request {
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
                active_sessions: reap_dead_or_expired_sessions(sessions, engine, now),
                uptime_ms: server.started_at.elapsed().as_millis() as u64,
                diagnostics: server.admission.diagnostics(engine),
            },
            DaemonRequest::AttachSession {
                session_id,
                worktree_root,
                client_pid,
            } => {
                let root = engine.validate_worktree_root(&worktree_root)?;
                engine.register_session_meta(&session_id, &root);
                self.session_id = Some(session_id.clone());
                let mut evicted = Vec::new();
                let active_sessions = {
                    let mut sessions = sessions.lock();
                    if !sessions.contains_key(&session_id) && sessions.len() >= MAX_DAEMON_SESSIONS
                    {
                        sessions.retain(|sid, rec| {
                            let dead = match rec.client_pid {
                                Some(pid) => !olem_proto::is_pid_alive(pid),
                                None => now.saturating_sub(rec.last_seen) >= ORPHAN_SESSION_TTL_SECS,
                            };
                            if dead {
                                evicted.push(sid.clone());
                            }
                            !dead
                        });
                        if sessions.len() >= MAX_DAEMON_SESSIONS
                            && let Some(oldest) = sessions
                                .iter()
                                .min_by_key(|(_, rec)| rec.last_seen)
                                .map(|(sid, _)| sid.clone())
                        {
                            sessions.remove(&oldest);
                            evicted.push(oldest);
                        }
                    }
                    sessions.insert(
                        session_id,
                        SessionRecord {
                            last_seen: now,
                            client_pid,
                        },
                    );
                    sessions.len()
                };
                for sid in evicted {
                    engine.remove_session(&sid);
                }
                DaemonResponse::SessionAck { active_sessions }
            }
            DaemonRequest::DetachSession { session_id } => {
                if self.session_id.as_ref() == Some(&session_id) {
                    self.session_id = None;
                }
                engine.remove_session(&session_id);
                let mut sessions = sessions.lock();
                sessions.remove(&session_id);
                DaemonResponse::SessionAck {
                    active_sessions: sessions.len(),
                }
            }
            DaemonRequest::ExploreSessionAck {
                session_id,
                token,
                delivered,
            } => {
                let Some((sid, id, pending)) = previous else {
                    anyhow::bail!("unexpected explore acknowledgement")
                };
                anyhow::ensure!(
                    id == token && sid == session_id,
                    "unexpected explore acknowledgement"
                );
                if let Some(spans) = delivered {
                    engine.commit_attached_slices(pending, &spans);
                } else {
                    engine.commit_explore(pending);
                }
                DaemonResponse::SessionAck {
                    active_sessions: sessions.lock().len(),
                }
            }
            DaemonRequest::ClearSessionReads {
                session_id,
                worktree_root,
                drop_spans,
            } => {
                let root = worktree_root
                    .as_deref()
                    .map(|path| engine.validate_worktree_root(path))
                    .transpose()?;
                let sid = session_id
                    .as_deref()
                    .or(self.session_id.as_deref())
                    .unwrap_or(DEFAULT_SESSION_ID);
                if drop_spans.is_empty() {
                    engine.clear_session_reads_scoped(sid, root.as_deref());
                } else {
                    let root = root.as_deref().unwrap_or(&engine.repo.worktree_root);
                    engine.drop_session_read_spans(root, sid, &drop_spans);
                }
                DaemonResponse::ReadsCleared
            }
            DaemonRequest::Shutdown => DaemonResponse::ShutdownAck,
            DaemonRequest::KvPut { key, value } => {
                engine.store.kv_put(key, value).await?;
                DaemonResponse::KvOk
            }
            DaemonRequest::KvGet { key } => DaemonResponse::KvValue {
                value: engine.store.kv_get(key).await?,
            },
            DaemonRequest::IndexWorktree { .. } => engine
                .run_worktree_request(request, None)
                .await
                .map_err(|error| anyhow::anyhow!(format_concise_error(&error)))?,
            DaemonRequest::Explore(request) => return self.explore(request, None, req_id).await,
            DaemonRequest::ExploreSession {
                session_id,
                request,
            } => {
                if let Some(rec) = sessions.lock().get_mut(&session_id) {
                    rec.last_seen = now;
                }
                return self.explore(request, Some(session_id), req_id).await;
            }
            DaemonRequest::Apply(edit) => return self.apply(edit, false, req_id).await,
            DaemonRequest::ApplyCommit(edit) => return self.apply(edit, true, req_id).await,
            DaemonRequest::RecordOpVerify {
                op_id,
                verify_attempt,
                verify_status,
                verify_report,
                error,
            } => {
                anyhow::ensure!(
                    verify_attempt.is_some_and(|attempt| attempt > 0),
                    "op_id={op_id} requires verify_attempt >= 1"
                );
                if let Some(message) = engine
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
                    anyhow::bail!(message);
                }
                DaemonResponse::KvOk
            }
            DaemonRequest::GetOperation { op_id } => {
                let record = engine.get_operation(&op_id).await?;
                DaemonResponse::Operation {
                    op_id,
                    found: record.is_some(),
                    in_progress: record.as_ref().is_some_and(|(active, _)| *active),
                    response: record.map(|(_, response)| response),
                }
            }
            DaemonRequest::Exec(_) => {
                return self.standalone(request, "exec_req_panic").await;
            }
            DaemonRequest::Verify(verify) => {
                if let Some(id) = verify.op_id.clone() {
                    verify_committed_operation(engine, id, verify).await
                } else {
                    return self
                        .standalone(DaemonRequest::Verify(verify), "verify_req_panic")
                        .await;
                }
            }
            DaemonRequest::Impact(_) => return self.standalone(request, "impact_req_panic").await,
            DaemonRequest::CodeMode(_) => {
                return self.standalone(request, "code_mode_req_panic").await;
            }
        };
        Ok(Some(response))
    }
}

async fn handle_connection(
    stream: IpcStream,
    server: &DaemonServer,
    callback_only: bool,
) -> Result<()> {
    let mut shutdown_rx = server.shutdown.subscribe();
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut connection = Connection {
        server,
        reader: BufReader::new(read_half),
        session_id: None,
        pending: None,
    };
    let frame_cap = max_request_frame_bytes();
    let mut first_request = true;

    loop {
        if !first_request {
            if *shutdown_rx.borrow() {
                break;
            }
            let idle_res = tokio::select! {
                _ = shutdown_rx.changed() => break,
                res = tokio::time::timeout(IDLE_KEEPALIVE_TIMEOUT, connection.reader.fill_buf()) => res,
            };
            match idle_res {
                Ok(Ok(buf)) if !buf.is_empty() => {}
                Ok(Err(err)) => return Err(err.into()),
                _ => break,
            }
        }
        let Some(_frame_permit) =
            acquire_frame_read_permit(
                &server.admission,
                &mut shutdown_rx,
                &mut connection.reader,
            )
            .await?
        else {
            break;
        };
        let Some((frame, _frame_budget)) = tokio::select! (
            _ = shutdown_rx.changed() => break,
            res = read_request_frame_budgeted(
                &mut connection.reader,
                frame_cap,
                REQUEST_FRAME_TIMEOUT,
                Arc::clone(&server.admission.frame_budget),
            ) => res?,
        ) else {
            break;
        };
        drop(_frame_permit);
        // Frame budget bounds payload materialization only; holding it across dispatch or
        // response writes lets slow requests starve every other client's frame admission.
        first_request = false;
        let now = now_epoch_secs();
        server.last_active.store(now, Ordering::Relaxed);
        if let Some(ref sid) = connection.session_id
            && let Some(rec) = server.sessions.lock().get_mut(sid)
        {
            rec.last_seen = now;
        }
        let req_id = next_req_id();
        let req_started = Instant::now();
        let mut queue_wait_ms: Option<u64> = None;
        let req_io = Arc::new(DiskIoBucket::default());
        let (mut flight_tool, mut flight_op_id) = ("invalid_json", None);
        let mut flight_shape = None;
        let parsed_request = serde_json::from_slice::<DaemonRequest>(&frame);
        drop(frame);
        drop(_frame_budget);
        let response = match parsed_request {
            Ok(req) => {
                (flight_tool, flight_op_id) = request_flight_label(&req);
                flight_shape = request_flight_shape(&req);
                let _slow_request_watch =
                    SlowRequestWatch::arm(req_id, flight_tool, flight_shape.as_deref());
                let (class, _) = request_policy(&req);
                if callback_only
                    && !matches!(
                        class,
                        RequestAdmissionClass::Exempt
                            | RequestAdmissionClass::HeavyCallbackEligible
                    )
                {
                    log_daemon_event(
                        "warn",
                        "callback_only_rejected",
                        &format!("req_id={req_id} tool={flight_tool}"),
                    );
                    write_busy_and_close(
                        &mut write_half,
                        "daemon busy: connection limit reached; retry shortly",
                    )
                    .await?;
                    break;
                }
                let _request_permit = match server
                    .admission
                    .acquire_or_disconnect(class, &mut connection.reader)
                    .await
                {
                    PermitAcquireOutcome::Acquired(p) => p,
                    PermitAcquireOutcome::ClientDisconnected => {
                        log_daemon_event(
                            "info",
                            "client_disconnected",
                            &format!(
                                "req_id={req_id} tool={flight_tool} stage=admission_wait wait_ms={}",
                                req_started.elapsed().as_millis()
                            ),
                        );
                        return Ok(());
                    }
                    PermitAcquireOutcome::Busy(msg) => {
                        log_daemon_event(
                            "warn",
                            "daemon_busy",
                            &format!(
                                "req_id={req_id} tool={flight_tool} wait_ms={} msg={msg}",
                                req_started.elapsed().as_millis()
                            ),
                        );
                        write_busy_and_close(&mut write_half, msg).await?;
                        break;
                    }
                };
                queue_wait_ms = u64::try_from(req_started.elapsed().as_millis()).ok();
                match with_request_disk_io(
                    Arc::clone(&req_io),
                    connection.dispatch(req, now, req_id),
                )
                .await
                {
                    Ok(Some(response)) => response,
                    Ok(None) => {
                        log_daemon_event(
                            "info",
                            "client_disconnected",
                            &format!(
                                "req_id={req_id} tool={flight_tool} stage=dispatch dur_ms={}",
                                req_started.elapsed().as_millis()
                            ),
                        );
                        break;
                    }
                    Err(error) => DaemonResponse::Error {
                        message: format!(
                            "[req_id={req_id}] {}",
                            olem_proto::format_concise_error(&error)
                        ),
                    },
                }
            }
            Err(error) => {
                connection.pending = None;
                DaemonResponse::Error {
                    message: format!(
                        "invalid daemon request JSON at line {} column {} ({:?})",
                        error.line(),
                        error.column(),
                        error.classify()
                    ),
                }
            }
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
                        server.engine.repo.worktree_root.display(),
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
                op_id: crate::diagnostic_id(flight_op_id.as_deref()).map(str::to_owned),
                worktree: server
                    .engine
                    .repo
                    .worktree_root
                    .to_string_lossy()
                    .into_owned(),
                status: status.into(),
                dur_ms,
                shape: flight_shape,
                error_code: error_code.clone(),
                io,
                pid: Some(std::process::id()),
                session_id: connection.session_id.clone(),
                stage: flight_stage(flight_tool, &response, error_code.as_deref()),
                queue_wait_ms,
                error_detail: match &response {
                    DaemonResponse::Error { .. } if flight_tool == "invalid_json" => None,
                    DaemonResponse::Error { message } => Some(summarize_flight_error(message)),
                    _ => None,
                },
            });
        }

        let encoded = serde_json::to_vec(&response)?;
        write_response(&mut write_half, &encoded)
            .await
            .with_context(|| {
                format!(
                    "stage=ipc_write req_id={req_id} tool={flight_tool} bytes={}",
                    encoded.len()
                )
            })?;
        if matches!(response, DaemonResponse::ShutdownAck) {
            server.shutdown.send_replace(true);
            break;
        }
        if callback_only {
            break;
        }
    }
    Ok(())
}

fn flight_stage(tool: &str, response: &DaemonResponse, code: Option<&str>) -> Option<String> {
    let stage = match response {
        DaemonResponse::ApplyCommitted { .. } => "apply_commit",
        DaemonResponse::Apply(_) => "apply",
        DaemonResponse::Verify(report) if report.persistence_warning.is_some() => "verify_receipt",
        DaemonResponse::Verify(_) => "verify",
        DaemonResponse::Exec(_) => "exec",
        DaemonResponse::Error { .. } if tool == "invalid_json" => "ipc_decode",
        _ => code?
            .split_whitespace()
            .next()?
            .strip_prefix("stage=")
            .unwrap_or("dispatch"),
    };
    Some(stage.to_string())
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
        DaemonResponse::Explore(result) => {
            use olem_proto::ExploreResultItem;
            // Never copy query text, source, paths or regex diagnostics to the log.
            let failure = result.results.iter().find_map(|item| match item {
                ExploreResultItem::Error {
                    query_index,
                    message,
                } => {
                    let stage = message
                        .split_whitespace()
                        .next()
                        .filter(|s| {
                            matches!(
                                *s,
                                "stage=search_walk" | "stage=search_read" | "stage=ast_parse"
                            )
                        })
                        .unwrap_or("stage=explore_query");
                    Some(format!("{stage} query_index={query_index}"))
                }
                ExploreResultItem::Slices { slices } => slices
                    .iter()
                    .position(|s| s.content.starts_with("[Error]"))
                    .map(|index| format!("stage=read_slice index={index}")),
                _ => None,
            });
            if failure.is_none() && result.unavailable_outlines > 0 {
                return (
                    "warn",
                    Some(format!(
                        "stage=outline_read unavailable={}",
                        result.unavailable_outlines
                    )),
                    None,
                );
            }
            let status = if failure.is_none() {
                "ok"
            } else if result.all_failed() {
                "error"
            } else {
                "warn"
            };
            (status, failure, None)
        }
        DaemonResponse::Impact(result)
            if result
                .analysis
                .as_ref()
                .is_some_and(|a| a.unresolved_reasons.iter().any(|s| s == "semantic_parse"))
                || result
                    .revision
                    .as_ref()
                    .is_some_and(|r| r.parse_issue.is_some()) =>
        {
            ("warn", Some("stage=semantic_parse".into()), None)
        }
        DaemonResponse::Error { message } => (
            "error",
            Some(summarize_flight_error(strip_req_id_prefix(message))),
            None,
        ),
        DaemonResponse::Apply(result)
        | DaemonResponse::ApplyCommitted {
            response: result, ..
        } => {
            let op_id = result.op_id.clone();
            if result.edit_status != EditStatus::Committed {
                ("error", Some(format!("{:?}", result.edit_status)), op_id)
            } else if !result.succeeded() {
                ("error", Some(format!("{:?}", result.verify_status)), op_id)
            } else if result.error.is_some() {
                ("warn", Some("committed_with_warning".into()), op_id)
            } else {
                ("ok", None, op_id)
            }
        }
        DaemonResponse::Verify(report) if !report.passed || report.tainted_by_concurrent_edit => {
            ("error", Some(format!("{:?}", report.status())), None)
        }
        DaemonResponse::Verify(report) if report.persistence_warning.is_some() => {
            ("warn", Some("verify_receipt_warning".into()), None)
        }
        DaemonResponse::Exec(ExecResponse { report })
            if !report.passed || report.tainted_by_concurrent_edit =>
        {
            ("error", Some(format!("{:?}", report.status())), None)
        }
        DaemonResponse::Exec(ExecResponse { report }) if report.persistence_warning.is_some() => {
            ("warn", Some("exec_receipt_warning".into()), None)
        }
        DaemonResponse::CodeMode { result } if result.status != CodeModeStatus::Ok => {
            // Parser and runtime exceptions may include the user's code.
            if matches!(
                result.status,
                CodeModeStatus::RuntimeError | CodeModeStatus::TranspileError
            ) {
                return ("error", Some(format!("{:?}", result.status)), None);
            }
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

fn strip_req_id_prefix(msg: &str) -> &str {
    if let Some(rest) = msg.strip_prefix("[req_id=")
        && let Some((digits, tail)) = rest.split_once("] ")
        && !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
    {
        tail
    } else {
        msg
    }
}

async fn execute_apply_two_phase<F, Fut>(
    effective_root: PathBuf,
    mut req: ApplyRequest,
    mode: OlemMode,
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

    if let Some(mut request) = verification_after_commit(
        &effective_root,
        verify_scope,
        mode,
        &response,
        post_apply_hashes,
    )
    .await
    {
        request.op_id = Some(op_id.clone());
        request.client_env = olem_proto::capture_client_toolchain_env();
        let warning = match send_fn(DaemonRequest::Verify(request)).await {
            Ok(DaemonResponse::Verify(mut report)) => {
                let warning = report.persistence_warning.take();
                response.verify_status = report.status();
                response.verify_report = Some(report);
                warning
            }
            failure => {
                response.verify_status = VerifyStatus::InfraError;
                response.verify_report = None;
                Some(match failure {
                    Ok(DaemonResponse::Error { message }) => inline_verify_error(&op_id, message),
                    Ok(other) => format!(
                        "edits committed durably on disk (op_id={op_id}), but received unexpected verification response: {other:?}"
                    ),
                    Err(err) => format!(
                        "edits committed durably on disk (op_id={op_id}), but inline verification timed out or disconnected: {err}; query `olem status --op {op_id}` or re-run olem_verify without re-applying edits"
                    ),
                })
            }
        };
        response.error = merge_optional_errors(response.error.take(), warning);
    }
    Ok(response)
}

pub struct DaemonClient;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Retirement {
    Upgrade,
    Stop,
}

struct LegacyEndpoint {
    path: PathBuf,
    protocol: u32,
    expected_pid: Option<u32>,
}

impl LegacyEndpoint {
    async fn send(&self, request: &DaemonRequest) -> Result<DaemonResponse> {
        DaemonClient::send_legacy(&self.path, self.protocol, request).await
    }

    async fn ping(&self, repo: &olem_proto::RepoIdentity) -> Option<DaemonResponse> {
        let response = self.send(&DaemonRequest::Ping).await.ok()?;
        match &response {
            DaemonResponse::Pong {
                pid,
                repo_id,
                protocol_version,
                ..
            } if *repo_id == repo.repo_id
                && *protocol_version == self.protocol
                && self.expected_pid.is_none_or(|expected| expected == *pid) =>
            {
                Some(response)
            }
            _ => None,
        }
    }
}

#[derive(Debug)]
struct UnconfirmedExecution(String);

impl std::fmt::Display for UnconfirmedExecution {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for UnconfirmedExecution {}

// Only a complete length-prefixed frame can be executed. Keep that boundary
// visible to the outer timeout, including while reconnecting a stale stream.
struct Exchange<'a> {
    request: &'a DaemonRequest,
    dispatched: bool,
}

impl<'a> Exchange<'a> {
    fn new(request: &'a DaemonRequest) -> Self {
        Self {
            request,
            dispatched: false,
        }
    }

    async fn send(
        &mut self,
        stream: &mut (impl tokio::io::AsyncRead + AsyncWrite + Unpin),
    ) -> Result<DaemonResponse> {
        self.dispatched = false;
        let frame = olem_proto::ipc::encode_framed_ipc_request(self.request)?;
        stream.write_all(&frame).await?;
        self.dispatched = true;
        drop(frame);
        stream
            .flush()
            .await
            .map_err(|err| self.failure(err.into()))?;
        read_ipc_frame_async(stream, MAX_IPC_RESPONSE_BYTES)
            .await
            .context("failed to read daemon response")
            .and_then(|frame| frame.context("daemon closed connection without replying"))
            .and_then(|bytes| {
                serde_json::from_slice(&bytes).context("failed to parse daemon response JSON")
            })
            .map_err(|err| self.failure(err))
    }

    fn timeout(&self, endpoint: &Path, timeout: Duration) -> anyhow::Error {
        let (label, _) = request_flight_label(self.request);
        self.failure(anyhow::anyhow!(
            "daemon request '{label}' timed out after {}s on {}",
            timeout.as_secs(),
            endpoint.display()
        ))
    }

    fn failure(&self, err: anyhow::Error) -> anyhow::Error {
        if !self.dispatched {
            return err;
        }
        // A fingerprint is only a match while the original post-edit
        // hashes are still on disk. A concurrent edit can invalidate it.
        let check_command = "check the running command before retrying";
        let (event, unknown) = match self.request {
            DaemonRequest::Apply(_) | DaemonRequest::ApplyCommit(_) => (
                "apply_response_lost",
                "inspect the files and `olem status --diagnose` before retrying. Do not reapply an unconfirmed edit",
            ),
            DaemonRequest::Verify(_) => ("verify_response_lost", check_command),
            DaemonRequest::Exec(_) => ("exec_response_lost", check_command),
            DaemonRequest::Impact(req) if req.run_checks => {
                ("impact_checks_response_lost", check_command)
            }
            _ => return err,
        };
        let (label, op_id) = request_flight_label(self.request);
        let id = crate::diagnostic_id(op_id.as_deref());
        let action = match id {
            Some(id) => format!(
                "check `olem status --op {id}` before retrying. If no receipt is found, {unknown}"
            ),
            None => unknown.to_owned(),
        };
        let message = format!("{label} outcome unknown after dispatch: {err:#}. {action}");
        log_daemon_event(
            "warn",
            event,
            &format!(
                "tool={label} stage=ipc_response outcome=unknown op_id={}",
                id.unwrap_or("unavailable")
            ),
        );
        anyhow::Error::new(UnconfirmedExecution(message))
    }
}

impl OlemEngine {
    fn exec_verify_request(&self, mut request: ExecRequest) -> Result<VerifyRequest> {
        if let Some(workdir) = request.workdir.as_mut() {
            *workdir = workdir.trim().to_owned();
        }
        request.validate().map_err(anyhow::Error::msg)?;
        let root = self.resolve_root(request.worktree_root.as_ref())?;
        // Resolve and validate the directory against the live workspace now. The verifier
        // resolves the same relative path inside the frozen snapshot before spawning.
        let workdir = request
            .resolve_relative_workdir(&root)
            .map_err(anyhow::Error::msg)?;
        let command = request.quoted_command();
        Ok(VerifyRequest {
            worktree_root: Some(root),
            scope: VerifyScope::Affected,
            commands: vec![command],
            argv: Some(request.command),
            argv_workdir: workdir,
            client_env: request.client_env,
            mutate: Some(false),
            allow_network: false,
            rules: false,
            ..Default::default()
        })
    }

    // Direct MCP sessions and CLI commands use the same owned request. This path
    // excludes daemon lifecycle commands and the wire-only commit/ack protocol.
    pub(crate) async fn run_worktree_request(
        &self,
        request: DaemonRequest,
        callback_socket: Option<&Path>,
    ) -> Result<DaemonResponse> {
        Ok(match request {
            DaemonRequest::IndexWorktree { worktree_root } => {
                DaemonResponse::WorktreeIndexed(self.index_worktree(&worktree_root).await?)
            }
            DaemonRequest::Explore(req) => DaemonResponse::Explore(self.explore(req).await?),
            DaemonRequest::ExploreSession {
                session_id,
                request,
            } => DaemonResponse::Explore(
                self.explore_with_session(request, Some(&session_id))
                    .await?,
            ),
            DaemonRequest::Apply(req) => DaemonResponse::Apply(Box::pin(self.apply(req)).await?),
            DaemonRequest::Verify(req) => DaemonResponse::Verify(self.verify(req).await?),
            DaemonRequest::Exec(req) => {
                let cap = req.host_envelope_cap;
                // An arbitrary command cannot establish that a test failed or was fixed.
                let request = self.exec_verify_request(req)?;
                let (_, mut report) = self.verify_before_fix_clues(&request).await?;
                crate::mcp::ensure_exec_log_recovery(&self.store, &mut report, cap).await;
                DaemonResponse::Exec(ExecResponse { report })
            }
            DaemonRequest::Impact(req) => DaemonResponse::Impact(Box::new(self.impact(req).await?)),
            DaemonRequest::CodeMode(req) => DaemonResponse::CodeMode {
                result: self.code_mode(req, callback_socket).await?,
            },
            _ => anyhow::bail!("this request requires a running daemon"),
        })
    }
}

impl DaemonClient {
    /// Pick one execution path before starting work. A lost reply must never
    /// cause an edit to be executed again in a standalone engine.
    pub async fn run_once(
        repo: olem_proto::RepoIdentity,
        request: DaemonRequest,
    ) -> Result<DaemonResponse> {
        let socket = repo.socket_path();
        if Self::send(&socket, &DaemonRequest::Ping).await.is_err() {
            let engine = OlemEngine::open_for_repo(repo)?;
            let result = engine.run_worktree_request(request, None).await;
            engine.shutdown().await;
            return result;
        }
        repo.remember_project();
        if let DaemonRequest::Apply(req) = request {
            return Self::apply_two_phase(&socket, &repo.worktree_root, req)
                .await
                .map(DaemonResponse::Apply);
        }
        Self::send(&socket, &request).await?.into_result()
    }

    pub async fn apply_two_phase(
        socket_path: &Path,
        root: &Path,
        req: ApplyRequest,
    ) -> Result<ApplyResponse> {
        let sock = socket_path.to_path_buf();
        execute_apply_two_phase(root.to_path_buf(), req, OlemMode::default(), move |r| {
            let sock = sock.clone();
            async move { Self::send(&sock, &r).await }
        })
        .await
    }

    pub async fn send(socket_path: &Path, request: &DaemonRequest) -> Result<DaemonResponse> {
        let timeout_dur = timeout_for_request(request);
        let deadline = tokio::time::Instant::now() + timeout_dur;
        let mut exchange = Exchange::new(request);
        let (mut response, mut stream) = tokio::time::timeout_at(deadline, async {
            let mut stream = IpcStream::connect(socket_path).await?;
            let response = exchange.send(&mut stream).await?;
            Ok::<_, anyhow::Error>((response, stream))
        })
        .await
        .map_err(|_| exchange.timeout(socket_path, timeout_dur))??;
        if let Some(ack) = response.take_explore_ack(request) {
            Self::acknowledge_explore(&mut stream, &ack, deadline).await;
        }
        Ok(response)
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
        let error = match tokio::time::timeout_at(deadline, Exchange::new(ack).send(stream)).await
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

    /// Only lifecycle requests are compatible across daemon protocols. Protocols 3
    /// and later use the current framing, while protocol 2 reads one JSON line.
    async fn send_legacy(
        socket_path: &Path,
        protocol: u32,
        request: &DaemonRequest,
    ) -> Result<DaemonResponse> {
        tokio::time::timeout(LEGACY_PROBE_TIMEOUT, async {
            let mut stream = IpcStream::connect(socket_path).await?;
            if protocol >= 3 {
                return Exchange::new(request).send(&mut stream).await;
            }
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
                "legacy v{protocol} daemon request timed out after {}ms on {}",
                LEGACY_PROBE_TIMEOUT.as_millis(),
                socket_path.display()
            )
        })?
    }

    fn legacy_candidates(
        repo: &olem_proto::RepoIdentity,
        extra_endpoint: Option<&Path>,
    ) -> (Vec<LegacyEndpoint>, Option<DaemonDiscoveryRecord>) {
        let mut endpoints = Vec::new();
        let mut add = |path: PathBuf, protocol, expected_pid| {
            if endpoint_exists(&path)
                && !endpoints.iter().any(|ep: &LegacyEndpoint| ep.path == path)
            {
                endpoints.push(LegacyEndpoint {
                    path,
                    protocol,
                    expected_pid,
                });
            }
        };
        let legacy_disc = repo
            .read_any_live_daemon_discovery()
            .filter(|rec| (2..DAEMON_PROTOCOL_VERSION).contains(&rec.protocol_version));
        if let Some(ref disc) = legacy_disc {
            add(
                PathBuf::from(&disc.endpoint),
                disc.protocol_version,
                Some(disc.pid),
            );
        }
        for proto in (3..DAEMON_PROTOCOL_VERSION).rev() {
            add(repo.ipc_endpoint_for_protocol(proto), proto, None);
        }
        add(repo.legacy_v2_ipc_endpoint(), 2, None);
        if let Some(extra) = extra_endpoint
            && extra != repo.default_ipc_endpoint()
        {
            add(extra.to_path_buf(), 2, None);
        }
        (endpoints, legacy_disc)
    }

    fn is_any_repo_leader_lock_held(repo: &olem_proto::RepoIdentity) -> bool {
        LeaderLock::is_locked(repo.lock_path())
            || repo
                .legacy_in_tree_olem_data_dir()
                .is_some_and(|d| LeaderLock::is_locked(d.join("daemon.lock")))
    }

    /// Probes whether an older daemon is actively serving this repository.
    pub async fn probe_legacy_daemon(repo: &olem_proto::RepoIdentity) -> Option<DaemonResponse> {
        let (candidates, legacy_disc) = Self::legacy_candidates(repo, None);
        for ep in candidates {
            if let Some(resp) = ep.ping(repo).await {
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

    async fn check_framed_legacy_idle(
        repo: &olem_proto::RepoIdentity,
        endpoint: &Path,
        protocol: u32,
        pid: u32,
    ) -> Result<()> {
        let status = Self::send_legacy(endpoint, protocol, &DaemonRequest::Status)
            .await
            .with_context(|| {
                format!(
                    "could not check active sessions on Olem daemon (pid={pid}, proto={protocol}) for {} before upgrade",
                    repo.worktree_root.display()
                )
            })?;
        let DaemonResponse::Status {
            pid: status_pid,
            repo_id,
            active_sessions,
            diagnostics,
            ..
        } = status
        else {
            anyhow::bail!(
                "unexpected status from Olem daemon (pid={pid}, proto={protocol}) on {}",
                endpoint.display()
            );
        };
        anyhow::ensure!(
            status_pid == pid && repo_id == repo.repo_id,
            "Olem daemon identity changed during upgrade on {}",
            endpoint.display()
        );
        let busy = diagnostics.is_some_and(|d| {
            d.tx_lock_held
                || d.active_explore_scans != 0
                || d.heavy_permits_avail < d.heavy_permits_max
        });
        anyhow::ensure!(
            active_sessions == 0 && !busy,
            "Olem daemon (pid={pid}, proto={protocol}) for {} is in use (active sessions={active_sessions}, work in progress={busy}). Finish pending work and close older Olem clients, then retry the upgrade",
            repo.worktree_root.display()
        );
        Ok(())
    }

    async fn retire_legacy_daemon_for_repo(
        repo: &olem_proto::RepoIdentity,
        extra_endpoint: Option<&Path>,
        action: Retirement,
    ) -> Result<bool> {
        let (candidates, legacy_disc) = Self::legacy_candidates(repo, extra_endpoint);
        for ep in candidates {
            let Some(DaemonResponse::Pong {
                pid,
                version,
                protocol_version,
                ..
            }) = ep.ping(repo).await
            else {
                continue;
            };
            if protocol_version >= 3 && action == Retirement::Upgrade {
                Self::check_framed_legacy_idle(repo, &ep.path, protocol_version, pid).await?;
            }
            let _ = ep.send(&DaemonRequest::Shutdown).await;
            if Self::wait_for_leader_lock_release(repo, LEGACY_RETIRE_WAIT_TIMEOUT).await {
                return Ok(true);
            }
            if protocol_version == 2
                && repo.read_daemon_lock_pid() == Some(pid)
                && olem_proto::is_pid_alive(pid)
                && olem_proto::terminate_pid_gracefully(pid)
                && Self::wait_for_leader_lock_release(repo, LEGACY_SIGTERM_WAIT_TIMEOUT).await
            {
                return Ok(true);
            }
            anyhow::bail!(
                "legacy olem daemon (pid={pid}, version={version}, proto={protocol_version}, endpoint={}) failed to exit and still holds {} for repo {} (repo_id={}); stop pid {pid} and retry",
                ep.path.display(),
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
                "legacy olem daemon (pid={}, version={}, proto={}, endpoint={}) did not complete the upgrade handshake and still holds {} for repo {} (repo_id={}). Check the running daemon and retry",
                disc.pid,
                disc.version,
                disc.protocol_version,
                disc.endpoint,
                repo.lock_path().display(),
                repo.worktree_root.display(),
                repo.repo_id,
            );
        }
        Ok(false)
    }

    async fn daemon_ready(
        repo: &olem_proto::RepoIdentity,
        endpoint: &Path,
        retire_mismatch: bool,
    ) -> Result<bool> {
        match Self::send(endpoint, &DaemonRequest::Ping).await {
            Ok(DaemonResponse::Pong {
                pid,
                repo_id,
                version,
                protocol_version,
                ..
            }) => {
                anyhow::ensure!(
                    repo_id == repo.repo_id
                        && (3..=DAEMON_PROTOCOL_VERSION).contains(&protocol_version),
                    "refusing to replace Olem daemon for repo_id={repo_id}, proto={protocol_version} on {}",
                    endpoint.display()
                );
                if version == env!("CARGO_PKG_VERSION")
                    && protocol_version == DAEMON_PROTOCOL_VERSION
                {
                    return Ok(true);
                }
                // A custom socket can also point directly at an older framed daemon.
                if retire_mismatch {
                    if protocol_version < DAEMON_PROTOCOL_VERSION {
                        Self::check_framed_legacy_idle(repo, endpoint, protocol_version, pid)
                            .await?;
                    }
                    let _ = Self::send(endpoint, &DaemonRequest::Shutdown).await;
                    anyhow::ensure!(
                        Self::wait_for_leader_lock_release(repo, LEGACY_RETIRE_WAIT_TIMEOUT).await,
                        "Olem daemon (pid={pid}, proto={protocol_version}) still holds {} after shutdown",
                        repo.lock_path().display()
                    );
                }
            }
            Ok(DaemonResponse::Error { message }) if is_daemon_busy_message(&message) => {
                anyhow::bail!("{message}")
            }
            _ => {}
        }
        Ok(false)
    }

    pub async fn ensure_running(olem_bin: &Path, root: &Path, socket_path: &Path) -> Result<()> {
        let mut repo = olem_proto::discover_repo(root);
        repo.ensure_olem_data_dir_in_place()?;
        let use_default = socket_path == repo.default_ipc_endpoint();
        let active_sock = || {
            if (use_default || !endpoint_exists(socket_path))
                && let Some(disc) = repo.read_live_daemon_discovery()
            {
                PathBuf::from(disc.endpoint)
            } else {
                socket_path.to_path_buf()
            }
        };

        // Hold the launch lock until the daemon answers. Waiters can retry the
        // lock if the first host exits or reports a busy older daemon.
        let mut spawn_lock = None;
        let mut deadline = Instant::now() + DAEMON_START_WAIT_TIMEOUT;
        let mut poll_ms = 5u64;
        while Instant::now() < deadline {
            if Self::daemon_ready(&repo, &active_sock(), false).await? {
                return Ok(());
            }
            if spawn_lock.is_none()
                && let Some(lock) = LeaderLock::try_acquire(repo.spawn_lock_path())?
            {
                spawn_lock = Some(lock);
                IpcListener::prepare_endpoint(socket_path)?;
                if Self::daemon_ready(&repo, &active_sock(), true).await? {
                    return Ok(());
                }
                Self::retire_legacy_daemon_for_repo(&repo, Some(socket_path), Retirement::Upgrade)
                    .await?;
                olem_proto::spawn_detached_daemon(
                    olem_bin,
                    root,
                    socket_path,
                    &repo.daemon_log_path(),
                )?;
                deadline = Instant::now() + DAEMON_START_WAIT_TIMEOUT;
            }
            tokio::time::sleep(Duration::from_millis(poll_ms)).await;
            poll_ms = (poll_ms * 2).min(30);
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
            "timed out waiting for olem daemon on {} for repo {}. Check {} for startup errors",
            socket_path.display(),
            repo.worktree_root.display(),
            repo.daemon_log_path().display()
        )
    }

    pub async fn shutdown_if_running(socket_path: &Path) {
        if endpoint_exists(socket_path)
            && Self::send(socket_path, &DaemonRequest::Shutdown)
                .await
                .is_err()
        {
            let _ = Self::send_legacy(socket_path, 2, &DaemonRequest::Shutdown).await;
        }
    }

    /// An explicit stop also retires a legacy daemon with attached clients.
    pub async fn shutdown_for_repo(
        repo: &olem_proto::RepoIdentity,
        explicit_socket: Option<&Path>,
    ) {
        if let Some(sock) = explicit_socket {
            Self::shutdown_if_running(sock).await;
            let _ = Self::wait_for_leader_lock_release(repo, Duration::from_secs(2)).await;
            return;
        }
        let current_sock = repo.socket_path();
        if endpoint_exists(&current_sock)
            && let Ok(DaemonResponse::Pong {
                repo_id,
                protocol_version,
                ..
            }) = Self::send(&current_sock, &DaemonRequest::Ping).await
            && repo_id == repo.repo_id
            && protocol_version == DAEMON_PROTOCOL_VERSION
        {
            let _ = Self::send(&current_sock, &DaemonRequest::Shutdown).await;
            let _ = Self::wait_for_leader_lock_release(repo, Duration::from_secs(2)).await;
        }
        let _ = Self::retire_legacy_daemon_for_repo(repo, None, Retirement::Stop).await;
    }

    pub fn is_recoverable_transport_error(err: &anyhow::Error) -> bool {
        if err.is::<UnconfirmedExecution>() {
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

#[derive(Clone)]
pub struct DaemonSessionClient {
    pub root: PathBuf,
    pub socket_path: PathBuf,
    pub olem_bin: Option<PathBuf>,
    pub session_id: String,
    pub client_pid: Option<u32>,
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
    ) -> Self {
        Self {
            root,
            socket_path,
            olem_bin,
            session_id,
            client_pid,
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
        exchange: &mut Exchange<'_>,
    ) -> Result<(DaemonResponse, PooledIpcStream)> {
        let pooled = |stream| PooledIpcStream {
            endpoint: endpoint.to_path_buf(),
            generation,
            stream,
            idle_since: Instant::now(),
        };
        if let Some(mut stream) = self.take_pooled_stream(endpoint, generation) {
            match exchange.send(&mut stream).await {
                Ok(resp) => return Ok((resp, pooled(stream))),
                Err(err) if DaemonClient::is_recoverable_transport_error(&err) => {}
                Err(err) => return Err(err),
            }
        }
        let mut stream = IpcStream::connect(endpoint).await?;
        let resp = exchange.send(&mut stream).await?;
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
        let mut exchange = Exchange::new(request);
        let deadline = tokio::time::Instant::now() + timeout;
        let (mut resp, pooled) =
            tokio::time::timeout_at(deadline, self.send_with_recovery(&mut exchange))
                .await
                .map_err(|_| exchange.timeout(&self.socket_path, timeout))??;
        if let Some(DaemonRequest::ExploreSessionAck {
            session_id, token, ..
        }) = resp.take_explore_ack(request)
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
            self.maybe_return_pooled_stream(request, &resp, pooled);
            Ok((resp, None))
        }
    }

    async fn send_with_recovery(
        &self,
        exchange: &mut Exchange<'_>,
    ) -> Result<(DaemonResponse, PooledIpcStream)> {
        let observed = self.recovery.generation.load(Ordering::Acquire);
        let (uncached_repo, initial_ep) = self.resolve_endpoint();
        match self.send_once(&initial_ep, observed, exchange).await {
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
                            let resp = self.send_once(&fresh_ep, observed, exchange).await?;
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
                match self.send_once(&replay_ep, new_gen, exchange).await {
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

    pub async fn apply_two_phase(
        &self,
        mut req: ApplyRequest,
        mode: OlemMode,
    ) -> Result<ApplyResponse> {
        req.worktree_root = Some(self.root.clone());
        let client = self.clone();
        execute_apply_two_phase(self.root.clone(), req, mode, move |r| {
            let client = client.clone();
            async move { client.send(&r).await }
        })
        .await
    }
}

#[cfg(test)]
#[path = "../../test-support/legacy_daemon.rs"]
mod legacy_daemon;

#[cfg(test)]
mod tests {
    use super::legacy_daemon::{spawn_mock_daemon, spawn_mock_v2_daemon};
    use super::*;
    use crate::jsonrpc::McpCallOutcome;
    use crate::mcp::OlemMcpServer;
    use serde_json::json;
    use tempfile::tempdir;

    #[test]
    fn exchange_failure_marks_unconfirmed_without_duplicating_inner_error() {
        let verify = DaemonRequest::Verify(VerifyRequest {
            op_id: Some("op-x".into()),
            ..Default::default()
        });
        let mut exchange = Exchange::new(&verify);
        let undispatched = exchange.failure(anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "broken pipe before write",
        )));
        assert!(DaemonClient::is_recoverable_transport_error(&undispatched));

        exchange.dispatched = true;
        let timeout = exchange.timeout(Path::new("/tmp/x.sock"), Duration::from_secs(1));
        let needle = "daemon request 'olem_verify' timed out after 1s";
        for text in [timeout.to_string(), format!("{timeout:#}")] {
            assert_eq!(text.matches(needle).count(), 1, "{text}");
            assert!(text.contains("check `olem status --op op-x`"), "{text}");
        }
        assert!(!DaemonClient::is_recoverable_transport_error(&timeout));

        let exec = DaemonRequest::Exec(ExecRequest::default());
        let mut exec_exchange = Exchange::new(&exec);
        exec_exchange.dispatched = true;
        let exec_err = exec_exchange.failure(anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "eof after dispatch",
        )));
        assert!(!DaemonClient::is_recoverable_transport_error(&exec_err));

        let apply = DaemonRequest::Apply(ApplyRequest::default());
        let mut apply_exchange = Exchange::new(&apply);
        apply_exchange.dispatched = true;
        let apply_err = apply_exchange.failure(anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "reset after apply",
        )));
        assert!(!DaemonClient::is_recoverable_transport_error(&apply_err));
        assert!(
            apply_err.to_string().contains("inspect the files"),
            "{apply_err}"
        );
        for checks in [false, true] {
            let impact = DaemonRequest::Impact(olem_proto::ImpactRequest {
                run_checks: checks,
                ..Default::default()
            });
            let mut query = Exchange::new(&impact);
            query.dispatched = true;
            let lost = query.failure(std::io::Error::from(std::io::ErrorKind::BrokenPipe).into());
            assert_eq!(DaemonClient::is_recoverable_transport_error(&lost), !checks);
        }
        assert_eq!(crate::diagnostic_id(Some("id.1-_.X")), Some("id.1-_.X"));
        for invalid in ["", "--help", " x ", "a;echo", "a\nb", "a$(x)"] {
            assert!(crate::diagnostic_id(Some(invalid)).is_none());
        }
    }

    #[test]
    fn daemon_limit_environment_parsers_cover_defaults_and_bounds() {
        assert_eq!(
            parse_request_queue_timeout(None),
            Ok(DEFAULT_REQUEST_QUEUE_TIMEOUT)
        );
        assert!(parse_request_queue_timeout(Some("invalid")).is_err());
        assert!(parse_request_queue_timeout(Some("0")).is_err());
        assert_eq!(
            parse_request_queue_timeout(Some("250")),
            Ok(Duration::from_millis(250))
        );
        assert!(parse_request_queue_timeout(Some("18446744073709551616")).is_err());

        assert_eq!(
            parse_max_request_frame_bytes(None),
            Ok(MAX_IPC_REQUEST_BYTES)
        );
        assert!(parse_max_request_frame_bytes(Some("invalid")).is_err());
        assert!(parse_max_request_frame_bytes(Some("0")).is_err());
        assert_eq!(parse_max_request_frame_bytes(Some("4096")), Ok(4096));
        assert!(parse_max_request_frame_bytes(Some("67108865")).is_err());
        assert!(parse_max_request_frame_bytes(Some("18446744073709551616")).is_err());
    }

    #[tokio::test]
    async fn frame_read_admission_limits_materialization() {
        let admission = DaemonAdmission::default_limits();
        let mut held = Vec::with_capacity(MAX_CONCURRENT_FRAME_READS);
        for _ in 0..MAX_CONCURRENT_FRAME_READS {
            held.push(admission.frame_read_permits.acquire().await.unwrap());
        }
        assert_eq!(admission.frame_read_permits.available_permits(), 0);
        assert!(
            tokio::time::timeout(Duration::from_millis(10), admission.frame_read_permits.acquire())
                .await
                .is_err()
        );
        drop(held);
        assert_eq!(
            admission.frame_read_permits.available_permits(),
            MAX_CONCURRENT_FRAME_READS
        );
    }

    #[tokio::test]
    async fn frame_budget_tracks_actual_payload_bytes_and_releases() {
        let payload = vec![b'x'; FRAME_BUDGET_GRANULARITY * 2 + 1];
        let mut encoded = (payload.len() as u32).to_le_bytes().to_vec();
        encoded.extend_from_slice(&payload);
        let budget = Arc::new(Semaphore::new(GLOBAL_FRAME_BUDGET_PERMITS));
        let mut reader = BufReader::new(encoded.as_slice());
        let (frame, permit) = read_request_frame_budgeted(
            &mut reader,
            payload.len(),
            Duration::from_secs(1),
            Arc::clone(&budget),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(frame, payload);
        assert_eq!(frame.capacity(), payload.len());
        assert_eq!(budget.available_permits(), GLOBAL_FRAME_BUDGET_PERMITS - 3);
        drop(permit);
        assert_eq!(budget.available_permits(), GLOBAL_FRAME_BUDGET_PERMITS);
    }

    #[tokio::test]
    async fn frame_budget_releases_after_truncated_payload() {
        let declared = FRAME_BUDGET_GRANULARITY + 1;
        let mut encoded = (declared as u32).to_le_bytes().to_vec();
        encoded.push(b'x');
        let budget = Arc::new(Semaphore::new(GLOBAL_FRAME_BUDGET_PERMITS));
        let mut reader = BufReader::new(encoded.as_slice());
        let error = read_request_frame_budgeted(
            &mut reader,
            declared,
            Duration::from_secs(1),
            Arc::clone(&budget),
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
        assert_eq!(budget.available_permits(), GLOBAL_FRAME_BUDGET_PERMITS);
    }

    #[tokio::test]
    async fn frame_read_admission_drops_disconnected_waiters() {
        let admission = DaemonAdmission::default_limits();
        let mut held = Vec::with_capacity(MAX_CONCURRENT_FRAME_READS);
        for _ in 0..MAX_CONCURRENT_FRAME_READS {
            held.push(admission.frame_read_permits.acquire().await.unwrap());
        }
        let (_shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let mut reader = BufReader::new(tokio::io::empty());
        let permit = acquire_frame_read_permit(&admission, &mut shutdown_rx, &mut reader)
            .await
            .unwrap();
        assert!(permit.is_none());
        drop(held);
    }

    #[tokio::test]
    async fn idle_frame_read_waiter_does_not_consume_a_permit() {
        let admission = DaemonAdmission::default_limits();
        let mut held = Vec::with_capacity(MAX_CONCURRENT_FRAME_READS - 1);
        for _ in 0..(MAX_CONCURRENT_FRAME_READS - 1) {
            held.push(admission.frame_read_permits.acquire().await.unwrap());
        }
        let (_shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let (_client, server) = tokio::io::duplex(64);
        let mut reader = BufReader::new(server);

        assert!(
            tokio::time::timeout(
                Duration::from_millis(100),
                acquire_frame_read_permit(&admission, &mut shutdown_rx, &mut reader),
            )
            .await
            .is_err()
        );
        assert_eq!(admission.frame_read_permits.available_permits(), 1);
        drop(held);
    }

    #[tokio::test]
    async fn frame_read_admission_stops_when_shutdown_is_already_set() {
        let admission = DaemonAdmission::default_limits();
        let (_shutdown_tx, mut shutdown_rx) = watch::channel(true);
        let (_client, server) = tokio::io::duplex(64);
        let mut reader = BufReader::new(server);
        assert!(
            acquire_frame_read_permit(&admission, &mut shutdown_rx, &mut reader)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            admission.frame_read_permits.available_permits(),
            MAX_CONCURRENT_FRAME_READS
        );
    }

    #[test]
    fn verify_gc_throttles_only_completed_scans_across_daemons() {
        let cache = tempdir().unwrap();
        let root = cache.path();
        assert!(verify_gc_if_due(root, || anyhow::bail!("scan failed")).is_err());
        verify_gc_if_due(root, || {
            verify_gc_if_due(root, || panic!("concurrent scan"))?;
            Ok(Default::default())
        })
        .unwrap();
        verify_gc_if_due(root, || panic!("duplicate scan")).unwrap();
        std::fs::File::options()
            .write(true)
            .open(root.join("last-verify-gc"))
            .unwrap()
            .set_modified(SystemTime::now() - Duration::from_secs(601))
            .unwrap();
        let mut ran = false;
        verify_gc_if_due(root, || {
            ran = true;
            Ok(Default::default())
        })
        .unwrap();
        assert!(ran);
    }

    #[tokio::test]
    async fn saturated_queue_reserves_callbacks_only_for_running_code_and_releases_cancelled_slots()
    {
        use RequestAdmissionClass::{CodeMode, Heavy, HeavyCallbackEligible};
        let gate = DaemonAdmission {
            request_queue_timeout: Duration::from_millis(10),
            ..DaemonAdmission::default_limits()
        };
        let held = gate
            .heavy_permits
            .acquire_many(MAX_HEAVY_REQUESTS as u32 - 1)
            .await
            .unwrap();
        let running = gate.acquire_class(CodeMode).await.unwrap();
        assert_eq!(gate.heavy_permits.available_permits(), 0);
        let mut reader = &b"pipelined"[..];
        let PermitAcquireOutcome::Acquired(callback) = gate
            .acquire_or_disconnect(HeavyCallbackEligible, &mut reader)
            .await
        else {
            panic!("a callback must make progress under load");
        };
        assert_eq!(
            gate.callback_headroom_permits.available_permits(),
            CALLBACK_HEADROOM_REQUESTS - 1
        );
        assert!(matches!(
            gate.acquire_or_disconnect(Heavy, &mut reader).await,
            PermitAcquireOutcome::Busy(_)
        ));
        assert!(matches!(
            gate.acquire_or_disconnect(CodeMode, &mut tokio::io::empty())
                .await,
            PermitAcquireOutcome::ClientDisconnected
        ));
        assert_eq!(
            gate.code_mode_permits.available_permits(),
            MAX_CODE_MODE_REQUESTS - 1
        );
        drop(callback);
        drop(running);
        let last = gate.heavy_permits.acquire().await.unwrap();
        assert!(matches!(
            gate.acquire_or_disconnect(HeavyCallbackEligible, &mut reader)
                .await,
            PermitAcquireOutcome::Busy(_)
        ));
        assert_eq!(
            gate.callback_headroom_permits.available_permits(),
            CALLBACK_HEADROOM_REQUESTS
        );
        assert_eq!(
            gate.code_mode_permits.available_permits(),
            MAX_CODE_MODE_REQUESTS
        );
        drop((held, last));
        assert_eq!(gate.heavy_permits.available_permits(), MAX_HEAVY_REQUESTS);
    }

    #[tokio::test]
    async fn lost_pooled_response_retries_reads_but_never_redispatches_side_effects() {
        let dir = tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let endpoint = olem_proto::discover_repo(&root).default_ipc_endpoint();
        let mut listener = IpcListener::bind(&endpoint).unwrap();
        let client = DaemonSessionClient::new(root, endpoint, None, "test".into(), None);
        let requests = [
            DaemonRequest::Verify(VerifyRequest {
                op_id: Some("lost-ack".into()),
                ..Default::default()
            }),
            DaemonRequest::Exec(ExecRequest::default()),
            DaemonRequest::ApplyCommit(ApplyRequest::default()),
            DaemonRequest::Apply(ApplyRequest {
                op_id: Some("lost-ack".into()),
                ..Default::default()
            }),
            DaemonRequest::Impact(olem_proto::ImpactRequest {
                run_checks: true,
                ..Default::default()
            }),
            DaemonRequest::KvGet {
                key: "safe-read".into(),
            },
        ];
        let expected = requests.clone();
        let server = tokio::spawn(async move {
            let ack = serde_json::to_vec(&DaemonResponse::KvOk).unwrap();
            let mut socket = listener.accept().await.unwrap();
            for req in expected {
                // A manual ping after each loss must arrive before any further work.
                let first = read_ipc_frame_async(&mut socket, MAX_IPC_REQUEST_BYTES)
                    .await
                    .unwrap()
                    .unwrap();
                assert!(matches!(
                    serde_json::from_slice(&first).unwrap(),
                    DaemonRequest::Ping
                ));
                write_ipc_frame_async(&mut socket, &ack, MAX_IPC_RESPONSE_BYTES)
                    .await
                    .unwrap();
                let input = read_ipc_frame_async(&mut socket, MAX_IPC_REQUEST_BYTES)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(input, serde_json::to_vec(&req).unwrap());
                socket.write_all(&64u32.to_le_bytes()).await.unwrap();
                tokio::task::yield_now().await;
                socket.write_all(b"{\"status\":").await.unwrap();
                drop(socket);
                socket = tokio::time::timeout(Duration::from_secs(3), listener.accept())
                    .await
                    .unwrap()
                    .unwrap();
                if matches!(req, DaemonRequest::KvGet { .. }) {
                    let replay = read_ipc_frame_async(&mut socket, MAX_IPC_REQUEST_BYTES)
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(replay, input);
                    write_ipc_frame_async(&mut socket, &ack, MAX_IPC_RESPONSE_BYTES)
                        .await
                        .unwrap();
                }
            }
        });
        for request in &requests {
            client.send(&DaemonRequest::Ping).await.unwrap();
            let result = client.send(request).await;
            if matches!(request, DaemonRequest::KvGet { .. }) {
                assert!(matches!(result.unwrap(), DaemonResponse::KvOk));
            } else {
                let err = result.unwrap_err();
                assert!(!DaemonClient::is_recoverable_transport_error(&err));
                assert!(
                    err.to_string().contains("outcome unknown after dispatch"),
                    "{err:#}"
                );
                if request_flight_label(request).1.is_some() {
                    assert!(
                        err.to_string().contains("olem status --op lost-ack"),
                        "{err:#}"
                    );
                }
            }
        }
        server.await.unwrap();
    }

    #[tokio::test]
    async fn watch_task_drop_cancels_uncommitted_work_but_preserves_started_commit() {
        let armed = Arc::new(AtomicU8::new(crate::engine::APPLY_CANCEL_ARMED));
        let finished = Arc::new(AtomicBool::new(false));
        let task_finished = Arc::clone(&finished);
        let handle = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            task_finished.store(true, Ordering::Release);
            Ok(())
        });
        drop(WatchTask {
            handle: Some(handle),
            cancel: Some(WatchCancel::Apply(Arc::clone(&armed))),
        });
        assert_eq!(armed.load(Ordering::Acquire), crate::engine::APPLY_CANCELLED);

        let committing = Arc::new(AtomicU8::new(crate::engine::APPLY_COMMIT_STARTED));
        let commit_finished = Arc::new(AtomicBool::new(false));
        let task_commit_finished = Arc::clone(&commit_finished);
        let handle = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            task_commit_finished.store(true, Ordering::Release);
            Ok(())
        });
        drop(WatchTask {
            handle: Some(handle),
            cancel: Some(WatchCancel::Apply(Arc::clone(&committing))),
        });
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(!finished.load(Ordering::Acquire));
        assert!(commit_finished.load(Ordering::Acquire));
        assert_eq!(
            committing.load(Ordering::Acquire),
            crate::engine::APPLY_COMMIT_STARTED
        );

        let explore_cancel = Arc::new(AtomicBool::new(false));
        let handle = tokio::spawn(async { Ok(()) });
        drop(WatchTask {
            handle: Some(handle),
            cancel: Some(WatchCancel::Explore(Arc::clone(&explore_cancel))),
        });
        assert!(explore_cancel.load(Ordering::Acquire));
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

    #[tokio::test]
    async fn legacy_v2_daemon_is_probed_and_retired_waiting_for_lock_release() {
        let dir = tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let repo = olem_proto::discover_repo(&root);
        // The socket vanishes 150ms before the lock is released.
        let (task, shutdown_seen) =
            spawn_mock_v2_daemon(repo.clone(), Some(Duration::from_millis(150)));

        assert!(LeaderLock::is_locked(repo.lock_path()));
        // The current client ignores protocol 2 discovery for normal requests.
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
        let retired = DaemonClient::retire_legacy_daemon_for_repo(&repo, None, Retirement::Upgrade)
            .await
            .unwrap();
        assert!(retired);
        assert!(shutdown_seen.load(Ordering::Acquire));
        assert!(
            !LeaderLock::is_locked(repo.lock_path()),
            "daemon.lock must already be released when retire returns"
        );
        task.await.unwrap();
    }

    #[tokio::test]
    async fn v3_upgrade_preserves_attached_hosts_then_waits_for_the_lock() {
        let dir = tempdir().unwrap();
        let repo = olem_proto::discover_repo(dir.path());
        let sessions = Arc::new(AtomicUsize::new(1));
        let (task, shutdown) = spawn_mock_daemon(
            repo.clone(),
            3,
            Some(Duration::from_millis(100)),
            Arc::clone(&sessions),
        );
        // A missing discovery file must not hide a daemon at its versioned endpoint.
        std::fs::remove_file(repo.daemon_info_path()).unwrap();
        assert!(matches!(
            DaemonClient::probe_legacy_daemon(&repo).await,
            Some(DaemonResponse::Pong {
                protocol_version: 3,
                ..
            })
        ));
        let upgrade =
            || DaemonClient::retire_legacy_daemon_for_repo(&repo, None, Retirement::Upgrade);
        let err = upgrade().await.unwrap_err().to_string();
        assert!(
            err.contains("active sessions=1") && err.contains("proto=3"),
            "{err}"
        );
        assert!(!shutdown.load(Ordering::Acquire));
        assert!(LeaderLock::is_locked(repo.lock_path()));

        sessions.store(0, Ordering::Release);
        assert!(upgrade().await.unwrap());
        assert!(shutdown.load(Ordering::Acquire));
        assert!(!LeaderLock::is_locked(repo.lock_path()));
        task.await.unwrap();
    }

    #[tokio::test]
    async fn v4_upgrade_preserves_attached_hosts_then_waits_for_the_lock() {
        let dir = tempdir().unwrap();
        let repo = olem_proto::discover_repo(dir.path());
        let sessions = Arc::new(AtomicUsize::new(1));
        let (task, shutdown) = spawn_mock_daemon(
            repo.clone(),
            4,
            Some(Duration::from_millis(100)),
            Arc::clone(&sessions),
        );
        std::fs::remove_file(repo.daemon_info_path()).unwrap();
        assert!(matches!(
            DaemonClient::probe_legacy_daemon(&repo).await,
            Some(DaemonResponse::Pong {
                protocol_version: 4,
                ..
            })
        ));
        let upgrade =
            || DaemonClient::retire_legacy_daemon_for_repo(&repo, None, Retirement::Upgrade);
        let err = upgrade().await.unwrap_err().to_string();
        assert!(
            err.contains("active sessions=1") && err.contains("proto=4"),
            "{err}"
        );
        assert!(!shutdown.load(Ordering::Acquire));
        assert!(LeaderLock::is_locked(repo.lock_path()));

        sessions.store(0, Ordering::Release);
        assert!(upgrade().await.unwrap());
        assert!(shutdown.load(Ordering::Acquire));
        assert!(!LeaderLock::is_locked(repo.lock_path()));
        task.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn overlong_explicit_socket_reports_the_path_before_spawning() {
        let dir = tempdir().unwrap();
        let socket = dir.path().join("长".repeat(50)).join("custom.sock");
        let err =
            DaemonClient::ensure_running(&dir.path().join("missing-bin"), dir.path(), &socket)
                .await
                .unwrap_err()
                .to_string();
        assert!(
            err.contains("Unix socket") && err.contains("bytes") && err.contains("custom.sock"),
            "{err}"
        );
        assert!(!socket.parent().unwrap().exists());
    }

    #[tokio::test]
    async fn legacy_stop_checks_the_serving_repository_even_with_live_discovery() {
        let a = tempdir().unwrap();
        let b = tempdir().unwrap();
        let repo = olem_proto::discover_repo(a.path());
        let other = olem_proto::discover_repo(b.path());
        let (task, shutdown) = spawn_mock_daemon(
            other.clone(),
            3,
            Some(Duration::ZERO),
            Arc::new(AtomicUsize::new(1)),
        );
        let mut record = other.read_any_live_daemon_discovery().unwrap();
        record.repo_id.clone_from(&repo.repo_id);
        repo.write_daemon_discovery(&record).unwrap();
        DaemonClient::shutdown_for_repo(&repo, None).await;
        assert!(!shutdown.load(Ordering::Acquire));
        assert!(LeaderLock::is_locked(other.lock_path()));

        // An explicit stop of the correct repository may close attached sessions.
        DaemonClient::shutdown_for_repo(&other, None).await;
        assert!(shutdown.load(Ordering::Acquire));
        task.await.unwrap();
        assert!(!LeaderLock::is_locked(other.lock_path()));
    }

    #[tokio::test]
    async fn stuck_legacy_v2_daemon_reports_actionable_repo_and_pid_error() {
        let dir = tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let repo = olem_proto::discover_repo(&root);
        let v2_ep = repo.legacy_v2_ipc_endpoint();

        // release_lock_delay = None -> mock v2 daemon refuses to exit and keeps daemon.lock held.
        let (task, shutdown_seen) = spawn_mock_v2_daemon(repo.clone(), None);
        let err = DaemonClient::retire_legacy_daemon_for_repo(&repo, None, Retirement::Upgrade)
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
        assert!(task.await.unwrap_err().is_cancelled());
        cleanup_endpoint_file(&v2_ep);
    }

    #[test]
    fn exec_request_transfers_argv_without_shell_or_cd_rewrite() {
        let dir = tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir(root.join("src")).unwrap();
        let engine = OlemEngine::open(&root).unwrap();
        let request = engine
            .exec_verify_request(ExecRequest {
                worktree_root: Some(root.clone()),
                command: vec!["printf".into(), "literal;$(echo nope)".into()],
                workdir: Some("src".into()),
                host_envelope_cap: None,
                client_env: std::collections::BTreeMap::from([(
                    "CUSTOM_TOOL".into(),
                    "1".into(),
                )]),
            })
            .unwrap();
        assert_eq!(
            request.argv.as_deref(),
            Some(["printf".into(), "literal;$(echo nope)".into()].as_slice())
        );
        assert_eq!(request.argv_workdir.as_deref(), Some("src"));
        assert_eq!(
            request.client_env.get("CUSTOM_TOOL").map(String::as_str),
            Some("1")
        );
        let expected = if cfg!(windows) {
            r#"printf "literal;$(echo nope)""#
        } else {
            "printf 'literal;$(echo nope)'"
        };
        assert_eq!(request.commands, [expected]);
        assert!(!request.commands[0].contains("cd "));
    }

    #[test]
    fn flight_shape_reports_sizes_only() {
        use olem_proto::{
            ExploreQuery, ExploreRequest, ExploreResponse, ExploreResultItem, ImpactRequest,
        };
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

        let mut results = vec![ExploreResultItem::Error {
            query_index: 1,
            message: "stage=search_read path=private/client.rs permission denied".into(),
        }];
        for expected in ["error", "warn"] {
            let response = DaemonResponse::Explore(ExploreResponse {
                results: results.clone(),
                ..Default::default()
            });
            let (level, code, _) = classify_flight_outcome(&response);
            assert_eq!(level, expected);
            assert_eq!(code.as_deref(), Some("stage=search_read query_index=1"));
            results.push(ExploreResultItem::Git {
                query_index: 0,
                args: "status".into(),
                output: "clean".into(),
                file: None,
            });
        }
    }

    #[test]
    fn flight_outcome_records_code_mode_failures_and_redacts_secrets() {
        use olem_proto::CodeModeResponse;

        let ok = DaemonResponse::CodeMode {
            result: CodeModeResponse {
                revisions: Vec::new(),
                warnings: Vec::new(),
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
                revisions: Vec::new(),
                warnings: Vec::new(),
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
        assert!(
            !code.contains('\n'),
            "error_code must stay single-line: {code}"
        );
        assert!(
            !code.contains(&secret),
            "secret leaked into flight log: {code}"
        );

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

    #[tokio::test]
    async fn graceful_shutdown_drains_inflight_request_before_closing_store() {
        let dir = tempdir().unwrap();
        let engine = OlemEngine::open(dir.path()).unwrap();
        let repo = engine.repo.clone();
        let store_for_barrier = engine.store.clone();
        let db_path = engine.store.db_path().to_path_buf();
        let sock = dir.path().join("drain.sock");
        let server = DaemonServer::new(engine, sock.clone());
        let daemon_task = tokio::spawn(server.serve());

        // Wait until daemon is listening and discovery file is published.
        let mut ready = false;
        for _ in 0..100 {
            if repo.daemon_info_path().exists()
                && DaemonClient::send(&sock, &DaemonRequest::Ping).await.is_ok()
            {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(ready, "daemon failed to become ready");

        // Hold the single SQLite writer thread with a deterministic barrier so the
        // client's KvPut is guaranteed in-flight when Shutdown is dispatched.
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let barrier = tokio::spawn(async move {
            store_for_barrier
                .kv_mutate_immediate("barrier", move |_cur| {
                    let _ = entered_tx.send(());
                    let _ = release_rx.recv();
                    Ok(None)
                })
                .await
        });
        entered_rx.await.unwrap();

        let sock_write = sock.clone();
        let inflight_put = tokio::spawn(async move {
            DaemonClient::send(
                &sock_write,
                &DaemonRequest::KvPut {
                    key: "drain_key".into(),
                    value: "drain_val".into(),
                },
            )
            .await
        });
        // Give the KvPut task time to enter dispatch and enqueue behind the barrier.
        tokio::time::sleep(Duration::from_millis(30)).await;

        let shutdown_resp = DaemonClient::send(&sock, &DaemonRequest::Shutdown)
            .await
            .unwrap();
        assert!(matches!(shutdown_resp, DaemonResponse::ShutdownAck));

        // Wait until daemon exits accept loop (discovery removed) and is draining.
        let mut draining = false;
        for _ in 0..100 {
            if !repo.daemon_info_path().exists() {
                draining = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(draining, "daemon did not begin shutdown");
        assert!(
            !daemon_task.is_finished(),
            "daemon exited before in-flight KvPut drained"
        );

        // Release barrier and verify both in-flight write and daemon shutdown succeed.
        release_tx.send(()).unwrap();
        let _ = barrier.await.unwrap().unwrap();
        let put_resp = inflight_put.await.unwrap().unwrap();
        assert!(matches!(put_resp, DaemonResponse::KvOk), "{put_resp:?}");
        daemon_task.await.unwrap().unwrap();

        let reopened = olem_store::StoreHandle::open(&db_path).unwrap();
        assert_eq!(
            reopened.kv_get("drain_key").await.unwrap().as_deref(),
            Some("drain_val")
        );
        reopened.shutdown().await;
    }
}
