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
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::Notify;

use crate::engine::OlemEngine;

const DEFAULT_DAEMON_IDLE_TIMEOUT: Duration = Duration::from_secs(600);
const DEFAULT_VERIFY_TIMEOUT_SECS: u64 = 180;
const DEFAULT_QUERY_TIMEOUT_SECS: u64 = 45;
const DEFAULT_META_TIMEOUT_SECS: u64 = 10;
const DEFAULT_PING_TIMEOUT_SECS: u64 = 3;
const ORPHAN_SESSION_TTL_SECS: u64 = 1800;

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
}

impl DaemonServer {
    pub fn new(engine: OlemEngine, socket_path: PathBuf) -> Self {
        Self {
            engine,
            socket_path,
            started_at: Instant::now(),
            idle_timeout: DEFAULT_DAEMON_IDLE_TIMEOUT,
        }
    }

    pub fn with_idle_timeout(mut self, timeout: Duration) -> Self {
        self.idle_timeout = timeout;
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
        let sig_notify = Arc::clone(&shutdown_notify);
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
                sig_notify.notify_one();
            }
            #[cfg(not(unix))]
            {
                if tokio::signal::ctrl_c().await.is_ok() {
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

        let mut idle_tick = tokio::time::interval(Duration::from_secs(15));
        idle_tick.tick().await;
        let mut last_maintenance = now_epoch_secs();

        loop {
            tokio::select! {
                _ = shutdown_notify.notified() => {
                    break;
                }
                _ = idle_tick.tick() => {
                    let now = now_epoch_secs();
                    let live_conns = active_conns.load(Ordering::Relaxed);
                    let live_sessions = reap_dead_or_expired_sessions(&sessions, &engine, now);
                    if live_conns == 0 && live_sessions == 0 {
                        let elapsed = now.saturating_sub(last_active.load(Ordering::Relaxed));
                        if elapsed >= 60 && now.saturating_sub(last_maintenance) >= 60 {
                            let _ = engine.store.maintain_retention_default().await;
                            let _ = tokio::task::spawn_blocking(olem_verify::gc_verify_cache_default).await;
                            last_maintenance = now;
                        }
                        if elapsed >= idle_secs {
                            break;
                        }
                    } else if live_conns == 0
                        && engine.active_explore_scans() == 0
                        && now.saturating_sub(last_maintenance) >= 600
                    {
                        let _ = engine.store.maintain_retention_default().await;
                        let _ = tokio::task::spawn_blocking(olem_verify::gc_verify_cache_default).await;
                        last_maintenance = now;
                    }
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok(stream) => {
                            last_active.store(now_epoch_secs(), Ordering::Relaxed);
                            active_conns.fetch_add(1, Ordering::Relaxed);
                            let eng = engine.clone();
                            let notify = Arc::clone(&shutdown_notify);
                            let active_ref = Arc::clone(&last_active);
                            let conns_ref = Arc::clone(&active_conns);
                            let sess_ref = Arc::clone(&sessions);
                            let sock_for_conn = sock_cleanup.clone();
                            tokio::spawn(async move {
                                let conn_task = tokio::spawn(handle_connection(
                                    stream,
                                    eng,
                                    sock_for_conn,
                                    started_at,
                                    notify,
                                    active_ref.clone(),
                                    sess_ref,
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

        engine.repo.remove_daemon_discovery_if_pid(self_pid);
        engine.shutdown().await;
        cleanup_endpoint_file(&sock_cleanup);
        Ok(())
    }
}

async fn handle_connection(
    stream: IpcStream,
    engine: OlemEngine,
    socket_path: PathBuf,
    started_at: Instant,
    shutdown_notify: Arc<Notify>,
    last_active: Arc<AtomicU64>,
    sessions: Arc<Mutex<HashMap<String, SessionRecord>>>,
) -> Result<()> {
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    let mut conn_session_id: Option<String> = None;

    while reader.read_line(&mut line).await? > 0 {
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
            line.clear();
            continue;
        }

        let mut should_shutdown = false;
        let response = match serde_json::from_str::<DaemonRequest>(trimmed) {
            Ok(req) => match req {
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
                                write_half.write_all(encoded.as_bytes()).await?;
                                write_half.flush().await?;
                                line.clear();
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
            },
            Err(e) => DaemonResponse::Error {
                message: format!("invalid daemon request JSON: {e}"),
            },
        };

        let mut encoded = serde_json::to_string(&response)?;
        encoded.push('\n');
        write_half.write_all(encoded.as_bytes()).await?;
        write_half.flush().await?;

        line.clear();
        if should_shutdown {
            shutdown_notify.notify_one();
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

    async fn send_inner(socket_path: &Path, request: &DaemonRequest) -> Result<DaemonResponse> {
        let mut stream = IpcStream::connect(socket_path).await?;
        let mut encoded = serde_json::to_string(request)?;
        encoded.push('\n');
        stream.write_all(encoded.as_bytes()).await?;
        stream.flush().await?;

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            anyhow::bail!("daemon closed connection without replying");
        }
        let resp: DaemonResponse =
            serde_json::from_str(line.trim()).context("failed to parse daemon response JSON")?;
        Ok(resp)
    }

    pub async fn ensure_running(olem_bin: &Path, root: &Path, socket_path: &Path) -> Result<()> {
        let repo = olem_proto::discover_repo(root);
        let candidate_sock = if socket_path == repo.default_ipc_endpoint() {
            repo.socket_path()
        } else {
            socket_path.to_path_buf()
        };

        if let Ok(DaemonResponse::Pong {
            version,
            protocol_version,
            ..
        }) = Self::send(&candidate_sock, &DaemonRequest::Ping).await
        {
            if version == env!("CARGO_PKG_VERSION") && protocol_version == DAEMON_PROTOCOL_VERSION {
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

        olem_proto::spawn_detached_daemon(olem_bin, root, socket_path, &repo.daemon_log_path())?;

        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            let poll_sock = if socket_path == repo.default_ipc_endpoint() {
                repo.socket_path()
            } else {
                socket_path.to_path_buf()
            };
            if Self::send(&poll_sock, &DaemonRequest::Ping).await.is_ok() {
                return Ok(());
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
    reconnect_lock: Arc<tokio::sync::Mutex<()>>,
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
            reconnect_lock: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    fn resolve_endpoint(&self) -> PathBuf {
        let repo = olem_proto::discover_repo(&self.root);
        if self.socket_path == repo.default_ipc_endpoint() {
            repo.socket_path()
        } else if let Some(disc) = repo.read_live_daemon_discovery() {
            if !endpoint_exists(&self.socket_path) {
                return PathBuf::from(disc.endpoint);
            }
            self.socket_path.clone()
        } else {
            self.socket_path.clone()
        }
    }

    pub async fn send(&self, request: &DaemonRequest) -> Result<DaemonResponse> {
        let initial_ep = self.resolve_endpoint();
        match DaemonClient::send(&initial_ep, request).await {
            Ok(resp) => Ok(resp),
            Err(first_err) => {
                let Some(ref bin) = self.olem_bin else {
                    return Err(first_err);
                };
                if !DaemonClient::is_recoverable_transport_error(&first_err) {
                    return Err(first_err);
                }
                let _guard = self.reconnect_lock.lock().await;
                DaemonClient::ensure_running(bin, &self.root, &self.socket_path).await?;
                let active_ep = self.resolve_endpoint();
                let _ = DaemonClient::send(
                    &active_ep,
                    &DaemonRequest::AttachSession {
                        session_id: self.session_id.clone(),
                        worktree_root: self.root.clone(),
                        client_pid: self.client_pid,
                        parent_pid: self.parent_pid,
                        host_session_id: self.host_session_id.clone(),
                    },
                )
                .await;
                DaemonClient::send(&active_ep, request).await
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
}
