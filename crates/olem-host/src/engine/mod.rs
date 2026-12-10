mod apply;
mod explore;
mod explore_budget;
mod explore_hints;
mod impact_verify;
#[cfg(test)]
mod tests;

use anyhow::Result;
use ignore::WalkBuilder;
use olem_edit::{
    TxCommitMeta, TxCommittedReceipt, committed_journal_path_for_op, list_committed_journals,
    read_committed_journal, recover_pending_journals,
};
use olem_firewall::{is_sensitive_path, redact_secrets, redact_secrets_keep_lines};
use olem_graph::{
    analyze_impact_shared, build_l0_map, build_warpgrep_prompt, compute_cpp_stamps,
    compute_go_stamps, compute_java_stamps, compute_python_stamps, compute_rust_stamps,
    compute_scip_stamps, compute_ts_stamps, compute_worktree_l0_stamp, configure_repo_walker,
    execute_explore_indexed_cancellable, extract_outline, index_cpp_worktree,
    index_external_scip_worktree, index_go_worktree, index_java_worktree, index_python_worktree,
    index_rust_worktree, index_typescript_worktree, invalidate_walk_cache_for_root,
    parse_warpgrep_kept_indices, prune_matches_by_indices,
};
use olem_proto::{
    ApplyRequest, ApplyResponse, CodeModeRequest, CodeModeResponse, DEFAULT_SLICE_INLINE_CAP_BYTES,
    DEFAULT_TOTAL_INLINE_CAP_BYTES, DecodedFile, EditStatus, ExploreQuery, ExploreRequest,
    ExploreResponse, ExploreResultItem, ExportedSymbolSig, FIREWALL_SPILL_THRESHOLD_BYTES,
    FileOutline, FileSliceResult, GrammarId, HistoricalFixHint, ImpactRequest, ImpactResponse,
    MAX_EXPLORE_OUTLINES, MAX_EXPLORE_QUERIES, MAX_EXPLORE_SLICES, RepoIdentity, SearchMatch,
    SemanticIndexSnapshot, SliceRequest, TxLock, VerifyRequest, VerifyResponse, VerifyScope,
    VerifyStatus, WorktreeIndexStats, discover_repo, discover_repo_fast,
};
use olem_store::{KvMutateTryOutcome, KvWriteOutcome, OverlayFileEntry, StoreHandle};
use parking_lot::Mutex;
use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Sliding window (in explore calls) after which read-dedup entries automatically expire.
pub const DEDUP_SLIDING_WINDOW_CALLS: u64 = 10;
const DEFAULT_SESSION_ID: &str = "__default__";
const MAX_ACTIVE_DEDUP_SESSIONS: usize = 64;
const DEDUP_SESSION_TTL_SECS: u64 = 1800;
const TX_LOCK_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_RECENT_OPS: usize = 128;
const IDEMPOTENT_RETRY_WINDOW_SECS: u64 = 600;
const DEFAULT_AST_UNREFERENCED_CAP: usize = 64;

/// Armed pre-commit cancellation state: client disconnect may still abort before disk writes start.
pub const APPLY_CANCEL_ARMED: u8 = 0;
/// Client disconnected before disk writes started; edit commit must abort without mutating files.
pub const APPLY_CANCELLED: u8 = 1;
/// Edit entered (or completed) its atomic commit phase; daemon must let it finish cleanly.
pub const APPLY_COMMIT_STARTED: u8 = 2;

/// Fast O(1) pre-check before walking/hashing workspace files for `input_snapshot_id`:
/// returns `true` iff `status` is terminal, `report` has non-empty `input_snapshot_id` and
/// `plan_id`, and `report.scope` strictly equals `requested`. Cross-scope reuse (`Affected -> Full`
/// OR `Full -> Affected`) is disallowed because workspace feature unification can pass `--workspace`
/// while standalone `-p <pkg>` fails to compile.
pub fn verify_status_and_scope_reusable(
    status: VerifyStatus,
    report: Option<&VerifyResponse>,
    requested: VerifyScope,
) -> bool {
    let terminal = matches!(
        status,
        VerifyStatus::Passed
            | VerifyStatus::Failed
            | VerifyStatus::UncoveredZeroTests
            | VerifyStatus::TaintedByConcurrentEdit
    );
    if !terminal {
        return false;
    }
    let Some(r) = report else {
        return false;
    };
    if r.input_snapshot_id.is_empty() || r.plan_id.is_empty() {
        return false;
    }
    r.scope == requested
}

/// Returns true iff an existing verification result matches the exact requested `VerifyScope`,
/// current workspace `input_snapshot_id` (contents + file/dir permissions + symlinks), AND
/// current verification `plan_id` (planned commands + fallback commands).
pub fn verify_satisfies_requested_scope(
    status: VerifyStatus,
    report: Option<&VerifyResponse>,
    requested: VerifyScope,
    current_input_snapshot_id: Option<&str>,
    current_plan_id: Option<&str>,
) -> bool {
    if !verify_status_and_scope_reusable(status, report, requested) {
        return false;
    }
    let Some(r) = report else {
        return false;
    };
    let Some(cur_snap) = current_input_snapshot_id else {
        return false;
    };
    let Some(cur_plan) = current_plan_id else {
        return false;
    };
    r.input_snapshot_id == cur_snap && r.plan_id == cur_plan
}

fn next_op_id() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let raw = format!("{}-{nanos}-{seq}", std::process::id());
    let hex = blake3::hash(raw.as_bytes()).to_hex();
    format!("op-{}", &hex[..12])
}

fn current_verify_env_fingerprint() -> String {
    let mut vars: Vec<(String, String)> = std::env::vars()
        .filter(|(k, _)| {
            k.starts_with("CARGO_")
                || k.starts_with("RUSTC")
                || k.starts_with("RUSTDOC")
                || k.starts_with("OLEM_VERIFY_")
                || matches!(
                    k.as_str(),
                    "RUSTFLAGS"
                        | "PATH"
                        | "NODE_ENV"
                        | "NODE_OPTIONS"
                        | "PYTEST_ADDOPTS"
                        | "PYTHONPATH"
                )
        })
        .collect();
    vars.sort_by(|a, b| a.0.cmp(&b.0));
    let mut h = blake3::Hasher::new();
    for (k, v) in vars {
        h.update(k.as_bytes());
        h.update(&[0]);
        h.update(v.as_bytes());
        h.update(&[0]);
    }
    let hex = h.finalize().to_hex().to_string();
    hex[..16].to_string()
}

fn default_true_bool() -> bool {
    true
}

fn live_engine_instances() -> &'static Mutex<HashSet<String>> {
    static LIVE: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    LIVE.get_or_init(|| Mutex::new(HashSet::new()))
}

fn register_live_engine_instance(id: &str) {
    live_engine_instances().lock().insert(id.to_string());
}

fn unregister_live_engine_instance(id: &str) {
    live_engine_instances().lock().remove(id);
}

fn is_live_engine_instance(id: &str) -> bool {
    live_engine_instances().lock().contains(id)
}

fn merge_optional_errors(a: Option<String>, b: Option<String>) -> Option<String> {
    match (a, b) {
        (Some(x), Some(y)) if !x.is_empty() && !y.is_empty() => Some(format!("{x}; {y}")),
        (Some(x), _) if !x.is_empty() => Some(x),
        (_, Some(y)) if !y.is_empty() => Some(y),
        _ => None,
    }
}

fn verify_status_label(st: VerifyStatus) -> &'static str {
    match st {
        VerifyStatus::NotRequested => "not_requested",
        VerifyStatus::SkippedEditAborted => "skipped_edit_aborted",
        VerifyStatus::SkippedPartialCommit => "skipped_partial_commit",
        VerifyStatus::Passed => "passed",
        VerifyStatus::Failed => "failed",
        VerifyStatus::UncoveredZeroTests => "uncovered_zero_tests",
        VerifyStatus::TaintedByConcurrentEdit => "tainted_by_concurrent_edit",
        VerifyStatus::InfraError => "infra_error",
    }
}

fn next_verify_req_ns() -> u64 {
    static LAST_NS: AtomicU64 = AtomicU64::new(0);
    let wall = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().min(u64::MAX as u128) as u64)
        .unwrap_or(0);
    let mut prev = LAST_NS.load(Ordering::Relaxed);
    loop {
        let next = wall.max(prev.saturating_add(1));
        match LAST_NS.compare_exchange_weak(prev, next, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return next,
            Err(actual) => prev = actual,
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct PersistedOpRecord {
    op_id: String,
    worktree_root: PathBuf,
    edits_fingerprint: String,
    post_apply_hashes: BTreeMap<String, String>,
    in_progress: bool,
    #[serde(default)]
    verify_attempt: u64,
    #[serde(default)]
    latest_verify_req_ns: u64,
    #[serde(default)]
    state_seq: u64,
    #[serde(default)]
    active_verify_instance: String,
    #[serde(default)]
    active_verify_pid: u32,
    #[serde(default)]
    verified_by_instance: String,
    #[serde(default)]
    verified_env_fingerprint: String,
    response: ApplyResponse,
    updated_at_secs: u64,
    #[serde(skip, default = "default_true_bool")]
    receipt_persisted: bool,
    #[serde(skip)]
    pending_persist_warning: Option<String>,
}

/// Authoritative outcome of allocating a verification attempt inside SQLite `BEGIN IMMEDIATE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyStartOutcome {
    /// SQLite durably assigned attempt `n >= 1` and marked `in_progress = true`.
    Allocated(u64),
    /// A strictly newer request (`req_ns`) already acquired the SQLite write lock.
    Superseded,
    /// Operation record does not exist in memory, `tx_dir`, or SQLite.
    NotFound,
    /// SQLite write failed; no attempt number was allocated, so the verification result must be
    /// returned to the caller with this warning and must NOT update `olem status --op`.
    Unpersisted(String),
}

#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitFaultBoundary {
    AfterFileWriteBeforeJournalCommit,
    AfterJournalCommitBeforeSqlite,
    AfterSqliteBeforeJournalUnlink,
}

fn legacy_tx_committed_receipt_path(tx_dir: &Path, op_id: &str) -> PathBuf {
    let hex = blake3::hash(op_id.as_bytes()).to_hex();
    tx_dir.join(format!("committed-{}.receipt", &hex[..32]))
}

fn remove_tx_committed_artifacts(tx_dir: &Path, op_id: &str) {
    let _ = fs::remove_file(committed_journal_path_for_op(tx_dir, op_id));
    let _ = fs::remove_file(legacy_tx_committed_receipt_path(tx_dir, op_id));
}

fn persisted_record_from_tx_receipt(r: TxCommittedReceipt) -> PersistedOpRecord {
    PersistedOpRecord {
        op_id: r.op_id,
        worktree_root: r.worktree_root,
        edits_fingerprint: r.edits_fingerprint,
        post_apply_hashes: r.post_apply_hashes,
        in_progress: r.in_progress,
        verify_attempt: 0,
        latest_verify_req_ns: 0,
        state_seq: 1,
        active_verify_instance: r.active_verify_instance,
        active_verify_pid: r.active_verify_pid,
        verified_by_instance: String::new(),
        verified_env_fingerprint: String::new(),
        response: r.response,
        updated_at_secs: r.updated_at_secs,
        receipt_persisted: false,
        pending_persist_warning: None,
    }
}

fn read_tx_committed_record(tx_dir: &Path, op_id: &str) -> Option<PersistedOpRecord> {
    if let Some((_, receipt)) = read_committed_journal(tx_dir, op_id) {
        return Some(persisted_record_from_tx_receipt(receipt));
    }
    // Upgrade fallback for any legacy `committed-*.receipt` file left by an earlier release.
    let path = legacy_tx_committed_receipt_path(tx_dir, op_id);
    let raw = fs::read_to_string(path).ok()?;
    let mut rec = serde_json::from_str::<PersistedOpRecord>(&raw).ok()?;
    if rec.op_id != op_id {
        return None;
    }
    rec.receipt_persisted = false;
    rec.pending_persist_warning = None;
    Some(rec)
}

fn list_tx_committed_records(tx_dir: &Path) -> Vec<(PathBuf, PersistedOpRecord)> {
    let mut out: Vec<(PathBuf, PersistedOpRecord)> = list_committed_journals(tx_dir)
        .into_iter()
        .map(|(p, r)| (p, persisted_record_from_tx_receipt(r)))
        .collect();
    if let Ok(entries) = fs::read_dir(tx_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("receipt") {
                continue;
            }
            if let Ok(raw) = fs::read_to_string(&path)
                && let Ok(mut rec) = serde_json::from_str::<PersistedOpRecord>(&raw)
            {
                rec.receipt_persisted = false;
                rec.pending_persist_warning = None;
                out.push((path, rec));
            }
        }
    }
    out.sort_by(|a, b| {
        a.1.updated_at_secs
            .cmp(&b.1.updated_at_secs)
            .then_with(|| a.1.op_id.cmp(&b.1.op_id))
    });
    out
}

fn disk_matches_post_apply_hashes(
    canon_root: &Path,
    post_apply_hashes: &BTreeMap<String, String>,
) -> bool {
    !post_apply_hashes.is_empty()
        && post_apply_hashes.iter().all(|(rel, expected_hash)| {
            fs::read(canon_root.join(rel))
                .ok()
                .map(|b| blake3::hash(&b).to_hex().to_string())
                .is_some_and(|h| &h == expected_hash)
        })
}

fn find_tx_committed_record_by_fingerprint(
    tx_dir: &Path,
    canon_root: &Path,
    edits_fingerprint: &str,
    now: u64,
) -> Option<PersistedOpRecord> {
    let mut best: Option<PersistedOpRecord> = None;
    for (_, rec) in list_tx_committed_records(tx_dir) {
        let rec_canon =
            fs::canonicalize(&rec.worktree_root).unwrap_or_else(|_| rec.worktree_root.clone());
        if rec_canon == canon_root
            && rec.edits_fingerprint == edits_fingerprint
            && now.saturating_sub(rec.updated_at_secs) <= IDEMPOTENT_RETRY_WINDOW_SECS
            && matches!(
                rec.response.edit_status,
                EditStatus::Committed | EditStatus::PartiallyCommitted
            )
            && disk_matches_post_apply_hashes(canon_root, &rec.post_apply_hashes)
        {
            let replace = best.as_ref().is_none_or(|curr| is_record_newer(&rec, curr));
            if replace {
                best = Some(rec);
            }
        }
    }
    best
}

fn is_record_newer(candidate: &PersistedOpRecord, current: &PersistedOpRecord) -> bool {
    let cand_key = (
        candidate.verify_attempt,
        candidate.state_seq,
        u8::from(!candidate.in_progress),
        candidate.updated_at_secs,
    );
    let curr_key = (
        current.verify_attempt,
        current.state_seq,
        u8::from(!current.in_progress),
        current.updated_at_secs,
    );
    cand_key > curr_key
}

fn response_with_persist_warning(rec: &PersistedOpRecord) -> ApplyResponse {
    let mut resp = rec.response.clone();
    resp.error = merge_optional_errors(resp.error.take(), rec.pending_persist_warning.clone());
    resp
}

#[derive(Default)]
struct OpRegistry {
    order: Vec<String>,
    by_id: HashMap<String, PersistedOpRecord>,
}

impl OpRegistry {
    pub(super) fn upsert(&mut self, rec: PersistedOpRecord) {
        let id = rec.op_id.clone();
        if let Some(existing) = self.by_id.get(&id) {
            if is_record_newer(existing, &rec)
                || ((existing.verify_attempt, existing.state_seq)
                    == (rec.verify_attempt, rec.state_seq)
                    && existing.receipt_persisted
                    && !rec.receipt_persisted)
            {
                return;
            }
        } else {
            self.order.push(id.clone());
        }
        self.by_id.insert(id, rec);
        while self.order.len() > MAX_RECENT_OPS {
            let oldest = self.order.remove(0);
            self.by_id.remove(&oldest);
        }
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone)]
struct ReadSpanRecord {
    start_line: usize,
    end_line: usize,
    loaded_at_call: u64,
    last_hit: Option<(u64, usize, usize)>,
}

#[derive(Default)]
struct SessionReadState {
    created_seq: u64,
    call_seq: u64,
    clear_epoch: u64,
    last_active_secs: u64,
    worktree_root: Option<PathBuf>,
    client_pid: Option<u32>,
    parent_pid: Option<u32>,
    host_session_alias: Option<String>,
    // Key: (canonical_path, blake3_hash) -> covered ranges
    entries: HashMap<(PathBuf, String), Vec<ReadSpanRecord>>,
}

struct SessionShard {
    created_seq: u64,
    last_active_secs: AtomicU64,
    state: Mutex<SessionReadState>,
}

impl SessionShard {
    fn new(created_seq: u64, now: u64) -> Self {
        let state = SessionReadState {
            created_seq,
            last_active_secs: now,
            ..Default::default()
        };
        Self {
            created_seq,
            last_active_secs: AtomicU64::new(now),
            state: Mutex::new(state),
        }
    }
}

#[derive(Default)]
struct SessionReadRegistry {
    next_created_seq: u64,
    sessions: HashMap<String, Arc<SessionShard>>,
}

struct WholeFileShortcut {
    document: Arc<explore::ExploreDocument>,
    estimated_content_bytes: usize,
}

struct PendingSliceCommit {
    session_key: String,
    canon_root: PathBuf,
    call_seq: u64,
    observed_clear_epoch: u64,
    saved_bytes_added: usize,
    updated_entries: HashMap<(PathBuf, String), Vec<ReadSpanRecord>>,
    loaded_spans: Vec<((PathBuf, String), usize, usize)>,
    whole_file_shortcuts: HashMap<usize, WholeFileShortcut>,
    unranged_whole_file_indices: std::collections::HashSet<usize>,
}

fn explore_compute_concurrency() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(4, 16)
}

/// Core repository engine combining Store (WAL + FTS5 + AST cache + overlays), Graph, Firewall,
/// Edit (with durable tx journal under exclusive TxLock), per-session Read Deduplication, and Frozen Snapshot Verification.
#[derive(Clone)]
pub struct OlemEngine {
    pub repo: RepoIdentity,
    pub store: StoreHandle,
    runtime_instance_id: Arc<str>,
    read_dedup: Arc<Mutex<SessionReadRegistry>>,
    total_dedup_saved_bytes: Arc<AtomicUsize>,
    session_read_locks: Arc<Mutex<HashMap<String, std::sync::Weak<tokio::sync::Mutex<()>>>>>,
    explore_compute_permits: Arc<tokio::sync::Semaphore>,
    tx_mutex: Arc<tokio::sync::Mutex<()>>,
    op_locks: Arc<Mutex<HashMap<String, std::sync::Weak<tokio::sync::Mutex<()>>>>>,
    recent_ops: Arc<Mutex<OpRegistry>>,
    semantic_mem_cache: Arc<Mutex<impact_verify::SemanticMemoryCache>>,
    semantic_warm_inflight: Arc<Mutex<HashSet<PathBuf>>>,
    active_explore_scans: Arc<AtomicUsize>,
    cancelled_explore_scans: Arc<AtomicU64>,
    l0_rebuild_count: Arc<AtomicU64>,
    shutdown_flag: Arc<AtomicBool>,
}

impl OlemEngine {
    /// Opens the repository engine without mutating or rolling back live transaction journals;
    /// journal recovery runs exclusively under `TxLock` via `recover_journals_locked` or `apply`.
    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        let repo = discover_repo(root.as_ref());
        let store = StoreHandle::open(repo.db_path())?;
        let runtime_instance_id: Arc<str> = Arc::from(next_op_id());
        register_live_engine_instance(&runtime_instance_id);
        Ok(Self {
            repo,
            store,
            runtime_instance_id,
            read_dedup: Arc::new(Mutex::new(SessionReadRegistry::default())),
            total_dedup_saved_bytes: Arc::new(AtomicUsize::new(0)),
            session_read_locks: Arc::new(Mutex::new(HashMap::new())),
            explore_compute_permits: Arc::new(tokio::sync::Semaphore::new(
                explore_compute_concurrency(),
            )),
            tx_mutex: Arc::new(tokio::sync::Mutex::new(())),
            op_locks: Arc::new(Mutex::new(HashMap::new())),
            recent_ops: Arc::new(Mutex::new(OpRegistry::default())),
            semantic_mem_cache: Arc::new(Mutex::new(impact_verify::SemanticMemoryCache::default())),
            semantic_warm_inflight: Arc::new(Mutex::new(HashSet::new())),
            active_explore_scans: Arc::new(AtomicUsize::new(0)),
            cancelled_explore_scans: Arc::new(AtomicU64::new(0)),
            l0_rebuild_count: Arc::new(AtomicU64::new(0)),
            shutdown_flag: Arc::new(AtomicBool::new(false)),
        })
    }

    pub fn open_with_db(root: impl AsRef<Path>, db_path: impl AsRef<Path>) -> Result<Self> {
        let repo = discover_repo(root.as_ref());
        let store = StoreHandle::open(db_path)?;
        let runtime_instance_id: Arc<str> = Arc::from(next_op_id());
        register_live_engine_instance(&runtime_instance_id);
        Ok(Self {
            repo,
            store,
            runtime_instance_id,
            read_dedup: Arc::new(Mutex::new(SessionReadRegistry::default())),
            total_dedup_saved_bytes: Arc::new(AtomicUsize::new(0)),
            session_read_locks: Arc::new(Mutex::new(HashMap::new())),
            explore_compute_permits: Arc::new(tokio::sync::Semaphore::new(
                explore_compute_concurrency(),
            )),
            tx_mutex: Arc::new(tokio::sync::Mutex::new(())),
            op_locks: Arc::new(Mutex::new(HashMap::new())),
            recent_ops: Arc::new(Mutex::new(OpRegistry::default())),
            semantic_mem_cache: Arc::new(Mutex::new(impact_verify::SemanticMemoryCache::default())),
            semantic_warm_inflight: Arc::new(Mutex::new(HashSet::new())),
            active_explore_scans: Arc::new(AtomicUsize::new(0)),
            cancelled_explore_scans: Arc::new(AtomicU64::new(0)),
            l0_rebuild_count: Arc::new(AtomicU64::new(0)),
            shutdown_flag: Arc::new(AtomicBool::new(false)),
        })
    }

    fn session_shard_get(&self, session_key: &str) -> Option<Arc<SessionShard>> {
        self.read_dedup.lock().sessions.get(session_key).cloned()
    }

    fn session_shard_get_or_create(
        &self,
        session_key: &str,
        now: u64,
        enforce_cap: bool,
    ) -> Arc<SessionShard> {
        let mut guard = self.read_dedup.lock();
        if enforce_cap {
            guard.sessions.retain(|k, s| {
                k == session_key
                    || now.saturating_sub(s.last_active_secs.load(Ordering::Relaxed))
                        < DEDUP_SESSION_TTL_SECS
            });
            if !guard.sessions.contains_key(session_key)
                && guard.sessions.len() >= MAX_ACTIVE_DEDUP_SESSIONS
                && let Some(oldest_key) = guard
                    .sessions
                    .iter()
                    .min_by_key(|(_, s)| s.last_active_secs.load(Ordering::Relaxed))
                    .map(|(k, _)| k.clone())
            {
                guard.sessions.remove(&oldest_key);
            }
        }
        if let Some(existing) = guard.sessions.get(session_key) {
            return Arc::clone(existing);
        }
        guard.next_created_seq += 1;
        let shard = Arc::new(SessionShard::new(guard.next_created_seq, now));
        guard
            .sessions
            .insert(session_key.to_string(), Arc::clone(&shard));
        shard
    }

    pub(super) fn op_lock_for(&self, op_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut g = self.op_locks.lock();
        if let Some(existing) = g.get(op_id).and_then(|w| w.upgrade()) {
            return existing;
        }
        if g.len() > MAX_RECENT_OPS * 2 {
            g.retain(|_, w| w.strong_count() > 0);
        }
        let m = Arc::new(tokio::sync::Mutex::new(()));
        g.insert(op_id.to_string(), Arc::downgrade(&m));
        m
    }

    pub(super) fn session_read_lock_for(&self, session_key: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut g = self.session_read_locks.lock();
        if let Some(existing) = g.get(session_key).and_then(|w| w.upgrade()) {
            return existing;
        }
        if g.len() > MAX_ACTIVE_DEDUP_SESSIONS * 2 {
            g.retain(|_, w| w.strong_count() > 0);
        }
        let m = Arc::new(tokio::sync::Mutex::new(()));
        g.insert(session_key.to_string(), Arc::downgrade(&m));
        m
    }

    pub fn worktree_root(&self) -> &Path {
        &self.repo.worktree_root
    }

    pub fn active_explore_scans(&self) -> usize {
        self.active_explore_scans.load(Ordering::Relaxed)
    }

    pub fn cancelled_explore_scans(&self) -> u64 {
        self.cancelled_explore_scans.load(Ordering::Relaxed)
    }

    /// Acquires both the in-process transaction mutex and OS `tx.lock` before recovering
    /// leftover crash journals and flushing any retained committed tx receipts into SQLite.
    /// Invoked by the leader daemon only after holding `LeaderLock`.
    pub async fn recover_journals_locked(&self) -> Result<Vec<String>> {
        let _guard = self.tx_mutex.lock().await;
        let lock_path = self.repo.tx_lock_path();
        let tx_dir = self.repo.tx_dir();
        let tx_dir_for_flush = tx_dir.clone();
        let (notes, os_tx_lock) = tokio::task::spawn_blocking(move || -> Result<_> {
            let tx_lock = TxLock::acquire(&lock_path, TX_LOCK_TIMEOUT)?;
            let notes = recover_pending_journals(&tx_dir)?;
            Ok((notes, tx_lock))
        })
        .await??;

        let pending_receipts = list_tx_committed_records(&tx_dir_for_flush);
        if !pending_receipts.is_empty() {
            for (path, mut rec) in pending_receipts {
                let op_lock = self.op_lock_for(&rec.op_id);
                let _op_guard = op_lock.lock().await;
                let db_existing = self
                    .store
                    .kv_get(format!("op:{}", rec.op_id))
                    .await
                    .ok()
                    .flatten()
                    .and_then(|raw| serde_json::from_str::<PersistedOpRecord>(&raw).ok());
                if let Some(d) = db_existing
                    && (d.verify_attempt, d.state_seq) >= (rec.verify_attempt, rec.state_seq)
                {
                    let _ = fs::remove_file(&path);
                    continue;
                }
                let wt_id = if rec.worktree_root == self.repo.worktree_root {
                    self.repo.worktree_id.clone()
                } else {
                    discover_repo_fast(&rec.worktree_root).worktree_id
                };
                match self.write_op_record_preserving_newer_fp(&rec, &wt_id).await {
                    Ok(KvWriteOutcome::Written) => {
                        let _ = fs::remove_file(&path);
                        rec.receipt_persisted = true;
                        rec.pending_persist_warning = None;
                        let mut g = self.recent_ops.lock();
                        g.upsert(rec);
                    }
                    Ok(KvWriteOutcome::DeferredBusy) => break,
                    Err(_) => {}
                }
            }
        }
        drop(os_tx_lock);
        Ok(notes)
    }

    /// Validates that `candidate` belongs to this engine's repository (`common_dir` match for Git
    /// repositories, or exact `worktree_root` match for non-Git directories).
    pub fn validate_worktree_root(&self, candidate: &Path) -> Result<PathBuf> {
        let canon = fs::canonicalize(candidate).map_err(|_| {
            anyhow::anyhow!(
                "worktree_root '{}' does not exist or cannot be resolved",
                candidate.display()
            )
        })?;
        if self.repo.is_git_repo {
            let target = discover_repo(&canon);
            let self_common = fs::canonicalize(&self.repo.common_dir)
                .unwrap_or_else(|_| self.repo.common_dir.clone());
            let target_common =
                fs::canonicalize(&target.common_dir).unwrap_or_else(|_| target.common_dir.clone());
            if !target.is_git_repo || target_common != self_common {
                anyhow::bail!(
                    "worktree_root '{}' is outside repository '{}'",
                    candidate.display(),
                    self.repo.worktree_root.display()
                );
            }
            Ok(target.worktree_root)
        } else {
            let self_root = fs::canonicalize(&self.repo.worktree_root)
                .unwrap_or_else(|_| self.repo.worktree_root.clone());
            if canon != self_root {
                anyhow::bail!(
                    "worktree_root '{}' does not match workspace '{}'",
                    candidate.display(),
                    self.repo.worktree_root.display()
                );
            }
            Ok(self_root)
        }
    }

    pub(super) fn resolve_root(&self, override_root: Option<&PathBuf>) -> Result<PathBuf> {
        match override_root {
            Some(p) => self.validate_worktree_root(p),
            None => Ok(self.repo.worktree_root.clone()),
        }
    }

    pub fn register_session_meta(
        &self,
        session_id: &str,
        worktree_root: &Path,
        client_pid: Option<u32>,
        parent_pid: Option<u32>,
        host_session_id: Option<String>,
    ) {
        let canon_wt =
            fs::canonicalize(worktree_root).unwrap_or_else(|_| worktree_root.to_path_buf());
        let now = now_secs();
        let shard = self.session_shard_get_or_create(session_id, now, false);
        shard.last_active_secs.store(now, Ordering::Relaxed);
        let mut sess = shard.state.lock();
        sess.last_active_secs = now;
        sess.worktree_root = Some(canon_wt);
        if client_pid.is_some() {
            sess.client_pid = client_pid;
        }
        if parent_pid.is_some() {
            sess.parent_pid = parent_pid;
        }
        if host_session_id.is_some() {
            sess.host_session_alias = host_session_id;
        }
    }

    pub fn remove_session(&self, session_id: &str) {
        let mut guard = self.read_dedup.lock();
        guard.sessions.remove(session_id);
    }

    /// Clears `SessionReadMap` (optionally scoped to a specific worktree, or all on `None`),
    /// invoked by `PreCompact` hooks so post-compaction reads reload full text cleanly.
    pub fn clear_session_reads(&self, worktree_root: Option<&Path>) {
        self.clear_session_reads_scoped(None, worktree_root, None);
    }

    pub fn clear_session_reads_scoped(
        &self,
        session_id: Option<&str>,
        worktree_root: Option<&Path>,
        caller_parent_pid: Option<u32>,
    ) {
        let canon_wt =
            worktree_root.map(|wt| fs::canonicalize(wt).unwrap_or_else(|_| wt.to_path_buf()));

        let clear_one = |sess: &mut SessionReadState| {
            sess.clear_epoch = sess.clear_epoch.wrapping_add(1);
            if let Some(ref cwt) = canon_wt {
                sess.entries.retain(|(p, _), _| !p.starts_with(cwt));
            } else {
                sess.entries.clear();
            }
        };

        let matches_wt = |sess: &SessionReadState| -> bool {
            let Some(ref cwt) = canon_wt else {
                return true;
            };
            sess.worktree_root.as_deref() == Some(cwt.as_path())
                || sess.entries.keys().any(|(p, _)| p.starts_with(cwt))
        };

        if let Some(sid) = session_id {
            // 1. Exact internal MCP session_id match
            if let Some(shard) = self.session_shard_get(sid) {
                let mut sess = shard.state.lock();
                clear_one(&mut sess);
                return;
            }
            let snapshot: Vec<(String, Arc<SessionShard>)> = {
                let guard = self.read_dedup.lock();
                guard
                    .sessions
                    .iter()
                    .map(|(k, v)| (k.clone(), Arc::clone(v)))
                    .collect()
            };
            // 2. Previously bound host_session_alias match
            for (_, shard) in &snapshot {
                let mut sess = shard.state.lock();
                if sess.host_session_alias.as_deref() == Some(sid) {
                    clear_one(&mut sess);
                    return;
                }
            }
            // 3. Unique OS parent-PID lineage match (binds real multi-host `claude` instances accurately!)
            if let Some(ppid) = caller_parent_pid {
                let mut pid_matches: Vec<Arc<SessionShard>> = Vec::new();
                for (_, shard) in &snapshot {
                    let sess = shard.state.lock();
                    if matches_wt(&sess)
                        && (sess.parent_pid == Some(ppid) || sess.client_pid == Some(ppid))
                    {
                        pid_matches.push(Arc::clone(shard));
                    }
                }
                if pid_matches.len() == 1 {
                    let mut sess = pid_matches[0].state.lock();
                    sess.host_session_alias = Some(sid.to_string());
                    clear_one(&mut sess);
                    return;
                }
            }
            // 4. FIFO binding onto the earliest unbound real session (preferring non-default MCP sessions)
            //    for this worktree — NEVER wipe sibling sessions when an explicit `session_id` was provided!
            let mut best_non_default: Option<(u64, Arc<SessionShard>)> = None;
            let mut best_any: Option<(u64, Arc<SessionShard>)> = None;
            for (k, shard) in &snapshot {
                let sess = shard.state.lock();
                if !matches_wt(&sess) || sess.host_session_alias.is_some() {
                    continue;
                }
                let seq = sess.created_seq.max(shard.created_seq);
                if k.as_str() != DEFAULT_SESSION_ID
                    && best_non_default.as_ref().is_none_or(|(b, _)| seq < *b)
                {
                    best_non_default = Some((seq, Arc::clone(shard)));
                }
                if best_any.as_ref().is_none_or(|(b, _)| seq < *b) {
                    best_any = Some((seq, Arc::clone(shard)));
                }
            }
            if let Some((_, target)) = best_non_default.or(best_any) {
                let mut sess = target.state.lock();
                sess.host_session_alias = Some(sid.to_string());
                clear_one(&mut sess);
            }
            return;
        }

        let snapshot: Vec<Arc<SessionShard>> = {
            let guard = self.read_dedup.lock();
            guard.sessions.values().cloned().collect()
        };

        // No explicit session_id: try unique parent_pid match first, otherwise clear matching worktree
        if let Some(ppid) = caller_parent_pid {
            let mut pid_matches: Vec<Arc<SessionShard>> = Vec::new();
            for shard in &snapshot {
                let sess = shard.state.lock();
                if matches_wt(&sess)
                    && (sess.parent_pid == Some(ppid) || sess.client_pid == Some(ppid))
                {
                    pid_matches.push(Arc::clone(shard));
                }
            }
            if pid_matches.len() == 1 {
                let mut sess = pid_matches[0].state.lock();
                clear_one(&mut sess);
                return;
            }
        }
        for shard in snapshot {
            let mut sess = shard.state.lock();
            clear_one(&mut sess);
        }
    }

    pub fn total_dedup_saved_bytes(&self) -> usize {
        self.total_dedup_saved_bytes.load(Ordering::Relaxed)
    }

    /// Invalidates stale `(canon_path, old_hash)` read-dedup entries across sessions after `olem_apply`.
    /// Never synthesizes unread `ReadSpanRecord` entries: each session must actually receive file body
    /// text before future reads in that session can hit `[Cache Hit]`.
    pub(super) fn invalidate_stale_read_hashes_on_apply(
        &self,
        canon_root: &Path,
        post_hashes: &BTreeMap<String, String>,
    ) {
        if post_hashes.is_empty() {
            return;
        }
        let mut updated_paths: Vec<(PathBuf, String)> = Vec::with_capacity(post_hashes.len());
        for (rel, new_hash) in post_hashes {
            let abs = canon_root.join(rel);
            let canon = fs::canonicalize(&abs).unwrap_or(abs);
            updated_paths.push((canon, new_hash.clone()));
        }

        let shards: Vec<Arc<SessionShard>> = {
            let reg = self.read_dedup.lock();
            reg.sessions.values().cloned().collect()
        };
        for shard in shards {
            let mut state = shard.state.lock();
            for (canon_path, new_hash) in &updated_paths {
                state
                    .entries
                    .retain(|(p, h), _| !(p == canon_path && h != new_hash));
            }
        }
    }

    pub async fn shutdown(&self) {
        self.shutdown_flag.store(true, Ordering::Release);
        unregister_live_engine_instance(&self.runtime_instance_id);
        self.store.shutdown().await;
    }
}

fn record_apply_continuity(wt_repo: &RepoIdentity, resp: &ApplyResponse) {
    let file_notes: Vec<String> = resp
        .files
        .iter()
        .take(8)
        .map(|f| {
            if f.changed_ranges.is_empty() {
                f.path.clone()
            } else {
                format!("{}({})", f.path, f.changed_ranges.join(","))
            }
        })
        .collect();
    let mut note = format!(
        "apply status={:?} verify={:?} files=[{}]",
        resp.edit_status,
        resp.verify_status,
        file_notes.join(", ")
    );
    if !resp.failed_files.is_empty() {
        let failed: Vec<&str> = resp
            .failed_files
            .iter()
            .take(4)
            .map(|f| f.path.as_str())
            .collect();
        note.push_str(&format!(" failed=[{}]", failed.join(", ")));
    }
    append_continuity_entry(wt_repo, &note);
}

fn append_continuity_entry(repo: &RepoIdentity, line: &str) {
    const MAX_LINES: usize = 12;
    const MAX_BYTES: usize = 780;
    let path = repo.continuity_path();
    let Some(parent) = path.parent() else {
        return;
    };
    let _ = fs::create_dir_all(parent);
    let mut lines: Vec<String> = fs::read_to_string(&path)
        .ok()
        .map(|s| s.lines().map(str::to_string).collect())
        .unwrap_or_default();
    let compact = line.replace('\n', " ");
    lines.push(compact);
    if lines.len() > MAX_LINES {
        let drain_n = lines.len() - MAX_LINES;
        lines.drain(0..drain_n);
    }
    let mut joined = lines.join("\n");
    while joined.len() > MAX_BYTES && lines.len() > 1 {
        lines.remove(0);
        joined = lines.join("\n");
    }
    if joined.len() > MAX_BYTES {
        let mut cut = MAX_BYTES;
        while cut > 0 && !joined.is_char_boundary(cut) {
            cut -= 1;
        }
        joined.truncate(cut);
    }
    let _ = fs::write(&path, format!("{joined}\n"));
}

fn strip_copied_range_affixes(token: &str) -> &str {
    let mut cur = token;
    for prefix in ["start-", "lines-", "line-", "s-"] {
        if cur.len() > prefix.len()
            && cur[..prefix.len()].eq_ignore_ascii_case(prefix)
            && cur[prefix.len()..].contains('-')
        {
            cur = &cur[prefix.len()..];
            break;
        }
    }
    for suffix in ["-end", "-e"] {
        if cur.len() > suffix.len()
            && cur[cur.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
            && cur[..cur.len() - suffix.len()].contains('-')
        {
            cur = &cur[..cur.len() - suffix.len()];
            break;
        }
    }
    cur
}

fn parse_range_side(side: &str, placeholders: &[&str], default: usize) -> Option<usize> {
    let lower = side.to_ascii_lowercase();
    if lower.is_empty() || placeholders.contains(&lower.as_str()) {
        return Some(default);
    }
    let digits = side
        .strip_prefix('L')
        .or_else(|| side.strip_prefix('l'))
        .unwrap_or(side);
    digits.parse::<usize>().ok()
}

fn parse_line_range_token(token: &str) -> Option<(usize, usize)> {
    let normalized = strip_copied_range_affixes(token);
    if let Some((s, e)) = normalized.split_once('-') {
        if s.is_empty() && e.is_empty() {
            return None;
        }
        let start = parse_range_side(s, &["s", "start"], 1)?;
        let end = parse_range_side(e, &["e", "end", "$"], usize::MAX)?;
        return Some((start, end));
    }
    normalized
        .trim_start_matches(['L', 'l'])
        .parse::<usize>()
        .ok()
        .map(|single| (single, single))
}

fn parse_read_file_spec(spec: &str) -> SliceRequest {
    let (spec_clean, fresh) = match spec.strip_suffix("?fresh") {
        Some(stripped) => (stripped, true),
        None => (spec, false),
    };
    if let Some((path_part, frag)) = spec_clean.rsplit_once('#')
        && !path_part.is_empty()
        && !frag.is_empty()
    {
        if let Some((start, end)) = parse_line_range_token(frag) {
            return SliceRequest {
                path: path_part.to_string(),
                start_line: Some(start),
                end_line: Some(end),
                symbol: None,
                fresh,
            };
        }
        return SliceRequest {
            path: path_part.to_string(),
            start_line: None,
            end_line: None,
            symbol: Some(frag.to_string()),
            fresh,
        };
    }
    if let Some((path_part, range_part)) = spec_clean.rsplit_once(':')
        && let Some((start, end)) = parse_line_range_token(range_part)
    {
        return SliceRequest {
            path: path_part.to_string(),
            start_line: Some(start),
            end_line: Some(end),
            symbol: None,
            fresh,
        };
    }
    SliceRequest {
        path: spec_clean.to_string(),
        start_line: None,
        end_line: None,
        symbol: None,
        fresh,
    }
}

fn git_head_commit(root: &Path) -> Option<String> {
    let out = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(root)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!s.is_empty()).then_some(s)
}

fn truncate_chars_engine(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let keep = max_chars.saturating_sub(1);
    let mut out: String = s.chars().take(keep).collect();
    out.push('…');
    out
}

fn extract_redacted_error_signature(output: &str) -> String {
    let picked = output
        .lines()
        .map(str::trim)
        .find(|l| {
            !l.is_empty()
                && (l.contains("panicked at")
                    || l.contains("assertion")
                    || l.contains("error[E")
                    || l.contains("FAILED")
                    || l.contains("Error:")
                    || l.contains("mismatch"))
        })
        .or_else(|| output.lines().map(str::trim).find(|l| !l.is_empty()))
        .unwrap_or("verify_failed");
    let (redacted, _) = redact_secrets(picked);
    truncate_chars_engine(&redacted, 80)
}

fn extract_failure_symbols(
    root: &Path,
    changed_files: &[String],
    output: &str,
) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();

    for rel in changed_files {
        let abs = root.join(rel);
        if let Ok(bytes) = fs::read(&abs) {
            let text = DecodedFile::decode_text(&bytes);
            let grammar = GrammarId::from_path(&abs);
            let outline = extract_outline(rel, grammar, &text);
            for sym in outline.symbols.into_iter().take(4) {
                if seen.insert((sym.name.clone(), rel.clone())) {
                    out.push((sym.name, rel.clone()));
                }
            }
        }
    }

    // Also capture failing test names from cargo/vitest output (`test foo::bar ... FAILED`)
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("test ")
            && let Some(name) = rest.strip_suffix(" ... FAILED")
        {
            let sym = name.trim().to_string();
            let file = changed_files
                .first()
                .cloned()
                .unwrap_or_else(|| "tests".to_string());
            if !sym.is_empty() && seen.insert((sym.clone(), file.clone())) {
                out.push((sym, file));
            }
        }
    }

    if out.is_empty() {
        let file = changed_files
            .first()
            .cloned()
            .unwrap_or_else(|| "(worktree)".to_string());
        out.push(("(worktree)".to_string(), file));
    }
    out
}
