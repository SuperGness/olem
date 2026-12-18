mod apply;
mod explore;
mod explore_budget;
mod explore_hints;
mod impact_verify;
#[cfg(test)]
mod tests;

use anyhow::{Context, Result};
use olem_edit::{
    TxCommitMeta, TxCommittedReceipt, committed_journal_path_for_op, list_committed_journals,
    read_committed_journal, recover_pending_journals,
};
use olem_firewall::{is_sensitive_path, redact_secrets};
use olem_graph::{
    analyze_impact_shared_with_csr, build_l0_map, build_warpgrep_prompt,
    compute_all_semantic_stamps, compute_worktree_l0_stamp, execute_explore_indexed_cancellable,
    extract_outline, index_cpp_worktree, index_external_scip_worktree, index_gdscript_worktree,
    index_go_worktree, index_java_worktree, index_php_worktree, index_python_worktree,
    index_rust_worktree,
    index_typescript_worktree, invalidate_walk_cache_for_root, parse_warpgrep_kept_indices,
    prune_matches_by_indices,
};
use olem_proto::Lock as Mutex;
use olem_proto::{
    ApplyRequest, ApplyResponse, CodeModeRequest, CodeModeResponse, CsrSemanticGraph,
    DEFAULT_SLICE_INLINE_CAP_BYTES, DEFAULT_TOTAL_INLINE_CAP_BYTES, DecodedFile, EditStatus,
    ExploreQuery, ExploreRequest, ExploreResponse, ExploreResultItem, ExportedSymbolSig,
    FIREWALL_SPILL_THRESHOLD_BYTES, FileOutline, FileSliceResult, GrammarId, HistoricalFixHint,
    ImpactRequest, ImpactResponse, MAX_EXPLORE_OUTLINES, MAX_EXPLORE_QUERIES, MAX_EXPLORE_SLICES,
    RepoIdentity, SearchMatch, SemanticIndexSnapshot, SliceRequest, TxLock, VerifyRequest,
    VerifyResponse, VerifyScope, VerifyStatus, WorktreeIndexStats, discover_repo,
    discover_repo_fast,
};
use olem_store::{KvMutateTryOutcome, KvWriteOutcome, OverlayFileEntry, StoreHandle};
use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const DEDUP_SLIDING_WINDOW_CALLS: u64 = 10;
const DEFAULT_SESSION_ID: &str = "__default__";
const MAX_ACTIVE_DEDUP_SESSIONS: usize = 64;
const DEDUP_SESSION_TTL_SECS: u64 = 1800;
const TX_LOCK_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_RECENT_OPS: usize = 128;
const IDEMPOTENT_RETRY_WINDOW_SECS: u64 = 600;
const DEFAULT_AST_UNREFERENCED_CAP: usize = 64;

pub const APPLY_CANCEL_ARMED: u8 = 0;
pub const APPLY_CANCELLED: u8 = 1;
pub const APPLY_COMMIT_STARTED: u8 = 2;

pub fn verify_status_and_scope_reusable(
    status: VerifyStatus,
    report: Option<&VerifyResponse>,
    requested: VerifyScope,
) -> bool {
    matches!(
        status,
        VerifyStatus::Passed
            | VerifyStatus::Failed
            | VerifyStatus::UncoveredZeroTests
            | VerifyStatus::TaintedByConcurrentEdit
    ) && report.is_some_and(|r| {
        r.snapshot_isolated
            && !r.input_snapshot_id.is_empty()
            && !r.plan_id.is_empty()
            && r.scope == requested
    })
}

pub fn verify_satisfies_requested_scope(
    status: VerifyStatus,
    report: Option<&VerifyResponse>,
    requested: VerifyScope,
    current_input_snapshot_id: Option<&str>,
    current_plan_id: Option<&str>,
) -> bool {
    verify_status_and_scope_reusable(status, report, requested)
        && matches!(
            (report, current_input_snapshot_id, current_plan_id),
            (Some(r), Some(snap), Some(plan))
                if r.input_snapshot_id == snap && r.plan_id == plan
        )
}

fn next_op_id() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let hex = blake3::hash(format!("{}-{nanos}-{seq}", std::process::id()).as_bytes()).to_hex();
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
    h.finalize().to_hex()[..16].to_string()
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
        .map_or(0, |d| d.as_nanos().min(u64::MAX as u128) as u64);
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
    active_verify_proc_start: Option<u64>,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyStartOutcome {
    Allocated(u64),
    Superseded,
    NotFound,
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

fn remove_committed_receipt(path: &Path, op_id: &str) {
    if let Err(err) = fs::remove_file(path)
        && err.kind() != std::io::ErrorKind::NotFound
    {
        olem_proto::log_daemon_event(
            "warn",
            "receipt_cleanup_failed",
            &format!("op_id={op_id} path={} error={err}", path.display()),
        );
    }
}

fn remove_tx_committed_artifacts(tx_dir: &Path, op_id: &str) {
    remove_committed_receipt(&committed_journal_path_for_op(tx_dir, op_id), op_id);
    remove_committed_receipt(&legacy_tx_committed_receipt_path(tx_dir, op_id), op_id);
}

fn remove_tx_committed_artifacts_locked(repo: &RepoIdentity, op_id: &str) {
    if let Ok(_lock) = TxLock::acquire(repo.tx_lock_path(), Duration::from_millis(50)) {
        remove_tx_committed_artifacts(&repo.tx_dir(), op_id);
        if let Some((legacy_lock, legacy_tx_dir)) = repo.existing_legacy_in_tree_tx_paths()
            && let Ok(_leg_lock) = TxLock::acquire(legacy_lock, Duration::from_millis(50))
        {
            remove_tx_committed_artifacts(&legacy_tx_dir, op_id);
        }
    }
}

fn current_proc_start_token() -> Option<u64> {
    olem_proto::capture_process_identity(std::process::id()).map(|id| id.start_token)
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
        active_verify_proc_start: None,
        verified_by_instance: String::new(),
        verified_env_fingerprint: String::new(),
        response: r.response,
        updated_at_secs: r.updated_at_secs,
        receipt_persisted: false,
        pending_persist_warning: None,
    }
}

fn read_legacy_tx_committed_record(path: &Path) -> Result<Option<PersistedOpRecord>> {
    let raw = match fs::read(path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => anyhow::bail!(
            "failed to read legacy committed receipt '{}': {err}",
            path.display()
        ),
    };
    let mut rec = serde_json::from_slice::<PersistedOpRecord>(&raw).map_err(|err| {
        anyhow::anyhow!(
            "failed to decode legacy committed receipt '{}': {err}",
            path.display()
        )
    })?;
    rec.receipt_persisted = false;
    rec.pending_persist_warning = None;
    Ok(Some(rec))
}

fn read_tx_committed_record(tx_dir: &Path, op_id: &str) -> Result<Option<PersistedOpRecord>> {
    let journal = read_committed_journal(tx_dir, op_id)?;
    let path = legacy_tx_committed_receipt_path(tx_dir, op_id);
    let legacy = read_legacy_tx_committed_record(&path)?;
    anyhow::ensure!(
        legacy.as_ref().is_none_or(|rec| rec.op_id == op_id),
        "failed to validate legacy committed receipt '{}': receipt op_id does not match requested op_id={op_id}",
        path.display()
    );
    Ok(journal
        .map(|(_, receipt)| persisted_record_from_tx_receipt(receipt))
        .or(legacy))
}

fn list_tx_committed_records(tx_dir: &Path) -> Result<Vec<(PathBuf, PersistedOpRecord)>> {
    let mut out: Vec<(PathBuf, PersistedOpRecord)> = list_committed_journals(tx_dir)?
        .into_iter()
        .map(|(p, r)| (p, persisted_record_from_tx_receipt(r)))
        .collect();
    match fs::read_dir(tx_dir) {
        Ok(entries) => {
            for entry in entries {
                let path = entry
                    .with_context(|| {
                        format!(
                            "failed to read legacy receipt directory entry in '{}'",
                            tx_dir.display()
                        )
                    })?
                    .path();
                if path.extension().and_then(|ext| ext.to_str()) != Some("receipt") {
                    continue;
                }
                let Some(rec) = read_legacy_tx_committed_record(&path)? else {
                    continue;
                };
                anyhow::ensure!(
                    path == legacy_tx_committed_receipt_path(tx_dir, &rec.op_id),
                    "failed to validate legacy committed receipt '{}': receipt op_id does not match the filename",
                    path.display()
                );
                out.push((path, rec));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => anyhow::bail!(
            "failed to list legacy committed receipts in '{}': {err}",
            tx_dir.display()
        ),
    }
    out.sort_by(|a, b| {
        a.1.updated_at_secs
            .cmp(&b.1.updated_at_secs)
            .then_with(|| a.1.op_id.cmp(&b.1.op_id))
    });
    Ok(out)
}

fn regular_file_matches_blake3(path: &Path, expected_hex: &str) -> bool {
    if !fs::metadata(path).is_ok_and(|m| m.is_file()) {
        return false;
    }
    let Ok(mut file) = fs::File::open(path) else {
        return false;
    };
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return false;
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update_reader(&mut file).is_ok() && hasher.finalize().to_hex().as_str() == expected_hex
}

fn disk_matches_post_apply_hashes(
    canon_root: &Path,
    post_apply_hashes: &BTreeMap<String, String>,
) -> bool {
    !post_apply_hashes.is_empty()
        && post_apply_hashes
            .iter()
            .all(|(rel, expected)| regular_file_matches_blake3(&canon_root.join(rel), expected))
}

fn find_tx_committed_record_by_fingerprint(
    tx_dir: &Path,
    canon_root: &Path,
    edits_fingerprint: &str,
    now: u64,
) -> Result<Option<PersistedOpRecord>> {
    let mut best: Option<PersistedOpRecord> = None;
    for (_, rec) in list_tx_committed_records(tx_dir)? {
        let rec_canon = olem_proto::normalize_canon_path(&rec.worktree_root);
        if rec_canon == canon_root
            && rec.edits_fingerprint == edits_fingerprint
            && now.saturating_sub(rec.updated_at_secs) <= IDEMPOTENT_RETRY_WINDOW_SECS
            && matches!(
                rec.response.edit_status,
                EditStatus::Committed | EditStatus::PartiallyCommitted
            )
            && disk_matches_post_apply_hashes(canon_root, &rec.post_apply_hashes)
            && best.as_ref().is_none_or(|curr| is_record_newer(&rec, curr))
        {
            best = Some(rec);
        }
    }
    Ok(best)
}

fn is_record_newer(candidate: &PersistedOpRecord, current: &PersistedOpRecord) -> bool {
    let key = |r: &PersistedOpRecord| {
        (
            r.verify_attempt,
            r.state_seq,
            u8::from(!r.in_progress),
            r.updated_at_secs,
        )
    };
    key(candidate) > key(current)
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
        .map_or(0, |d| d.as_secs())
}

#[derive(Debug, Clone, Copy)]
struct RenderedSize {
    excluding_path: usize,
    include_micro_defs: bool,
}

#[derive(Debug, Clone)]
struct ReadSpanRecord {
    start_line: usize,
    end_line: usize,
    loaded_at_call: u64,
    /// Only source shown verbatim can be carried across a change in redaction context.
    verbatim: bool,
    rendered_size: Option<RenderedSize>,
}

type ReadKey = (PathBuf, String);
type ReadRanges = HashMap<ReadKey, Vec<(usize, usize)>>;
type ReadHistory = HashMap<ReadKey, Vec<ReadSpanRecord>>;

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
    entries: ReadHistory,
    last_hits: ReadRanges,
}

impl SessionReadState {
    fn clear_reads(&mut self, root: Option<&Path>) {
        self.clear_epoch = self.clear_epoch.wrapping_add(1);
        if let Some(root) = root {
            self.entries.retain(|(path, _), _| !path.starts_with(root));
            self.last_hits
                .retain(|(path, _), _| !path.starts_with(root));
        } else {
            self.entries.clear();
            self.last_hits.clear();
        }
    }

    fn expire_reads(&mut self, now: u64) {
        if now.saturating_sub(self.last_active_secs) >= DEDUP_SESSION_TTL_SECS {
            self.clear_reads(None);
            self.last_active_secs = now;
        }
    }
}

struct SessionShard {
    created_seq: u64,
    last_active_secs: AtomicU64,
    state: Mutex<SessionReadState>,
}

impl SessionShard {
    fn new(created_seq: u64, now: u64) -> Self {
        Self {
            created_seq,
            last_active_secs: AtomicU64::new(now),
            state: Mutex::new(SessionReadState {
                created_seq,
                last_active_secs: now,
                ..Default::default()
            }),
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

struct SessionReadPlan {
    shard: Arc<SessionShard>,
    observed_clear_epoch: u64,
    single_request: Option<(usize, usize, bool)>,
    whole_file_shortcuts: HashMap<usize, WholeFileShortcut>,
    unranged_whole_file_indices: HashSet<usize>,
}

/// Owned by a single response. No source files or session locks are retained while waiting for IPC.
pub(crate) struct PendingSliceCommit {
    shard: Arc<SessionShard>,
    observed_clear_epoch: u64,
    loaded: Vec<(String, ReadKey, ReadSpanRecord)>,
    hits: ReadRanges,
    peek: bool,
    saved_bytes: usize,
    telemetry: Option<ExploreTelemetry>,
}

struct ExploreTelemetry {
    worktree_id: String,
    budget: Option<explore_budget::BudgetReport>,
    redacted_paths: usize,
}

type KeyedAsyncLocks = Mutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>>;

fn weak_async_lock(
    map: &KeyedAsyncLocks,
    key: &str,
    prune_cap: usize,
) -> Arc<tokio::sync::Mutex<()>> {
    let mut g = map.lock();
    if let Some(existing) = g.get(key).and_then(Weak::upgrade) {
        return existing;
    }
    if g.len() > prune_cap {
        g.retain(|_, w| w.strong_count() > 0);
    }
    let m = Arc::new(tokio::sync::Mutex::new(()));
    g.insert(key.to_string(), Arc::downgrade(&m));
    m
}

const MAX_SPAN_CACHE_ENTRIES: usize = 256;
const MAX_SPAN_CACHE_BYTES: usize = 4 * 1024 * 1024;
const MAX_DOC_CACHE_ENTRIES: usize = 128;
const MAX_DOC_CACHE_BYTES: usize = 16 * 1024 * 1024;

pub(super) struct CachedDocCore {
    pub text: String,
    pub hash: String,
    pub line_offsets: Vec<usize>,
    pub cr_count: usize,
    pub outline: OnceLock<FileOutline>,
}

struct DocCacheEntry {
    core: Arc<CachedDocCore>,
    approx_bytes: usize,
    last_access_seq: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct ExploreFileStamp {
    len: u64,
    modified_ns: u128,
    created_ns: Option<u128>,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    ctime_sec: i64,
    #[cfg(unix)]
    ctime_nsec: i64,
}

pub(super) fn explore_file_stamp(meta: &fs::Metadata) -> Option<ExploreFileStamp> {
    let modified_ns = meta
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_nanos();
    let created_ns = meta
        .created()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|duration| duration.as_nanos());
    Some(ExploreFileStamp {
        len: meta.len(),
        modified_ns,
        created_ns,
        #[cfg(unix)]
        ino: {
            use std::os::unix::fs::MetadataExt;
            meta.ino()
        },
        #[cfg(unix)]
        ctime_sec: {
            use std::os::unix::fs::MetadataExt;
            meta.ctime()
        },
        #[cfg(unix)]
        ctime_nsec: {
            use std::os::unix::fs::MetadataExt;
            meta.ctime_nsec()
        },
    })
}

#[derive(Default)]
pub(super) struct DocDecodeCache {
    access_seq: u64,
    digest_bytes: usize,
    stamp_bytes: usize,
    entries: HashMap<(PathBuf, [u8; 32]), DocCacheEntry>,
    stamp_entries: HashMap<(PathBuf, ExploreFileStamp), DocCacheEntry>,
}

impl DocDecodeCache {
    fn estimate_core_bytes(path: &Path, core: &CachedDocCore) -> usize {
        path.as_os_str()
            .len()
            .saturating_add(96)
            .saturating_add(core.text.len())
            .saturating_add(core.hash.len())
            .saturating_add(
                core.line_offsets
                    .len()
                    .saturating_mul(std::mem::size_of::<usize>()),
            )
    }

    pub(super) fn get(&mut self, canon: &Path, digest: [u8; 32]) -> Option<Arc<CachedDocCore>> {
        self.access_seq = self.access_seq.wrapping_add(1);
        let seq = self.access_seq;
        let key = (canon.to_path_buf(), digest);
        let entry = self.entries.get_mut(&key)?;
        entry.last_access_seq = seq;
        Some(Arc::clone(&entry.core))
    }

    pub(super) fn get_by_stamp(
        &mut self,
        canon: &Path,
        stamp: ExploreFileStamp,
    ) -> Option<Arc<CachedDocCore>> {
        self.access_seq = self.access_seq.wrapping_add(1);
        let seq = self.access_seq;
        let key = (canon.to_path_buf(), stamp);
        let entry = self.stamp_entries.get_mut(&key)?;
        entry.last_access_seq = seq;
        Some(Arc::clone(&entry.core))
    }

    pub(super) fn insert(&mut self, canon: PathBuf, digest: [u8; 32], core: Arc<CachedDocCore>) {
        let approx_bytes = Self::estimate_core_bytes(&canon, &core);
        if approx_bytes > MAX_DOC_CACHE_BYTES / 2 {
            return;
        }
        self.access_seq = self.access_seq.wrapping_add(1);
        let seq = self.access_seq;
        let key = (canon, digest);
        if let Some(prev) = self.entries.remove(&key) {
            self.digest_bytes = self.digest_bytes.saturating_sub(prev.approx_bytes);
        }
        while !self.entries.is_empty()
            && (self.entries.len() >= MAX_DOC_CACHE_ENTRIES
                || self.digest_bytes.saturating_add(approx_bytes) > MAX_DOC_CACHE_BYTES)
        {
            let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, v)| v.last_access_seq)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            if let Some(removed) = self.entries.remove(&oldest_key) {
                self.digest_bytes = self.digest_bytes.saturating_sub(removed.approx_bytes);
            }
        }
        self.digest_bytes = self.digest_bytes.saturating_add(approx_bytes);
        self.entries.insert(
            key,
            DocCacheEntry {
                core,
                approx_bytes,
                last_access_seq: seq,
            },
        );
    }

    pub(super) fn insert_stamp(
        &mut self,
        canon: PathBuf,
        stamp: ExploreFileStamp,
        core: Arc<CachedDocCore>,
    ) {
        let approx_bytes = Self::estimate_core_bytes(&canon, &core);
        if approx_bytes > MAX_DOC_CACHE_BYTES / 2 {
            return;
        }
        self.access_seq = self.access_seq.wrapping_add(1);
        let seq = self.access_seq;
        let key = (canon, stamp);
        if let Some(prev) = self.stamp_entries.remove(&key) {
            self.stamp_bytes = self.stamp_bytes.saturating_sub(prev.approx_bytes);
        }
        while !self.stamp_entries.is_empty()
            && (self.stamp_entries.len() >= MAX_DOC_CACHE_ENTRIES
                || self.stamp_bytes.saturating_add(approx_bytes) > MAX_DOC_CACHE_BYTES)
        {
            let Some(oldest_key) = self
                .stamp_entries
                .iter()
                .min_by_key(|(_, v)| v.last_access_seq)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            if let Some(removed) = self.stamp_entries.remove(&oldest_key) {
                self.stamp_bytes = self.stamp_bytes.saturating_sub(removed.approx_bytes);
            }
        }
        self.stamp_bytes = self.stamp_bytes.saturating_add(approx_bytes);
        self.stamp_entries.insert(
            key,
            DocCacheEntry {
                core,
                approx_bytes,
                last_access_seq: seq,
            },
        );
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExploreIoParseStats {
    pub files_read: u64,
    pub bytes_read: u64,
    pub files_decoded: u64,
    pub tree_parses: u64,
    pub span_cache_hits: u64,
    pub span_cache_entries: usize,
    pub span_cache_bytes: usize,
    pub doc_cache_entries: usize,
    pub doc_cache_bytes: usize,
    pub stamp_cache_entries: usize,
    pub stamp_cache_bytes: usize,
}

struct SpanCacheEntry {
    spans: Arc<Vec<olem_graph::outline::SymbolSpan>>,
    approx_bytes: usize,
    last_access_seq: u64,
}

#[derive(Default)]
pub(super) struct SpanParseCache {
    access_seq: u64,
    total_bytes: usize,
    entries: HashMap<(String, GrammarId), SpanCacheEntry>,
}

impl SpanParseCache {
    fn estimate_spans_bytes(hash: &str, spans: &[olem_graph::outline::SymbolSpan]) -> usize {
        let strings: usize = spans
            .iter()
            .map(|s| s.name.len() + s.qualified_name.len() + s.kind.len() + s.signature.len())
            .sum();
        hash.len()
            .saturating_add(32)
            .saturating_add(
                spans
                    .len()
                    .saturating_mul(std::mem::size_of::<olem_graph::outline::SymbolSpan>()),
            )
            .saturating_add(strings)
    }

    pub(super) fn get(
        &mut self,
        hash: &str,
        grammar: GrammarId,
    ) -> Option<Arc<Vec<olem_graph::outline::SymbolSpan>>> {
        self.access_seq = self.access_seq.wrapping_add(1);
        let seq = self.access_seq;
        let key = (hash.to_string(), grammar);
        let entry = self.entries.get_mut(&key)?;
        entry.last_access_seq = seq;
        Some(Arc::clone(&entry.spans))
    }

    pub(super) fn insert(
        &mut self,
        hash: String,
        grammar: GrammarId,
        spans: Arc<Vec<olem_graph::outline::SymbolSpan>>,
    ) {
        let approx_bytes = Self::estimate_spans_bytes(&hash, &spans);
        if approx_bytes > MAX_SPAN_CACHE_BYTES / 2 {
            return;
        }
        self.access_seq = self.access_seq.wrapping_add(1);
        let seq = self.access_seq;
        let key = (hash, grammar);
        if let Some(prev) = self.entries.remove(&key) {
            self.total_bytes = self.total_bytes.saturating_sub(prev.approx_bytes);
        }
        while !self.entries.is_empty()
            && (self.entries.len() >= MAX_SPAN_CACHE_ENTRIES
                || self.total_bytes.saturating_add(approx_bytes) > MAX_SPAN_CACHE_BYTES)
        {
            let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, v)| v.last_access_seq)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            if let Some(removed) = self.entries.remove(&oldest_key) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.approx_bytes);
            }
        }
        self.total_bytes = self.total_bytes.saturating_add(approx_bytes);
        self.entries.insert(
            key,
            SpanCacheEntry {
                spans,
                approx_bytes,
                last_access_seq: seq,
            },
        );
    }
}

#[derive(Default)]
pub(super) struct ExploreRuntimeMetrics {
    pub(super) files_read: AtomicU64,
    pub(super) bytes_read: AtomicU64,
    pub(super) files_decoded: AtomicU64,
    pub(super) tree_parses: AtomicU64,
    pub(super) span_cache_hits: AtomicU64,
    pub(super) span_cache: Mutex<SpanParseCache>,
    pub(super) doc_cache: Mutex<DocDecodeCache>,
}

fn explore_compute_concurrency() -> usize {
    std::thread::available_parallelism()
        .map_or(4, |n| n.get())
        .clamp(4, 16)
}

#[derive(Clone)]
pub struct OlemEngine {
    pub repo: RepoIdentity,
    pub store: StoreHandle,
    runtime_instance_id: Arc<str>,
    read_dedup: Arc<Mutex<SessionReadRegistry>>,
    total_dedup_saved_bytes: Arc<AtomicUsize>,
    session_read_locks: Arc<KeyedAsyncLocks>,
    explore_compute_permits: Arc<tokio::sync::Semaphore>,
    tx_mutex: Arc<tokio::sync::Mutex<()>>,
    op_locks: Arc<KeyedAsyncLocks>,
    recent_ops: Arc<Mutex<OpRegistry>>,
    semantic_mem_cache: Arc<Mutex<impact_verify::SemanticMemoryCache>>,
    impact_csr_cache: Arc<Mutex<Option<(u64, Arc<CsrSemanticGraph>)>>>,
    semantic_warm_inflight: Arc<Mutex<HashSet<PathBuf>>>,
    active_explore_scans: Arc<AtomicUsize>,
    cancelled_explore_scans: Arc<AtomicU64>,
    l0_rebuild_count: Arc<AtomicU64>,
    explore_metrics: Arc<ExploreRuntimeMetrics>,
    legacy_db_migrated: Arc<AtomicBool>,
    shutdown_flag: Arc<AtomicBool>,
}

impl OlemEngine {
    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        Self::open_for_repo(discover_repo(root.as_ref()))
    }

    pub fn open_for_repo(mut repo: RepoIdentity) -> Result<Self> {
        let _ = repo.ensure_olem_data_dir_in_place();
        let db_path = repo.db_path();
        Self::init_with_repo(repo, db_path)
    }

    pub fn open_with_db(root: impl AsRef<Path>, db_path: impl AsRef<Path>) -> Result<Self> {
        Self::init_with_repo(discover_repo(root.as_ref()), db_path.as_ref().to_path_buf())
    }

    fn init_with_repo(repo: RepoIdentity, db_path: PathBuf) -> Result<Self> {
        let legacy_db_opt = repo.existing_legacy_in_tree_db_path().filter(|leg| {
            olem_proto::normalize_canon_path(leg) != olem_proto::normalize_canon_path(&db_path)
        });
        let (store, legacy_db_migrated) = if let Some(ref legacy_db) = legacy_db_opt {
            let legacy_lock_path = repo.worktree_root.join(".olem-data/olem/tx.lock");
            if !TxLock::is_held(&legacy_lock_path).unwrap_or(true)
                && let Ok(_new_lock) =
                    TxLock::acquire(repo.tx_lock_path(), Duration::from_millis(50))
                && let Ok(_leg_lock) = TxLock::acquire(&legacy_lock_path, Duration::from_millis(50))
            {
                let store = StoreHandle::open_with_legacy_op_db(
                    &db_path,
                    Some((legacy_db.as_path(), true)),
                )?;
                (store, true)
            } else {
                (StoreHandle::open(&db_path)?, false)
            }
        } else {
            (StoreHandle::open(&db_path)?, true)
        };
        let runtime_instance_id: Arc<str> = Arc::from(next_op_id());
        register_live_engine_instance(&runtime_instance_id);
        let engine = Self {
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
            impact_csr_cache: Arc::new(Mutex::new(None)),
            semantic_warm_inflight: Arc::new(Mutex::new(HashSet::new())),
            active_explore_scans: Arc::new(AtomicUsize::new(0)),
            cancelled_explore_scans: Arc::new(AtomicU64::new(0)),
            l0_rebuild_count: Arc::new(AtomicU64::new(0)),
            explore_metrics: Arc::new(ExploreRuntimeMetrics::default()),
            legacy_db_migrated: Arc::new(AtomicBool::new(legacy_db_migrated)),
            shutdown_flag: Arc::new(AtomicBool::new(false)),
        };
        engine.try_recover_legacy_in_tree_journals_on_open();
        engine.reconcile_startup_orphans();
        Ok(engine)
    }

    pub(super) async fn ensure_legacy_sqlite_ops_migrated(&self, locks_already_held: bool) {
        if self.legacy_db_migrated.load(Ordering::Acquire) {
            return;
        }
        let Some(legacy_db) = self.repo.existing_legacy_in_tree_db_path().filter(|leg| {
            olem_proto::normalize_canon_path(leg)
                != olem_proto::normalize_canon_path(self.store.db_path())
        }) else {
            self.legacy_db_migrated.store(true, Ordering::Release);
            return;
        };
        if locks_already_held {
            if self.store.import_legacy_op_kv(legacy_db, true).await.is_ok() {
                self.legacy_db_migrated.store(true, Ordering::Release);
            }
            return;
        }
        let legacy_lock_path = self.repo.worktree_root.join(".olem-data/olem/tx.lock");
        if TxLock::is_held(&legacy_lock_path).unwrap_or(true) {
            let _ = self.store.import_legacy_op_kv(legacy_db, false).await;
            return;
        }
        let locked = TxLock::acquire(self.repo.tx_lock_path(), Duration::from_millis(25))
            .ok()
            .zip(TxLock::acquire(&legacy_lock_path, Duration::from_millis(25)).ok());
        let mark = locked.is_some();
        if self.store.import_legacy_op_kv(legacy_db, mark).await.is_ok() && mark {
            self.legacy_db_migrated.store(true, Ordering::Release);
        }
        drop(locked);
    }

    fn try_recover_legacy_in_tree_journals_on_open(&self) {
        let Some((legacy_lock_path, legacy_tx_dir)) = self.repo.existing_legacy_in_tree_tx_paths()
        else {
            return;
        };
        // Never touch an in-flight legacy v0.1.10 transaction while another process holds its lock.
        if TxLock::is_held(&legacy_lock_path).unwrap_or(true) {
            return;
        }
        let Ok(_new_lock) = TxLock::acquire(self.repo.tx_lock_path(), Duration::from_millis(50))
        else {
            return;
        };
        let Ok(_legacy_lock) = TxLock::acquire(&legacy_lock_path, Duration::from_millis(50)) else {
            return;
        };
        match recover_pending_journals(&legacy_tx_dir) {
            Ok(notes) => {
                for note in notes {
                    olem_proto::log_daemon_event("warn", "apply_recovery", &note);
                }
            }
            Err(err) => {
                olem_proto::log_daemon_event(
                    "warn",
                    "legacy_apply_recovery_deferred",
                    &format!("path={} error={err:#}", legacy_tx_dir.display()),
                );
            }
        }
    }

    fn reconcile_startup_orphans(&self) {
        let Ok(_lock) = TxLock::acquire(self.repo.tx_lock_path(), Duration::from_millis(15)) else {
            return;
        };
        // This only warms the in-memory cache. Recovery and operation lookups report disk errors.
        let mut records = list_tx_committed_records(&self.repo.tx_dir()).unwrap_or_default();
        if let Some((legacy_lock_path, legacy_tx_dir)) =
            self.repo.existing_legacy_in_tree_tx_paths()
            && let Ok(_leg_lock) = TxLock::acquire(legacy_lock_path, Duration::from_millis(15))
            && let Ok(leg_records) = list_tx_committed_records(&legacy_tx_dir)
        {
            records.extend(leg_records);
        }
        let mut g = self.recent_ops.lock();
        for (_, mut rec) in records {
            if self.reconcile_orphaned_op_record(&mut rec) {
                g.upsert(rec);
            }
        }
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
        weak_async_lock(&self.op_locks, op_id, MAX_RECENT_OPS * 2)
    }

    pub(super) fn session_read_lock_for(&self, session_key: &str) -> Arc<tokio::sync::Mutex<()>> {
        weak_async_lock(
            &self.session_read_locks,
            session_key,
            MAX_ACTIVE_DEDUP_SESSIONS * 2,
        )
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

    pub fn explore_io_parse_stats(&self) -> ExploreIoParseStats {
        let (span_cache_entries, span_cache_bytes) = {
            let guard = self.explore_metrics.span_cache.lock();
            (guard.entries.len(), guard.total_bytes)
        };
        let (doc_cache_entries, doc_cache_bytes, stamp_cache_entries, stamp_cache_bytes) = {
            let guard = self.explore_metrics.doc_cache.lock();
            (
                guard.entries.len(),
                guard.digest_bytes,
                guard.stamp_entries.len(),
                guard.stamp_bytes,
            )
        };
        ExploreIoParseStats {
            files_read: self.explore_metrics.files_read.load(Ordering::Relaxed),
            bytes_read: self.explore_metrics.bytes_read.load(Ordering::Relaxed),
            files_decoded: self.explore_metrics.files_decoded.load(Ordering::Relaxed),
            tree_parses: self.explore_metrics.tree_parses.load(Ordering::Relaxed),
            span_cache_hits: self.explore_metrics.span_cache_hits.load(Ordering::Relaxed),
            span_cache_entries,
            span_cache_bytes,
            doc_cache_entries,
            doc_cache_bytes,
            stamp_cache_entries,
            stamp_cache_bytes,
        }
    }

    pub async fn recover_journals_locked(&self) -> Result<Vec<String>> {
        let _guard = self.tx_mutex.lock().await;
        let (lock_path, tx_dir) = (self.repo.tx_lock_path(), self.repo.tx_dir());
        let legacy_olem_dir = self.repo.existing_legacy_in_tree_olem_data_dir();
        let legacy_tx_flush = legacy_olem_dir
            .as_ref()
            .map(|d| d.join("tx"))
            .filter(|d| d.is_dir());
        let has_legacy_olem = legacy_olem_dir.is_some();
        let tx_dir_flush = tx_dir.clone();
        let (notes, os_tx_lock, legacy_os_tx_lock) =
            tokio::task::spawn_blocking(move || -> Result<_> {
                let tx_lock = TxLock::acquire(&lock_path, TX_LOCK_TIMEOUT)?;
                let mut notes = Vec::new();
                let mut leg_lock_opt = None;
                if let Some(leg_olem) = legacy_olem_dir {
                    let leg_lock = TxLock::acquire(leg_olem.join("tx.lock"), TX_LOCK_TIMEOUT)?;
                    let leg_tx_dir = leg_olem.join("tx");
                    if leg_tx_dir.is_dir() {
                        notes.extend(recover_pending_journals(&leg_tx_dir)?);
                    }
                    leg_lock_opt = Some(leg_lock);
                }
                notes.extend(recover_pending_journals(&tx_dir)?);
                Ok((notes, tx_lock, leg_lock_opt))
            })
            .await??;

        if has_legacy_olem {
            self.ensure_legacy_sqlite_ops_migrated(true).await;
        }
        if let Some(ref legacy_dir) = legacy_tx_flush {
            self.flush_committed_records(legacy_dir).await?;
        }
        self.flush_committed_records(&tx_dir_flush).await?;
        drop(legacy_os_tx_lock);
        drop(os_tx_lock);
        Ok(notes)
    }

    pub fn validate_worktree_root(&self, candidate: &Path) -> Result<PathBuf> {
        let canon = olem_proto::try_normalize_canon_path(candidate).map_err(|_| {
            anyhow::anyhow!(
                "worktree_root '{}' does not exist or cannot be resolved",
                candidate.display()
            )
        })?;
        if self.repo.is_git_repo {
            let target = discover_repo(&canon);
            let self_common = olem_proto::normalize_canon_path(&self.repo.common_dir);
            let target_common = olem_proto::normalize_canon_path(&target.common_dir);
            anyhow::ensure!(
                target.is_git_repo && target_common == self_common,
                "worktree_root '{}' is outside repository '{}'",
                candidate.display(),
                self.repo.worktree_root.display()
            );
            Ok(target.worktree_root)
        } else {
            let self_root = olem_proto::normalize_canon_path(&self.repo.worktree_root);
            anyhow::ensure!(
                canon == self_root,
                "worktree_root '{}' does not match workspace '{}'",
                candidate.display(),
                self.repo.worktree_root.display()
            );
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
        sess.expire_reads(now);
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
        self.read_dedup.lock().sessions.remove(session_id);
    }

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
        let clear_one = |sess: &mut SessionReadState| sess.clear_reads(canon_wt.as_deref());
        let matches_wt = |sess: &SessionReadState| -> bool {
            canon_wt.as_ref().is_none_or(|cwt| {
                sess.worktree_root.as_deref() == Some(cwt.as_path())
                    || sess.entries.keys().any(|(p, _)| p.starts_with(cwt))
            })
        };
        let unique_pid_match =
            |shards: &[&Arc<SessionShard>], ppid: u32| -> Option<Arc<SessionShard>> {
                let mut found: Option<Arc<SessionShard>> = None;
                for shard in shards {
                    let sess = shard.state.lock();
                    if matches_wt(&sess)
                        && (sess.parent_pid == Some(ppid) || sess.client_pid == Some(ppid))
                    {
                        if found.is_some() {
                            return None;
                        }
                        found = Some(Arc::clone(shard));
                    }
                }
                found
            };

        if let Some(sid) = session_id {
            if let Some(shard) = self.session_shard_get(sid) {
                clear_one(&mut shard.state.lock());
                return;
            }
            let snapshot: Vec<(String, Arc<SessionShard>)> = self
                .read_dedup
                .lock()
                .sessions
                .iter()
                .map(|(k, v)| (k.clone(), Arc::clone(v)))
                .collect();
            for (_, shard) in &snapshot {
                let mut sess = shard.state.lock();
                if sess.host_session_alias.as_deref() == Some(sid) {
                    clear_one(&mut sess);
                    return;
                }
            }
            let refs: Vec<&Arc<SessionShard>> = snapshot.iter().map(|(_, s)| s).collect();
            if let Some(ppid) = caller_parent_pid
                && let Some(target) = unique_pid_match(&refs, ppid)
            {
                let mut sess = target.state.lock();
                sess.host_session_alias = Some(sid.to_string());
                clear_one(&mut sess);
                return;
            }
            let mut best_non_default: Option<(u64, Arc<SessionShard>)> = None;
            let mut best_any: Option<(u64, Arc<SessionShard>)> = None;
            for (k, shard) in &snapshot {
                let sess = shard.state.lock();
                if !matches_wt(&sess) || sess.host_session_alias.is_some() {
                    continue;
                }
                let seq = sess.created_seq.max(shard.created_seq);
                if k != DEFAULT_SESSION_ID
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

        let snapshot: Vec<Arc<SessionShard>> =
            self.read_dedup.lock().sessions.values().cloned().collect();
        let refs: Vec<&Arc<SessionShard>> = snapshot.iter().collect();
        if let Some(ppid) = caller_parent_pid
            && let Some(target) = unique_pid_match(&refs, ppid)
        {
            clear_one(&mut target.state.lock());
            return;
        }
        for shard in snapshot {
            clear_one(&mut shard.state.lock());
        }
    }

    pub fn total_dedup_saved_bytes(&self) -> usize {
        self.total_dedup_saved_bytes.load(Ordering::Relaxed)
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
    let Some(parent) = path.parent() else { return };
    let _ = fs::create_dir_all(parent);
    let mut lines: Vec<String> = fs::read_to_string(&path)
        .ok()
        .map(|s| s.lines().map(str::to_string).collect())
        .unwrap_or_default();
    lines.push(line.replace('\n', " "));
    if lines.len() > MAX_LINES {
        lines.drain(0..lines.len() - MAX_LINES);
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

fn strip_copied_range_affixes(mut cur: &str) -> &str {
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
    let num = side.strip_prefix(['L', 'l']).unwrap_or(side);
    match num.parse::<usize>() {
        Ok(n) => Some(n),
        Err(_) if !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit()) => Some(usize::MAX),
        Err(_) => None,
    }
}

fn parse_line_range_token(token: &str) -> Option<(usize, usize)> {
    let normalized = strip_copied_range_affixes(token);
    if let Some((s, e)) = normalized.split_once('-') {
        if s.is_empty() && e.is_empty() {
            return None;
        }
        return Some((
            parse_range_side(s, &["s", "start"], 1)?,
            parse_range_side(e, &["e", "end", "$"], usize::MAX)?,
        ));
    }
    normalized
        .trim_start_matches(['L', 'l'])
        .parse::<usize>()
        .ok()
        .map(|n| (n, n))
}

fn strip_read_file_query_flags(spec: &str) -> (&str, bool, bool) {
    let Some((base, query)) = spec.rsplit_once('?') else {
        return (spec, false, false);
    };
    if base.is_empty() || query.is_empty() {
        return (spec, false, false);
    }
    let (mut fresh, mut full) = (false, false);
    for token in query.split('&') {
        match token {
            "fresh" => fresh = true,
            "full" => full = true,
            _ => return (spec, false, false),
        }
    }
    (base, fresh, full)
}

pub(crate) fn parse_read_file_spec(spec: &str) -> SliceRequest {
    let (spec_clean, fresh, full) = strip_read_file_query_flags(spec);
    if let Some((path, frag)) = spec_clean.rsplit_once('#')
        && !path.is_empty()
        && !frag.is_empty()
    {
        return match parse_line_range_token(frag) {
            Some((s, e)) => SliceRequest {
                path: path.into(),
                start_line: Some(s),
                end_line: Some(e),
                symbol: None,
                fresh,
                full,
                ..Default::default()
            },
            None => SliceRequest {
                path: path.into(),
                start_line: None,
                end_line: None,
                symbol: Some(frag.into()),
                fresh,
                full,
                ..Default::default()
            },
        };
    }
    if let Some((path, range)) = spec_clean.rsplit_once(':')
        && let Some((s, e)) = parse_line_range_token(range)
    {
        return SliceRequest {
            path: path.into(),
            start_line: Some(s),
            end_line: Some(e),
            symbol: None,
            fresh,
            full,
            ..Default::default()
        };
    }
    SliceRequest {
        path: spec_clean.into(),
        start_line: None,
        end_line: None,
        symbol: None,
        fresh,
        full,
        ..Default::default()
    }
}

fn git_head_commit(root: &Path) -> Option<String> {
    let mut cmd = Command::new("git");
    cmd.args(["rev-parse", "HEAD"]).current_dir(root);
    olem_proto::configure_no_window_std(&mut cmd, false);
    let out = cmd.output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
}

fn truncate_chars_engine(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn extract_redacted_error_signature(output: &str) -> String {
    let picked = output
        .lines()
        .map(str::trim)
        .find(|l| {
            !l.is_empty()
                && [
                    "panicked at",
                    "assertion",
                    "error[E",
                    "FAILED",
                    "Error:",
                    "mismatch",
                ]
                .iter()
                .any(|kw| l.contains(kw))
        })
        .or_else(|| output.lines().map(str::trim).find(|l| !l.is_empty()))
        .unwrap_or("verify_failed");
    truncate_chars_engine(&redact_secrets(picked).0, 80)
}

fn extract_failure_symbols(
    root: &Path,
    changed_files: &[String],
    output: &str,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for rel in changed_files {
        let abs = root.join(rel);
        if let Ok(bytes) = olem_proto::read_regular_file(&abs) {
            let outline = extract_outline(
                rel,
                GrammarId::from_path(&abs),
                &DecodedFile::decode_text(&bytes),
            );
            for sym in outline.symbols.into_iter().take(4) {
                if seen.insert((sym.name.clone(), rel.clone())) {
                    out.push((sym.name, rel.clone()));
                }
            }
        }
    }
    let fallback_file = changed_files
        .first()
        .cloned()
        .unwrap_or_else(|| "tests".to_string());
    for line in output.lines() {
        if let Some(rest) = line.trim().strip_prefix("test ")
            && let Some(name) = rest.strip_suffix(" ... FAILED")
        {
            let sym = name.trim().to_string();
            if !sym.is_empty() && seen.insert((sym.clone(), fallback_file.clone())) {
                out.push((sym, fallback_file.clone()));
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
