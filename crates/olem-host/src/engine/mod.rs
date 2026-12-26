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
    AllSemanticStamps, analyze_impact_shared_with_csr, build_l0_map, build_warpgrep_prompt,
    compute_worktree_l0_stamp, execute_explore_indexed_cancellable, extract_outline,
    index_cpp_worktree, index_external_scip_worktree, index_gdscript_worktree, index_go_worktree,
    index_java_worktree, index_php_worktree, index_python_worktree, index_rust_worktree,
    index_typescript_worktree, invalidate_walk_cache_for_root, parse_warpgrep_kept_indices,
    prune_matches_by_indices,
};
use olem_proto::Lock as Mutex;
use olem_proto::encoding::truncate_chars;
use olem_proto::{
    ApplyRequest, ApplyResponse, CodeModeRequest, CodeModeResponse, CsrSemanticGraph,
    DEFAULT_SLICE_INLINE_CAP_BYTES, DEFAULT_TOTAL_INLINE_CAP_BYTES, DecodedFile, EditStatus,
    ExploreQuery, ExploreRequest, ExploreResponse, ExploreResultItem, ExportedSymbolSig,
    FIREWALL_SPILL_THRESHOLD_BYTES, FileOutline, FileSliceResult, GrammarId, HistoricalFixHint,
    ImpactRequest, ImpactResponse, MAX_EXPLORE_OUTLINES, OlemMode, RepoIdentity, SearchMatch,
    SemanticIndexSnapshot, SliceRequest, TxLock, VerifyRequest, VerifyResponse, VerifyScope,
    VerifyStatus, WorktreeIndexStats, discover_repo, discover_repo_fast,
};
use olem_store::{KvMutateTryOutcome, KvWriteOutcome, OverlayFileEntry, StoreHandle};
use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const DEDUP_SLIDING_WINDOW_CALLS: u64 = 10;
pub(super) const DEFAULT_SESSION_ID: &str = "__default__";
const MAX_ACTIVE_DEDUP_SESSIONS: usize = 64;
const DEDUP_SESSION_TTL_SECS: u64 = 1800;
const TX_LOCK_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_RECENT_OPS: usize = 128;
const IDEMPOTENT_RETRY_WINDOW_SECS: u64 = 600;
const DEFAULT_AST_UNREFERENCED_CAP: usize = 64;

pub const APPLY_CANCEL_ARMED: u8 = 0;
pub const APPLY_CANCELLED: u8 = 1;
pub const APPLY_COMMIT_STARTED: u8 = 2;

fn is_terminal_verify_status(status: VerifyStatus) -> bool {
    matches!(
        status,
        VerifyStatus::Passed
            | VerifyStatus::Failed
            | VerifyStatus::UncoveredZeroTests
            | VerifyStatus::TaintedByConcurrentEdit
    )
}

pub fn verify_status_and_scope_reusable(
    status: VerifyStatus,
    report: Option<&VerifyResponse>,
    requested: VerifyScope,
) -> bool {
    is_terminal_verify_status(status)
        && report.is_some_and(|r| {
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

/// Only a replay can carry a previous report. Freshly committed edits always need a new run.
pub(crate) async fn verification_after_commit(
    root: &Path,
    scope: Option<VerifyScope>,
    mode: OlemMode,
    response: &ApplyResponse,
    hashes: BTreeMap<String, String>,
) -> Option<VerifyRequest> {
    let scope = scope.filter(|_| response.edit_status == EditStatus::Committed)?;
    let mut request = VerifyRequest {
        worktree_root: Some(root.to_owned()),
        scope,
        mode: Some(mode),
        changed_files: response.files.iter().map(|f| f.path.clone()).collect(),
        ..Default::default()
    };
    let report = response.verify_report.as_ref();
    if let Some(previous) = report
        && verify_status_and_scope_reusable(response.verify_status, report, scope)
    {
        let snapshot = previous.input_snapshot_id.clone();
        let paths: Vec<_> = hashes.keys().cloned().collect();
        let plan = request.clone();
        let root = root.to_owned();
        let check = tokio::task::spawn_blocking(move || -> Result<_> {
            let current = olem_verify::compute_input_snapshot_id(&root, &paths)?;
            let plan_id = (current == snapshot)
                .then(|| olem_verify::compute_verify_plan_id(&root, &root, &plan))
                .flatten();
            Ok((current, plan_id))
        })
        .await
        .context("verification reuse worker failed")
        .and_then(|result| result);
        match check {
            Ok((current, plan_id))
                if verify_satisfies_requested_scope(
                    response.verify_status,
                    report,
                    scope,
                    Some(&current),
                    plan_id.as_deref(),
                ) =>
            {
                return None;
            }
            Ok(_) => {}
            Err(err) => olem_proto::log_daemon_event(
                "warn",
                "verify_reuse_skipped",
                &format!(
                    "op_id={} stage=snapshot error={err:#}",
                    response.op_id.as_deref().unwrap_or("-")
                ),
            ),
        }
    }
    request.expected_post_apply_hashes = hashes;
    Some(request)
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
                || (k.starts_with("GO") && !k.starts_with("GOOGLE_"))
                || k.starts_with("CGO_")
                || k.starts_with("UV_")
                || k.starts_with("GRADLE_")
                || k.starts_with("MAVEN_")
                || k.starts_with("DOTNET_")
                || k.starts_with("CMAKE_")
                || matches!(
                    k.as_str(),
                    "RUSTFLAGS"
                        | "PATH"
                        | "NODE_ENV"
                        | "NODE_OPTIONS"
                        | "PYTEST_ADDOPTS"
                        | "PYTHONPATH"
                        | "VIRTUAL_ENV"
                        | "JAVA_HOME"
                        | "CC"
                        | "CXX"
                        | "CFLAGS"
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

pub(crate) fn merge_optional_errors(a: Option<String>, b: Option<String>) -> Option<String> {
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

// Acquire in commit order. A busy v0.1.10 process keeps exclusive access
// to the in-tree journal until it releases its own lock.
fn try_legacy_locks(repo: &RepoIdentity, timeout: Duration) -> Option<(TxLock, TxLock)> {
    let path = repo.legacy_in_tree_olem_data_dir()?.join("tx.lock");
    if TxLock::is_held(&path).unwrap_or(true) {
        return None;
    }
    let current = TxLock::acquire(repo.tx_lock_path(), timeout).ok()?;
    let legacy = TxLock::acquire(path, timeout).ok()?;
    Some((current, legacy))
}

fn legacy_database(repo: &RepoIdentity, db: &Path) -> Option<PathBuf> {
    repo.existing_legacy_in_tree_db_path().filter(|legacy| {
        olem_proto::normalize_canon_path(legacy) != olem_proto::normalize_canon_path(db)
    })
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
    let Ok((mut file, _)) = olem_proto::encoding::open_regular_file(path) else {
        return false;
    };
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

impl PersistedOpRecord {
    fn version(&self) -> (u64, u64) {
        (self.verify_attempt, self.state_seq)
    }

    fn newer_than(&self, current: &Self) -> bool {
        (self.version(), !self.in_progress, self.updated_at_secs)
            > (
                current.version(),
                !current.in_progress,
                current.updated_at_secs,
            )
    }

    fn preferred_over(&self, current: &Self) -> bool {
        self.newer_than(current)
            || (self.receipt_persisted
                && !current.receipt_persisted
                && self.version() == current.version())
    }

    fn into_status(mut self) -> (bool, ApplyResponse) {
        self.response.error =
            merge_optional_errors(self.response.error, self.pending_persist_warning);
        (self.in_progress, self.response)
    }
}

// Bounded to 128 receipts. Snapshot references, not verification output,
// before releasing the lock to check files or SQLite.
#[derive(Default)]
struct OpRegistry {
    records: VecDeque<Arc<PersistedOpRecord>>,
}

impl OpRegistry {
    fn get(&self, id: &str) -> Option<Arc<PersistedOpRecord>> {
        self.records.iter().rev().find(|r| r.op_id == id).cloned()
    }

    fn upsert(&mut self, rec: PersistedOpRecord) {
        if let Some(old) = self.records.iter_mut().rev().find(|r| r.op_id == rec.op_id) {
            if !old.preferred_over(&rec) {
                *old = Arc::new(rec);
            }
            return;
        }
        if self.records.len() == MAX_RECENT_OPS {
            self.records.pop_front();
        }
        self.records.push_back(Arc::new(rec));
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

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct ReadKey {
    path: PathBuf,
    hash: String,
    git_commit: Option<String>,
}
type ReadRanges = HashMap<ReadKey, Vec<(usize, usize)>>;
type ReadHistory = HashMap<ReadKey, Vec<ReadSpanRecord>>;

#[derive(Default)]
struct SessionReadState {
    context_epoch: u64,
    call_seq: u64,
    clear_epoch: u64,
    last_active_secs: u64,
    entries: ReadHistory,
    last_hits: ReadRanges,
}

impl SessionReadState {
    fn shared(now: u64) -> SessionShard {
        Arc::new(Mutex::new(Self {
            last_active_secs: now,
            ..Default::default()
        }))
    }

    fn clear_reads(&mut self, root: Option<&Path>) {
        self.clear_epoch = self.clear_epoch.wrapping_add(1);
        if let Some(root) = root {
            self.entries.retain(|key, _| !key.path.starts_with(root));
            self.last_hits.retain(|key, _| !key.path.starts_with(root));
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

type SessionShard = Arc<Mutex<SessionReadState>>;
type SessionReadRegistry = VecDeque<(String, SessionShard)>;

struct DeferredSource {
    document: Arc<explore::ExploreDocument>,
    estimated_content_bytes: usize,
}

struct SessionReadPlan {
    shard: SessionShard,
    observed_clear_epoch: u64,
    single_request: Option<(usize, usize, bool)>,
    repeated_fresh: bool,
    deferred_sources: HashMap<usize, DeferredSource>,
    unranged_whole_file_indices: HashSet<usize>,
}

/// Owned by a single response. No source files or session locks are retained while waiting for IPC.
pub(crate) struct PendingExploreCommit {
    slices: Option<PendingSliceCommit>,
    telemetry: Option<ExploreTelemetry>,
}

struct PendingSliceCommit {
    shard: SessionShard,
    observed_clear_epoch: u64,
    loaded: Vec<(String, ReadKey, ReadSpanRecord)>,
    hits: ReadRanges,
    peek: bool,
    saved_bytes: usize,
}

struct ExploreTelemetry {
    worktree_id: String,
    budget: Option<explore_budget::BudgetReport>,
    redacted_paths: usize,
    spill_reads: Vec<u64>,
}

pub(crate) type KeyedAsyncLocks<K = String> = HashMap<K, Weak<tokio::sync::Mutex<()>>>;

pub(crate) fn weak_async_lock<K: Eq + std::hash::Hash + ToOwned + ?Sized>(
    locks: &mut KeyedAsyncLocks<K::Owned>,
    key: &K,
    prune_cap: usize,
) -> Arc<tokio::sync::Mutex<()>>
where
    K::Owned: Eq + std::hash::Hash,
{
    if let Some(existing) = locks.get(key).and_then(Weak::upgrade) {
        return existing;
    }
    if locks.len() > prune_cap {
        locks.retain(|_, w| w.strong_count() > 0);
    }
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    locks.insert(key.to_owned(), Arc::downgrade(&lock));
    lock
}

const MAX_SPAN_CACHE_ENTRIES: usize = 256;
const MAX_SPAN_CACHE_BYTES: usize = 4 * 1024 * 1024;
const MAX_DOC_CACHE_ENTRIES: usize = 128;
const MAX_DOC_CACHE_BYTES: usize = 16 * 1024 * 1024;

// Git sources have no path or language. Keep outlines outside the blob cache
// so two files with identical bytes can have different grammars.
const MAX_GIT_SOURCE_BYTES: usize = 48 * 1024 * 1024;

pub(super) struct DecodedSource {
    pub text: String,
    pub hash: String,
    pub line_offsets: Vec<usize>,
    pub cr_count: usize,
}

pub(super) struct CachedDocCore {
    source: Arc<DecodedSource>,
    pub outline: OnceLock<FileOutline>,
}

impl CachedDocCore {
    fn new(source: Arc<DecodedSource>) -> Arc<Self> {
        Arc::new(Self {
            source,
            outline: OnceLock::new(),
        })
    }
}

impl std::ops::Deref for CachedDocCore {
    type Target = DecodedSource;
    fn deref(&self) -> &Self::Target {
        &self.source
    }
}

struct CacheEntry<V> {
    value: Arc<V>,
    bytes: usize,
    last_used: u64,
}

struct ByteLru<K, V> {
    entries: HashMap<K, CacheEntry<V>>,
    bytes: usize,
    clock: u64,
}

impl<K, V> Default for ByteLru<K, V> {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            bytes: 0,
            clock: 0,
        }
    }
}

impl<K: Eq + std::hash::Hash + Clone, V> ByteLru<K, V> {
    fn get_if(&mut self, key: &K, accept: impl FnOnce(&V) -> bool) -> Option<Arc<V>> {
        let entry = self.entries.get_mut(key)?;
        if !accept(&entry.value) {
            return None;
        }
        self.clock += 1;
        entry.last_used = self.clock;
        Some(Arc::clone(&entry.value))
    }

    fn remove(&mut self, key: &K) {
        if let Some(old) = self.entries.remove(key) {
            self.bytes -= old.bytes;
        }
    }

    fn insert(
        &mut self,
        key: K,
        value: Arc<V>,
        bytes: usize,
        max_entries: usize,
        budget: usize,
    ) -> bool {
        self.remove(&key);
        if bytes > budget {
            return false;
        }
        while self.entries.len() >= max_entries || self.bytes > budget - bytes {
            let (oldest, _) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .unwrap();
            self.remove(&oldest.clone());
        }
        self.clock += 1;
        self.bytes += bytes;
        self.entries.insert(
            key,
            CacheEntry {
                value,
                bytes,
                last_used: self.clock,
            },
        );
        true
    }
}

type DocDecodeCache<Version> = ByteLru<(PathBuf, Version), CachedDocCore>;

impl<Version: Eq + std::hash::Hash + Clone> DocDecodeCache<Version> {
    fn get_doc(&mut self, path: &Path, version: Version) -> Option<Arc<CachedDocCore>> {
        self.get_if(&(path.to_owned(), version), |_| true)
    }

    fn insert_doc(&mut self, path: &Path, version: Version, core: &Arc<CachedDocCore>) {
        let bytes = path.as_os_str().len()
            + 96
            + core.text.len()
            + core.hash.len()
            + std::mem::size_of_val(core.line_offsets.as_slice());
        if bytes <= MAX_DOC_CACHE_BYTES / 2 {
            self.insert(
                (path.to_owned(), version),
                Arc::clone(core),
                bytes,
                MAX_DOC_CACHE_ENTRIES,
                MAX_DOC_CACHE_BYTES,
            );
        }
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
    pub git_source_entries: usize,
    pub git_source_bytes: usize,
}

type SpanParseCache = ByteLru<(String, GrammarId), Vec<olem_graph::outline::SymbolSpan>>;

impl SpanParseCache {
    fn insert_spans(
        &mut self,
        hash: &str,
        grammar: GrammarId,
        spans: &Arc<Vec<olem_graph::outline::SymbolSpan>>,
    ) {
        let strings: usize = spans
            .iter()
            .map(|s| s.name.len() + s.qualified_name.len() + s.kind.len() + s.signature.len())
            .sum();
        let bytes = hash.len() + 32 + std::mem::size_of_val(spans.as_slice()) + strings;
        if bytes <= MAX_SPAN_CACHE_BYTES / 2 {
            self.insert(
                (hash.to_owned(), grammar),
                Arc::clone(spans),
                bytes,
                MAX_SPAN_CACHE_ENTRIES,
                MAX_SPAN_CACHE_BYTES,
            );
        }
    }
}

#[derive(Default)]
pub(super) struct ExploreRuntimeMetrics {
    cancelled_scans: AtomicU64,
    active_scans: AtomicUsize,
    pub(super) files_read: AtomicU64,
    pub(super) bytes_read: AtomicU64,
    pub(super) files_decoded: AtomicU64,
    pub(super) tree_parses: AtomicU64,
    pub(super) span_cache_hits: AtomicU64,
    span_cache: Mutex<SpanParseCache>,
    doc_cache: Mutex<DocDecodeCache<[u8; 32]>>,
    stamp_cache: Mutex<DocDecodeCache<olem_proto::file_meta::FileMetaIdentity>>,
    git_sources: Mutex<ByteLru<String, DecodedSource>>,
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
    session_read_locks: Arc<Mutex<KeyedAsyncLocks>>,
    explore_compute_permits: Arc<tokio::sync::Semaphore>,
    tx_mutex: Arc<tokio::sync::Mutex<()>>,
    op_locks: Arc<Mutex<KeyedAsyncLocks>>,
    recent_ops: Arc<Mutex<OpRegistry>>,
    semantic_mem_cache: Arc<Mutex<impact_verify::SemanticMemoryCache>>,
    impact_csr_cache: Arc<Mutex<Option<impact_verify::ImpactGraph>>>,
    semantic_warm_inflight: Arc<Mutex<HashSet<PathBuf>>>,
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
        let legacy = legacy_database(&repo, &db_path);
        let mut migrated = legacy.is_none();
        let store = if let Some(path) = legacy.as_deref()
            && let Some(_locks) = try_legacy_locks(&repo, Duration::from_millis(50))
        {
            match StoreHandle::open_with_legacy_op_db(&db_path, Some((path, true))) {
                Ok(store) => {
                    migrated = true;
                    store
                }
                Err(error) => {
                    // Reads may proceed. Operation lookup and edits must retry the import.
                    olem_proto::log_daemon_event(
                        "warn",
                        "legacy_db_op_migration_failed",
                        &format!("{error:#}"),
                    );
                    StoreHandle::open(&db_path)?
                }
            }
        } else {
            StoreHandle::open(&db_path)?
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
            l0_rebuild_count: Arc::new(AtomicU64::new(0)),
            explore_metrics: Arc::new(ExploreRuntimeMetrics::default()),
            legacy_db_migrated: Arc::new(AtomicBool::new(migrated)),
            shutdown_flag: Arc::new(AtomicBool::new(false)),
        };
        engine.try_recover_legacy_in_tree_journals_on_open();
        engine.reconcile_startup_orphans();
        Ok(engine)
    }

    async fn ensure_legacy_sqlite_ops_migrated(&self, locked: bool) -> Result<()> {
        if self.legacy_db_migrated.load(Ordering::Acquire) {
            return Ok(());
        }
        let Some(db) = legacy_database(&self.repo, self.store.db_path()) else {
            self.legacy_db_migrated.store(true, Ordering::Release);
            return Ok(());
        };
        let locks = if locked {
            None
        } else {
            try_legacy_locks(&self.repo, Duration::from_millis(25))
        };
        let complete = locked || locks.is_some();
        self.store
            .import_legacy_op_kv(db.clone(), complete)
            .await
            .map_err(|err| {
                anyhow::anyhow!(
                    "stage=legacy_receipts failed to import {}: {err:#}",
                    db.display()
                )
            })?;
        if complete {
            self.legacy_db_migrated.store(true, Ordering::Release);
        }
        Ok(())
    }

    fn try_recover_legacy_in_tree_journals_on_open(&self) {
        let Some((_, legacy_tx_dir)) = self.repo.existing_legacy_in_tree_tx_paths() else {
            return;
        };
        let Some(_locks) = try_legacy_locks(&self.repo, Duration::from_millis(50)) else {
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

    fn session_shard_get(&self, key: &str) -> Option<SessionShard> {
        self.read_dedup
            .lock()
            .iter()
            .find(|(id, _)| id == key)
            .map(|(_, shard)| Arc::clone(shard))
    }

    fn session_shard_get_or_create(&self, key: &str, now: u64) -> SessionShard {
        // At most 64 sessions. Queue order resolves ties between accesses in one second.
        let mut sessions = self.read_dedup.lock();
        let entry = if let Some(i) = sessions.iter().rposition(|(id, _)| id == key) {
            sessions.remove(i).unwrap()
        } else {
            sessions.retain(|(_, shard)| {
                shard
                    .try_lock()
                    .is_none_or(|s| now.saturating_sub(s.last_active_secs) < DEDUP_SESSION_TTL_SECS)
            });
            if sessions.len() == MAX_ACTIVE_DEDUP_SESSIONS {
                sessions.pop_front();
            }
            (key.to_owned(), SessionReadState::shared(now))
        };
        let shard = Arc::clone(&entry.1);
        sessions.push_back(entry);
        shard
    }

    pub(super) fn op_lock_for(&self, op_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        weak_async_lock(&mut self.op_locks.lock(), op_id, MAX_RECENT_OPS * 2)
    }

    pub(super) fn session_read_lock_for(&self, session_key: &str) -> Arc<tokio::sync::Mutex<()>> {
        weak_async_lock(
            &mut self.session_read_locks.lock(),
            session_key,
            MAX_ACTIVE_DEDUP_SESSIONS * 2,
        )
    }

    pub fn worktree_root(&self) -> &Path {
        &self.repo.worktree_root
    }

    pub fn active_explore_scans(&self) -> usize {
        self.explore_metrics.active_scans.load(Ordering::Relaxed)
    }

    pub fn explore_io_parse_stats(&self) -> ExploreIoParseStats {
        fn usage<K, V>(cache: &Mutex<ByteLru<K, V>>) -> (usize, usize) {
            let guard = cache.lock();
            (guard.entries.len(), guard.bytes)
        }
        let (span_cache_entries, span_cache_bytes) = usage(&self.explore_metrics.span_cache);
        let (doc_cache_entries, doc_cache_bytes) = usage(&self.explore_metrics.doc_cache);
        let (stamp_cache_entries, stamp_cache_bytes) = usage(&self.explore_metrics.stamp_cache);
        let (git_source_entries, git_source_bytes) = usage(&self.explore_metrics.git_sources);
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
            git_source_entries,
            git_source_bytes,
        }
    }

    pub fn validate_worktree_root(&self, candidate: &Path) -> Result<PathBuf> {
        let canon = olem_proto::try_normalize_canon_path(candidate).map_err(|err| {
            anyhow::anyhow!(
                "worktree_root '{}' does not exist or cannot be resolved: {err}",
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

    pub fn register_session_meta(&self, session_id: &str, _worktree_root: &Path) {
        let now = now_secs();
        let shard = self.session_shard_get_or_create(session_id, now);
        let mut sess = shard.lock();
        sess.expire_reads(now);
        sess.last_active_secs = now;
    }

    pub fn remove_session(&self, session_id: &str) {
        self.read_dedup.lock().retain(|(id, _)| id != session_id);
    }

    /// Explicit administrative reset, never used to resolve host hooks.
    pub fn clear_session_reads(&self, worktree_root: Option<&Path>) {
        for (_, shard) in self.read_dedup.lock().iter() {
            shard.lock().clear_reads(worktree_root);
        }
    }

    pub fn clear_session_reads_scoped(&self, session_id: &str, worktree_root: Option<&Path>) {
        if let Some(shard) = self.session_shard_get(session_id) {
            shard.lock().clear_reads(worktree_root);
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

fn git_head_commit(root: &Path) -> Option<String> {
    let out = olem_proto::git_readonly(root, &["rev-parse", "--verify", "HEAD"], None)?;
    Some(String::from_utf8(out).ok()?.trim().to_owned())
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
    truncate_chars(&redact_secrets(picked).0, 80, "…")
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
