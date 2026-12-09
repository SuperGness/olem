use anyhow::{Context, Result};
use olem_proto::{
    EdgeKind, EdgeSource, ExportedSymbolSig, HistoricalFixHint, SemanticDeltaUpdate, SemanticEdge,
    SemanticIndexSnapshot, SpillChunkView, SpillPage, symbol_tail_name,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use uuid::Uuid;

const SPILL_CHUNK_TARGET_BYTES: usize = 1200;
const RRF_K: f64 = 60.0;
const DEFAULT_BUSY_TIMEOUT_MS: u64 = 5000;
const WRITER_STEP_BUSY_TIMEOUT_MS: u64 = 15;
const WRITER_RETRY_BACKOFF_MS: u64 = 20;
const READ_POOL_SIZE: usize = 4;
const WRITER_QUEUE_MAX_BYTES: usize = 64 * 1024 * 1024;
const DEFAULT_MAX_UNREFERENCED_AST_BYTES: u64 = 128 * 1024 * 1024;
const VANISHED_WORKTREE_GRACE_MS: i64 = 604_800_000;
const WORKTREE_ROOT_KV_PREFIX: &str = "wt_root:";
const MAINTENANCE_INTERVAL_MS: i64 = 600_000;
const AST_MAINTENANCE_KEY: &str = "__olem:ast_maintenance:v1";
const RETENTION_MAINTENANCE_KEY: &str = "__olem:retention_maintenance:v1";

/// Returns the lowercase hexadecimal BLAKE3 digest of `bytes`.
pub fn blake3_hex(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

/// Outcome of a bounded-wait SQLite KV batch write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KvWriteOutcome {
    /// Transaction committed durably to the SQLite WAL.
    Written,
    /// Skipped quickly because another writer held the SQLite write lock past `busy_timeout_ms`.
    DeferredBusy,
}

/// Outcome of a single non-blocking `BEGIN IMMEDIATE` read-modify-write KV attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KvMutateTryOutcome {
    /// Transaction ran under the SQLite write lock (`Some(new_value)` if mutated, `None` if no-op).
    Committed(Option<String>),
    /// Deferred quickly because another writer held the SQLite write lock past the step timeout.
    DeferredBusy,
}

type KvMutateFn = Box<
    dyn FnOnce(Option<String>) -> Result<Option<(String, Vec<(String, String)>)>> + Send + 'static,
>;

struct KvMutateClosure(KvMutateFn);

impl std::fmt::Debug for KvMutateClosure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KvMutateClosure(..)")
    }
}

#[derive(Debug)]
enum KvMutateStep {
    Done(Option<String>),
    Busy(KvMutateClosure),
}

#[derive(Debug)]
enum StoreCmd {
    KvPut {
        key: String,
        value: String,
        reply: oneshot::Sender<Result<()>>,
    },
    KvPutBatch {
        items: Vec<(String, String)>,
        reply: oneshot::Sender<Result<()>>,
    },
    KvPutBatchTry {
        items: Vec<(String, String)>,
        busy_timeout_ms: u64,
        reply: oneshot::Sender<Result<KvWriteOutcome>>,
    },
    KvMutateImmediate {
        key: String,
        mutate: KvMutateClosure,
        reply: oneshot::Sender<Result<KvMutateStep>>,
    },
    KvGet {
        key: String,
        reply: oneshot::Sender<Result<Option<String>>>,
    },
    AstPut {
        blake3_hash: String,
        grammar_id: String,
        payload: Vec<u8>,
        reply: oneshot::Sender<Result<()>>,
    },
    AstGet {
        blake3_hash: String,
        grammar_id: String,
        reply: oneshot::Sender<Result<Option<Vec<u8>>>>,
    },
    AstGetBatch {
        keys: Vec<(String, String)>,
        reply: oneshot::Sender<Result<AstBlobMap>>,
    },
    AstExistsBatch {
        keys: Vec<(String, String)>,
        reply: oneshot::Sender<Result<HashSet<(String, String)>>>,
    },
    AstPutBatch {
        items: Vec<(String, String, Vec<u8>)>,
        reply: oneshot::Sender<Result<()>>,
    },
    AstMaintain {
        max_unreferenced_rows: usize,
        reply: oneshot::Sender<Result<AstCacheMaintenanceStats>>,
    },
    WorktreeOverlaySave {
        worktree_id: String,
        worktree_root: Option<String>,
        base_commit: Option<String>,
        entries: Vec<OverlayFileEntry>,
        reply: oneshot::Sender<Result<()>>,
    },
    WorktreeRootRegister {
        worktree_id: String,
        worktree_root: String,
        reply: oneshot::Sender<Result<()>>,
    },
    WorktreeOverlayLoad {
        worktree_id: String,
        reply: oneshot::Sender<Result<Option<WorktreeOverlayRecord>>>,
    },
    SpillPut {
        source: String,
        content: String,
        reply: oneshot::Sender<Result<SpillMetadata>>,
    },
    SpillPutPrechunked {
        source: String,
        content_hash: String,
        total_bytes: usize,
        chunks: Arc<[String]>,
        reply: oneshot::Sender<Result<SpillMetadata>>,
    },
    SpillEnsureIndexed {
        spill_id: String,
        reply: oneshot::Sender<Result<()>>,
    },
    SpillQuery {
        spill_id: String,
        query: Option<String>,
        offset: usize,
        limit: usize,
        reply: oneshot::Sender<Result<SpillPage>>,
    },
    SemanticSave {
        snapshot: Arc<SemanticIndexSnapshot>,
        reply: oneshot::Sender<Result<()>>,
    },
    SemanticApplyDelta {
        delta: SemanticDeltaUpdate,
        reply: oneshot::Sender<Result<Option<Vec<ExportedSymbolSig>>>>,
    },
    SemanticHeader {
        worktree_id: String,
        lang: String,
        reply: oneshot::Sender<Result<Option<(String, String, usize)>>>,
    },
    SemanticImpactSubgraph {
        worktree_id: String,
        lang: String,
        symbols: Vec<String>,
        paths: Vec<String>,
        extra_export_files: Vec<String>,
        reply: oneshot::Sender<Result<Option<SemanticIndexSnapshot>>>,
    },
    SemanticLoad {
        worktree_id: String,
        lang: String,
        config_hash: String,
        tree_stamp: String,
        reply: oneshot::Sender<Result<Option<SemanticIndexSnapshot>>>,
    },
    SemanticLoadLatestExports {
        worktree_id: String,
        lang: String,
        reply: oneshot::Sender<Result<Vec<ExportedSymbolSig>>>,
    },
    PendingFailureRecord {
        worktree_id: String,
        symbol: String,
        file_path: String,
        error_sig: String,
        reply: oneshot::Sender<Result<()>>,
    },
    PendingFailureResolve {
        worktree_id: String,
        fix_files: Vec<String>,
        verified_targets: Vec<String>,
        reply: oneshot::Sender<Result<Vec<HistoricalFixHint>>>,
    },
    FixCluesQuery {
        worktree_id: Option<String>,
        symbols: Vec<String>,
        files: Vec<String>,
        error_hint: Option<String>,
        limit: usize,
        reply: oneshot::Sender<Result<Vec<HistoricalFixHint>>>,
    },
    TelemetryRecord {
        worktree_id: String,
        tool: String,
        saved_read_bytes: u64,
        raw_bytes: u64,
        folded_bytes: u64,
        redaction_count: u64,
        detail: String,
        reply: oneshot::Sender<Result<()>>,
    },
    TelemetryLoad {
        worktree_id: Option<String>,
        limit: usize,
        reply: oneshot::Sender<Result<Vec<TelemetryEvent>>>,
    },
    LogWatermarkSave {
        watermark: LogWatermark,
        reply: oneshot::Sender<Result<()>>,
    },
    LogWatermarkLoad {
        source_path: String,
        reply: oneshot::Sender<Result<Option<LogWatermark>>>,
    },
    MaintainRetention {
        policy: RetentionPolicy,
        vacuum: bool,
        reply: oneshot::Sender<Result<StoreRetentionStats>>,
    },
    WalCheckpointTruncate {
        reply: oneshot::Sender<()>,
    },
    Shutdown {
        reply: oneshot::Sender<()>,
    },
}

struct QueuedStoreCmd {
    cmd: StoreCmd,
    _write_permit: Option<OwnedSemaphorePermit>,
}

pub const CURRENT_SCHEMA_VERSION: i32 = 4;
type AstBlobMap = HashMap<(String, String), Vec<u8>>;

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct RetentionPolicy {
    pub max_spill_age_ms: i64,
    pub max_spills: usize,
    pub max_spill_total_bytes: u64,
    pub max_telemetry_age_ms: i64,
    pub max_telemetry_rows: usize,
    pub max_op_receipt_age_ms: i64,
    pub max_op_receipts: usize,
    pub max_fix_clues: usize,
    pub max_unreferenced_ast_rows: usize,
    pub max_unreferenced_ast_bytes: u64,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        const DAY_MS: i64 = 86_400_000;
        Self {
            max_spill_age_ms: 7 * DAY_MS,
            max_spills: 200,
            max_spill_total_bytes: 64 * 1024 * 1024,
            max_telemetry_age_ms: 30 * DAY_MS,
            max_telemetry_rows: 10_000,
            max_op_receipt_age_ms: 7 * DAY_MS,
            max_op_receipts: 500,
            max_fix_clues: 1_000,
            max_unreferenced_ast_rows: 5_000,
            max_unreferenced_ast_bytes: DEFAULT_MAX_UNREFERENCED_AST_BYTES,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StoreRetentionStats {
    pub schema_version: i32,
    pub spills_deleted: usize,
    pub telemetry_deleted: usize,
    pub op_receipts_deleted: usize,
    pub fix_clues_deleted: usize,
    pub ast_blobs_evicted: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OverlayFileEntry {
    pub rel_path: String,
    pub blake3_hash: String,
    pub grammar_id: String,
    pub is_deleted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorktreeOverlayRecord {
    pub worktree_id: String,
    pub base_commit: Option<String>,
    pub entries: Vec<OverlayFileEntry>,
}

#[derive(Debug, Clone)]
pub struct SpillMetadata {
    pub spill_id: String,
    pub total_bytes: usize,
    pub total_chunks: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AstCacheMaintenanceStats {
    pub total_rows: usize,
    pub total_bytes: usize,
    pub evicted_rows: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryEvent {
    pub id: i64,
    pub ts_ms: i64,
    pub worktree_id: String,
    pub tool: String,
    pub saved_read_bytes: u64,
    pub raw_bytes: u64,
    pub folded_bytes: u64,
    pub redaction_count: u64,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogWatermark {
    pub source_path: String,
    pub byte_offset: u64,
    pub file_size: u64,
    pub mtime_ms: i64,
    pub state_json: String,
    pub updated_at: i64,
}

struct ReaderPool {
    db_path: PathBuf,
    slots: [std::sync::Mutex<Option<Connection>>; READ_POOL_SIZE],
    next_idx: std::sync::atomic::AtomicUsize,
    closed: std::sync::atomic::AtomicBool,
    permits: Arc<Semaphore>,
}

enum ReadAttempt<T, F> {
    Done(Result<T>),
    Fallback(F),
}

impl ReaderPool {
    fn new(db_path: PathBuf) -> Self {
        let is_in_memory = db_path == Path::new(":memory:");
        Self {
            db_path,
            slots: std::array::from_fn(|_| std::sync::Mutex::new(None)),
            next_idx: std::sync::atomic::AtomicUsize::new(0),
            closed: std::sync::atomic::AtomicBool::new(is_in_memory),
            permits: Arc::new(Semaphore::new(READ_POOL_SIZE)),
        }
    }

    fn close_all(&self) {
        self.closed
            .store(true, std::sync::atomic::Ordering::Release);
        self.permits.close();
        self.release_all();
    }

    fn release_all(&self) {
        for slot in &self.slots {
            let mut guard = slot.lock().unwrap_or_else(|p| p.into_inner());
            let _ = guard.take();
        }
    }
}

struct SpillIndexFlightGuard {
    inflight: Arc<std::sync::Mutex<HashMap<String, Arc<Notify>>>>,
    spill_id: String,
    notify: Arc<Notify>,
}

impl Drop for SpillIndexFlightGuard {
    fn drop(&mut self) {
        let mut map = self.inflight.lock().unwrap_or_else(|p| p.into_inner());
        if map
            .get(&self.spill_id)
            .is_some_and(|existing| Arc::ptr_eq(existing, &self.notify))
        {
            map.remove(&self.spill_id);
        }
        self.notify.notify_waiters();
    }
}

struct WriterBudgetCloseGuard(Arc<Semaphore>);

impl Drop for WriterBudgetCloseGuard {
    fn drop(&mut self) {
        self.0.close();
    }
}

fn estimate_semantic_snapshot_bytes(snapshot: &SemanticIndexSnapshot) -> usize {
    let edges: usize = snapshot
        .edges
        .iter()
        .map(|e| {
            e.from_file.len()
                + e.from_symbol.len()
                + e.to_file.len()
                + e.to_symbol.len()
                + e.detail.len()
                + 64
        })
        .sum();
    let exports: usize = snapshot
        .exports
        .iter()
        .map(|e| {
            e.file.len()
                + e.symbol.len()
                + e.kind.len()
                + e.signature.len()
                + e.sig_hash.len()
                + 64
        })
        .sum();
    snapshot.worktree_id.len()
        + snapshot.lang.len()
        + snapshot.config_hash.len()
        + snapshot.tree_stamp.len()
        + edges
        + exports
}

fn estimate_semantic_delta_bytes(delta: &SemanticDeltaUpdate) -> usize {
    let dirty: usize = delta.dirty_files.iter().map(String::len).sum();
    let removed: usize = delta.removed_files.iter().map(String::len).sum();
    let edges: usize = delta
        .edges
        .iter()
        .map(|e| {
            e.from_file.len()
                + e.from_symbol.len()
                + e.to_file.len()
                + e.to_symbol.len()
                + e.detail.len()
                + 64
        })
        .sum();
    let exports: usize = delta
        .exports
        .iter()
        .map(|e| {
            e.file.len()
                + e.symbol.len()
                + e.kind.len()
                + e.signature.len()
                + e.sig_hash.len()
                + 64
        })
        .sum();
    delta.worktree_id.len()
        + delta.lang.len()
        + delta.config_hash.len()
        + delta.prev_tree_stamp.len()
        + delta.tree_stamp.len()
        + dirty
        + removed
        + edges
        + exports
}

/// Async handle to the single-writer SQLite WAL actor + concurrent read-only WAL pool.
#[derive(Clone)]
pub struct StoreHandle {
    tx: mpsc::Sender<QueuedStoreCmd>,
    db_path: PathBuf,
    readers: std::sync::Arc<ReaderPool>,
    write_byte_budget: Arc<Semaphore>,
    write_byte_capacity: usize,
    spill_index_inflight: Arc<std::sync::Mutex<HashMap<String, Arc<Notify>>>>,
    spill_ensure_indexed_enqueued: Arc<AtomicUsize>,
}

impl StoreHandle {
    pub fn open(db_path: impl AsRef<Path>) -> Result<Self> {
        Self::open_with_write_budget(db_path, WRITER_QUEUE_MAX_BYTES)
    }

    fn open_with_write_budget(db_path: impl AsRef<Path>, write_byte_capacity: usize) -> Result<Self> {
        let db_path = db_path.as_ref().to_path_buf();
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create store dir {}", parent.display()))?;
        }

        // Open and initialize schema synchronously so open() fails fast on permissions/corruption.
        let conn = open_and_init_connection(&db_path)?;
        let (tx, mut rx) = mpsc::channel::<QueuedStoreCmd>(256);
        let write_byte_capacity = write_byte_capacity.max(1).min(u32::MAX as usize);
        let write_byte_budget = Arc::new(Semaphore::new(write_byte_capacity));
        let budget_close_guard = WriterBudgetCloseGuard(Arc::clone(&write_byte_budget));

        thread::Builder::new()
            .name("olem-store-writer".to_string())
            .spawn(move || {
                let _budget_close = budget_close_guard;
                let mut conn = conn;
                while let Some(queued) = rx.blocking_recv() {
                    let QueuedStoreCmd { cmd, _write_permit } = queued;
                    match cmd {
                        StoreCmd::KvPut { key, value, reply } => {
                            let _ = reply.send(db_kv_put(&conn, &key, &value));
                        }
                        StoreCmd::KvPutBatch { items, reply } => {
                            let _ = reply.send(db_kv_put_batch(&mut conn, &items));
                        }
                        StoreCmd::KvPutBatchTry {
                            items,
                            busy_timeout_ms,
                            reply,
                        } => {
                            let _ =
                                reply.send(db_kv_put_batch_try(&mut conn, &items, busy_timeout_ms));
                        }
                        StoreCmd::KvMutateImmediate { key, mutate, reply } => {
                            let _ = reply.send(db_kv_mutate_immediate(&mut conn, &key, mutate.0));
                        }
                        StoreCmd::KvGet { key, reply } => {
                            let _ = reply.send(db_kv_get(&conn, &key));
                        }
                        StoreCmd::AstPut {
                            blake3_hash,
                            grammar_id,
                            payload,
                            reply,
                        } => {
                            let _ =
                                reply.send(db_ast_put(&conn, &blake3_hash, &grammar_id, &payload));
                        }
                        StoreCmd::AstGet {
                            blake3_hash,
                            grammar_id,
                            reply,
                        } => {
                            let _ = reply.send(db_ast_get(&conn, &blake3_hash, &grammar_id));
                        }
                        StoreCmd::AstGetBatch { keys, reply } => {
                            let _ = reply.send(db_ast_get_batch(&conn, &keys));
                        }
                        StoreCmd::AstExistsBatch { keys, reply } => {
                            let _ = reply.send(db_ast_exists_batch(&conn, &keys));
                        }
                        StoreCmd::AstPutBatch { items, reply } => {
                            let _ = reply.send(db_ast_put_batch(&mut conn, &items));
                        }
                        StoreCmd::AstMaintain {
                            max_unreferenced_rows,
                            reply,
                        } => {
                            let _ = reply.send(db_ast_maintain(&mut conn, max_unreferenced_rows));
                        }
                        StoreCmd::WorktreeOverlaySave {
                            worktree_id,
                            worktree_root,
                            base_commit,
                            entries,
                            reply,
                        } => {
                            let _ = reply.send(db_overlay_save(
                                &mut conn,
                                &worktree_id,
                                worktree_root.as_deref(),
                                base_commit.as_deref(),
                                &entries,
                            ));
                        }
                        StoreCmd::WorktreeRootRegister {
                            worktree_id,
                            worktree_root,
                            reply,
                        } => {
                            let _ = reply.send(db_register_worktree_root(
                                &mut conn,
                                &worktree_id,
                                &worktree_root,
                            ));
                        }
                        StoreCmd::WorktreeOverlayLoad { worktree_id, reply } => {
                            let _ = reply.send(db_overlay_load(&conn, &worktree_id));
                        }
                        StoreCmd::SpillPut {
                            source,
                            content,
                            reply,
                        } => {
                            let _ = reply.send(db_spill_put(&mut conn, &source, &content));
                        }
                        StoreCmd::SpillPutPrechunked {
                            source,
                            content_hash,
                            total_bytes,
                            chunks,
                            reply,
                        } => {
                            let _ = reply.send(db_spill_put_prechunked(
                                &mut conn,
                                &source,
                                &content_hash,
                                total_bytes,
                                &chunks,
                            ));
                        }
                        StoreCmd::SpillEnsureIndexed { spill_id, reply } => {
                            let _ = reply.send(db_spill_ensure_indexed(&mut conn, &spill_id));
                        }
                        StoreCmd::SpillQuery {
                            spill_id,
                            query,
                            offset,
                            limit,
                            reply,
                        } => {
                            let _ = reply.send(db_spill_query(
                                &conn,
                                &spill_id,
                                query.as_deref(),
                                offset,
                                limit,
                            ));
                        }
                        StoreCmd::SemanticSave { snapshot, reply } => {
                            let big = snapshot.edges.len() + snapshot.exports.len() > 50_000;
                            let res = db_semantic_save(&mut conn, &snapshot);
                            drop(snapshot);
                            if big {
                                let _ = conn.execute_batch("PRAGMA shrink_memory;");
                                olem_proto::release_process_freed_memory();
                            }
                            let _ = reply.send(res);
                        }
                        StoreCmd::SemanticApplyDelta { delta, reply } => {
                            let _ = reply.send(db_semantic_apply_delta(&mut conn, &delta));
                        }
                        StoreCmd::SemanticHeader {
                            worktree_id,
                            lang,
                            reply,
                        } => {
                            let _ = reply.send(db_semantic_header(&conn, &worktree_id, &lang));
                        }
                        StoreCmd::SemanticImpactSubgraph {
                            worktree_id,
                            lang,
                            symbols,
                            paths,
                            extra_export_files,
                            reply,
                        } => {
                            let _ = reply.send(db_semantic_impact_subgraph(
                                &conn,
                                &worktree_id,
                                &lang,
                                &symbols,
                                &paths,
                                &extra_export_files,
                            ));
                        }
                        StoreCmd::SemanticLoad {
                            worktree_id,
                            lang,
                            config_hash,
                            tree_stamp,
                            reply,
                        } => {
                            let _ = reply.send(db_semantic_load(
                                &conn,
                                &worktree_id,
                                &lang,
                                &config_hash,
                                &tree_stamp,
                            ));
                        }
                        StoreCmd::SemanticLoadLatestExports {
                            worktree_id,
                            lang,
                            reply,
                        } => {
                            let _ = reply.send(db_semantic_load_latest_exports(
                                &conn,
                                &worktree_id,
                                &lang,
                            ));
                        }
                        StoreCmd::PendingFailureRecord {
                            worktree_id,
                            symbol,
                            file_path,
                            error_sig,
                            reply,
                        } => {
                            let _ = reply.send(db_pending_failure_record(
                                &conn,
                                &worktree_id,
                                &symbol,
                                &file_path,
                                &error_sig,
                            ));
                        }
                        StoreCmd::PendingFailureResolve {
                            worktree_id,
                            fix_files,
                            verified_targets,
                            reply,
                        } => {
                            let _ = reply.send(db_pending_failure_resolve(
                                &mut conn,
                                &worktree_id,
                                &fix_files,
                                &verified_targets,
                            ));
                        }
                        StoreCmd::FixCluesQuery {
                            worktree_id,
                            symbols,
                            files,
                            error_hint,
                            limit,
                            reply,
                        } => {
                            let _ = reply.send(db_fix_clues_query(
                                &conn,
                                worktree_id.as_deref(),
                                &symbols,
                                &files,
                                error_hint.as_deref(),
                                limit,
                            ));
                        }
                        StoreCmd::TelemetryRecord {
                            worktree_id,
                            tool,
                            saved_read_bytes,
                            raw_bytes,
                            folded_bytes,
                            redaction_count,
                            detail,
                            reply,
                        } => {
                            let _ = reply.send(db_telemetry_record(
                                &conn,
                                &worktree_id,
                                &tool,
                                saved_read_bytes,
                                raw_bytes,
                                folded_bytes,
                                redaction_count,
                                &detail,
                            ));
                        }
                        StoreCmd::TelemetryLoad {
                            worktree_id,
                            limit,
                            reply,
                        } => {
                            let _ =
                                reply.send(db_telemetry_load(&conn, worktree_id.as_deref(), limit));
                        }
                        StoreCmd::LogWatermarkSave { watermark, reply } => {
                            let _ = reply.send(db_log_watermark_save(&conn, &watermark));
                        }
                        StoreCmd::LogWatermarkLoad { source_path, reply } => {
                            let _ = reply.send(db_log_watermark_load(&conn, &source_path));
                        }
                        StoreCmd::MaintainRetention {
                            policy,
                            vacuum,
                            reply,
                        } => {
                            let _ = reply.send(db_maintain_retention(&mut conn, &policy, vacuum));
                        }
                        StoreCmd::WalCheckpointTruncate { reply } => {
                            let _ = conn.execute_batch(
                                "PRAGMA wal_checkpoint(TRUNCATE); PRAGMA shrink_memory;",
                            );
                            olem_proto::release_process_freed_memory();
                            let _ = reply.send(());
                        }
                        StoreCmd::Shutdown { reply } => {
                            let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
                            let _ = reply.send(());
                            break;
                        }
                    }
                    drop(_write_permit);
                }
            })
            .context("failed to spawn olem-store writer thread")?;

        let readers = std::sync::Arc::new(ReaderPool::new(db_path.clone()));
        Ok(Self {
            tx,
            db_path,
            readers,
            write_byte_budget,
            write_byte_capacity,
            spill_index_inflight: Arc::new(std::sync::Mutex::new(HashMap::new())),
            spill_ensure_indexed_enqueued: Arc::new(AtomicUsize::new(0)),
        })
    }

    async fn send_cmd(&self, cmd: StoreCmd) -> Result<()> {
        self.tx
            .send(QueuedStoreCmd {
                cmd,
                _write_permit: None,
            })
            .await
            .map_err(|_| anyhow::anyhow!("olem-store writer actor stopped"))
    }

    async fn send_write_cmd(&self, cmd: StoreCmd, payload_bytes: usize) -> Result<()> {
        let permits = payload_bytes.min(self.write_byte_capacity) as u32;
        let write_permit = if permits > 0 {
            Some(
                Arc::clone(&self.write_byte_budget)
                    .acquire_many_owned(permits)
                    .await
                    .map_err(|_| anyhow::anyhow!("olem-store writer actor stopped"))?,
            )
        } else {
            None
        };
        self.tx
            .send(QueuedStoreCmd {
                cmd,
                _write_permit: write_permit,
            })
            .await
            .map_err(|_| anyhow::anyhow!("olem-store writer actor stopped"))
    }

    async fn try_read_pool<T, F>(&self, op: F) -> ReadAttempt<T, F>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> Result<T> + Send + 'static,
    {
        if self
            .readers
            .closed
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return ReadAttempt::Fallback(op);
        }
        let pool = std::sync::Arc::clone(&self.readers);
        let Ok(permit) = Arc::clone(&pool.permits).acquire_owned().await else {
            return ReadAttempt::Fallback(op);
        };
        match tokio::task::spawn_blocking(move || -> ReadAttempt<T, F> {
            let _permit = permit;
            if pool.closed.load(std::sync::atomic::Ordering::Acquire) {
                return ReadAttempt::Fallback(op);
            }
            let start = pool
                .next_idx
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                % READ_POOL_SIZE;
            let mut chosen_guard = None;
            for offset in 0..READ_POOL_SIZE {
                let idx = (start + offset) % READ_POOL_SIZE;
                if let Ok(guard) = pool.slots[idx].try_lock() {
                    chosen_guard = Some(guard);
                    break;
                }
            }
            let mut guard = match chosen_guard {
                Some(g) => g,
                None => pool.slots[start]
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()),
            };
            if pool.closed.load(std::sync::atomic::Ordering::Acquire) {
                return ReadAttempt::Fallback(op);
            }
            if guard.is_none() {
                match open_readonly_connection(&pool.db_path) {
                    Ok(conn) => {
                        *guard = Some(conn);
                    }
                    Err(_) => {
                        return ReadAttempt::Fallback(op);
                    }
                }
            }
            let conn = guard.as_ref().expect("reader connection initialized");
            ReadAttempt::Done(op(conn))
        })
        .await
        {
            Ok(attempt) => attempt,
            Err(join_err) => ReadAttempt::Done(Err(anyhow::anyhow!(
                "olem-store reader task failed: {join_err}"
            ))),
        }
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub async fn maintain_retention(
        &self,
        policy: RetentionPolicy,
        vacuum: bool,
    ) -> Result<StoreRetentionStats> {
        let _reader_permits = if vacuum {
            let permits = Arc::clone(&self.readers.permits)
                .acquire_many_owned(READ_POOL_SIZE as u32)
                .await
                .ok();
            if permits.is_some() {
                let readers = std::sync::Arc::clone(&self.readers);
                let _ = tokio::task::spawn_blocking(move || readers.release_all()).await;
            }
            permits
        } else {
            None
        };
        let (reply, rx) = oneshot::channel();
        self.send_cmd(StoreCmd::MaintainRetention {
            policy,
            vacuum,
            reply,
        })
        .await?;
        rx.await
            .map_err(|_| anyhow::anyhow!("olem-store writer dropped reply"))?
    }

    pub async fn maintain_retention_default(&self) -> Result<StoreRetentionStats> {
        self.maintain_retention(RetentionPolicy::default(), false)
            .await
    }

    pub async fn kv_put(&self, key: impl Into<String>, value: impl Into<String>) -> Result<()> {
        let key = key.into();
        let value = value.into();
        let payload_bytes = key.len().saturating_add(value.len());
        let deadline =
            std::time::Instant::now() + std::time::Duration::from_millis(DEFAULT_BUSY_TIMEOUT_MS);
        loop {
            let (reply, rx) = oneshot::channel();
            self.send_write_cmd(
                StoreCmd::KvPut {
                    key: key.clone(),
                    value: value.clone(),
                    reply,
                },
                payload_bytes,
            )
            .await?;
            let res = rx
                .await
                .map_err(|_| anyhow::anyhow!("olem-store writer dropped reply"))?;
            match res {
                Ok(()) => return Ok(()),
                Err(err) if is_anyhow_sqlite_busy(&err) && std::time::Instant::now() < deadline => {
                    tokio::time::sleep(std::time::Duration::from_millis(WRITER_RETRY_BACKOFF_MS))
                        .await;
                }
                Err(err) => return Err(err),
            }
        }
    }

    pub async fn kv_put_batch(&self, items: Vec<(String, String)>) -> Result<()> {
        let payload_bytes: usize = items
            .iter()
            .map(|(k, v)| k.len().saturating_add(v.len()))
            .sum();
        let deadline =
            std::time::Instant::now() + std::time::Duration::from_millis(DEFAULT_BUSY_TIMEOUT_MS);
        loop {
            let (reply, rx) = oneshot::channel();
            self.send_write_cmd(
                StoreCmd::KvPutBatch {
                    items: items.clone(),
                    reply,
                },
                payload_bytes,
            )
            .await?;
            let res = rx
                .await
                .map_err(|_| anyhow::anyhow!("olem-store writer dropped reply"))?;
            match res {
                Ok(()) => return Ok(()),
                Err(err) if is_anyhow_sqlite_busy(&err) && std::time::Instant::now() < deadline => {
                    tokio::time::sleep(std::time::Duration::from_millis(WRITER_RETRY_BACKOFF_MS))
                        .await;
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Attempts an atomic `BEGIN IMMEDIATE` KV batch upsert with a temporary bounded `busy_timeout`,
    /// returning `Ok(KvWriteOutcome::DeferredBusy)` quickly when another process holds the SQLite
    /// write lock (restoring the short writer step busy timeout immediately afterward).
    pub async fn kv_put_batch_try(
        &self,
        items: Vec<(String, String)>,
        busy_timeout_ms: u64,
    ) -> Result<KvWriteOutcome> {
        let payload_bytes: usize = items
            .iter()
            .map(|(k, v)| k.len().saturating_add(v.len()))
            .sum();
        let (reply, rx) = oneshot::channel();
        self.send_write_cmd(
            StoreCmd::KvPutBatchTry {
                items,
                busy_timeout_ms,
                reply,
            },
            payload_bytes,
        )
        .await?;
        rx.await
            .map_err(|_| anyhow::anyhow!("olem-store writer dropped reply"))?
    }

    /// Runs a read-modify-write closure on `key` inside a SQLite `BEGIN IMMEDIATE` transaction
    /// so concurrent processes serialize on the WAL write lock before reading the current row.
    /// Contended `BEGIN IMMEDIATE` probes release `olem-store-writer` after `15 ms` and sleep
    /// outside the actor channel (`20 ms` backoff up to `5000 ms`) so concurrent WAL reads and
    /// fast try-writes never stall behind a blocked writer.
    pub async fn kv_mutate_immediate<F>(
        &self,
        key: impl Into<String>,
        mutate: F,
    ) -> Result<Option<String>>
    where
        F: FnOnce(Option<String>) -> Result<Option<(String, Vec<(String, String)>)>>
            + Send
            + 'static,
    {
        self.kv_mutate_immediate_bounded(
            key,
            std::time::Duration::from_millis(DEFAULT_BUSY_TIMEOUT_MS),
            mutate,
        )
        .await
    }

    pub async fn kv_mutate_immediate_bounded<F>(
        &self,
        key: impl Into<String>,
        max_wait: std::time::Duration,
        mutate: F,
    ) -> Result<Option<String>>
    where
        F: FnOnce(Option<String>) -> Result<Option<(String, Vec<(String, String)>)>>
            + Send
            + 'static,
    {
        let key = key.into();
        let deadline = std::time::Instant::now() + max_wait;
        let mut closure = KvMutateClosure(Box::new(mutate));
        loop {
            let (reply, rx) = oneshot::channel();
            let payload_bytes = key.len();
            self.send_write_cmd(
                StoreCmd::KvMutateImmediate {
                    key: key.clone(),
                    mutate: closure,
                    reply,
                },
                payload_bytes,
            )
            .await?;
            match rx
                .await
                .map_err(|_| anyhow::anyhow!("olem-store writer dropped reply"))??
            {
                KvMutateStep::Done(val) => return Ok(val),
                KvMutateStep::Busy(returned) => {
                    if std::time::Instant::now() >= deadline {
                        anyhow::bail!(
                            "database is locked after {}ms waiting for immediate KV transaction on '{key}'",
                            max_wait.as_millis()
                        );
                    }
                    closure = returned;
                    tokio::time::sleep(std::time::Duration::from_millis(WRITER_RETRY_BACKOFF_MS))
                        .await;
                }
            }
        }
    }

    /// Runs a single short-step (`<= 15 ms`) `BEGIN IMMEDIATE` read-modify-write attempt on `key`,
    /// returning `Ok(KvMutateTryOutcome::DeferredBusy)` immediately if another connection holds
    /// the SQLite write lock.
    pub async fn kv_mutate_immediate_try<F>(
        &self,
        key: impl Into<String>,
        mutate: F,
    ) -> Result<KvMutateTryOutcome>
    where
        F: FnOnce(Option<String>) -> Result<Option<(String, Vec<(String, String)>)>>
            + Send
            + 'static,
    {
        let key = key.into();
        let payload_bytes = key.len();
        let (reply, rx) = oneshot::channel();
        self.send_write_cmd(
            StoreCmd::KvMutateImmediate {
                key,
                mutate: KvMutateClosure(Box::new(mutate)),
                reply,
            },
            payload_bytes,
        )
        .await?;
        match rx
            .await
            .map_err(|_| anyhow::anyhow!("olem-store writer dropped reply"))??
        {
            KvMutateStep::Done(val) => Ok(KvMutateTryOutcome::Committed(val)),
            KvMutateStep::Busy(_) => Ok(KvMutateTryOutcome::DeferredBusy),
        }
    }

    pub async fn kv_get(&self, key: impl Into<String>) -> Result<Option<String>> {
        let key = key.into();
        let key_for_read = key.clone();
        match self
            .try_read_pool(move |conn| db_kv_get(conn, &key_for_read))
            .await
        {
            ReadAttempt::Done(res) => return res,
            ReadAttempt::Fallback(_) => {}
        }
        let (reply, rx) = oneshot::channel();
        self.send_cmd(StoreCmd::KvGet { key, reply }).await?;
        rx.await
            .map_err(|_| anyhow::anyhow!("olem-store writer dropped reply"))?
    }

    pub async fn ast_put(
        &self,
        blake3_hash: impl Into<String>,
        grammar_id: impl Into<String>,
        payload: Vec<u8>,
    ) -> Result<()> {
        let blake3_hash = blake3_hash.into();
        let grammar_id = grammar_id.into();
        let payload_bytes = blake3_hash
            .len()
            .saturating_add(grammar_id.len())
            .saturating_add(payload.len());
        let (reply, rx) = oneshot::channel();
        self.send_write_cmd(
            StoreCmd::AstPut {
                blake3_hash,
                grammar_id,
                payload,
                reply,
            },
            payload_bytes,
        )
        .await?;
        rx.await
            .map_err(|_| anyhow::anyhow!("olem-store writer dropped reply"))?
    }

    pub async fn ast_get(
        &self,
        blake3_hash: impl Into<String>,
        grammar_id: impl Into<String>,
    ) -> Result<Option<Vec<u8>>> {
        let blake3_hash = blake3_hash.into();
        let grammar_id = grammar_id.into();
        let h_read = blake3_hash.clone();
        let g_read = grammar_id.clone();
        match self
            .try_read_pool(move |conn| db_ast_get(conn, &h_read, &g_read))
            .await
        {
            ReadAttempt::Done(res) => return res,
            ReadAttempt::Fallback(_) => {}
        }
        let (reply, rx) = oneshot::channel();
        self.send_cmd(StoreCmd::AstGet {
            blake3_hash,
            grammar_id,
            reply,
        })
        .await?;
        rx.await
            .map_err(|_| anyhow::anyhow!("olem-store writer dropped reply"))?
    }

    pub async fn ast_get_batch(
        &self,
        keys: Vec<(String, String)>,
    ) -> Result<HashMap<(String, String), Vec<u8>>> {
        if keys.is_empty() {
            return Ok(HashMap::new());
        }
        let keys_read = keys.clone();
        match self
            .try_read_pool(move |conn| db_ast_get_batch(conn, &keys_read))
            .await
        {
            ReadAttempt::Done(res) => return res,
            ReadAttempt::Fallback(_) => {}
        }
        let (reply, rx) = oneshot::channel();
        self.send_cmd(StoreCmd::AstGetBatch { keys, reply }).await?;
        rx.await
            .map_err(|_| anyhow::anyhow!("olem-store writer dropped reply"))?
    }

    pub async fn ast_exists_batch(
        &self,
        keys: Vec<(String, String)>,
    ) -> Result<HashSet<(String, String)>> {
        if keys.is_empty() {
            return Ok(HashSet::new());
        }
        let keys_read = keys.clone();
        match self
            .try_read_pool(move |conn| db_ast_exists_batch(conn, &keys_read))
            .await
        {
            ReadAttempt::Done(res) => return res,
            ReadAttempt::Fallback(_) => {}
        }
        let (reply, rx) = oneshot::channel();
        self.send_cmd(StoreCmd::AstExistsBatch { keys, reply })
            .await?;
        rx.await
            .map_err(|_| anyhow::anyhow!("olem-store writer dropped reply"))?
    }

    pub async fn ast_put_batch(&self, items: Vec<(String, String, Vec<u8>)>) -> Result<()> {
        if items.is_empty() {
            return Ok(());
        }
        let payload_bytes: usize = items
            .iter()
            .map(|(h, g, p)| h.len().saturating_add(g.len()).saturating_add(p.len()))
            .sum();
        let (reply, rx) = oneshot::channel();
        self.send_write_cmd(StoreCmd::AstPutBatch { items, reply }, payload_bytes)
            .await?;
        rx.await
            .map_err(|_| anyhow::anyhow!("olem-store writer dropped reply"))?
    }

    /// Prunes unreferenced historical `ast_blobs` beyond `max_unreferenced_rows` (while preserving
    /// 100% of live blobs referenced by any worktree in `branch_snapshots`) and returns cache stats.
    pub async fn ast_maintain(
        &self,
        max_unreferenced_rows: usize,
    ) -> Result<AstCacheMaintenanceStats> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd(StoreCmd::AstMaintain {
            max_unreferenced_rows,
            reply,
        })
        .await?;
        rx.await
            .map_err(|_| anyhow::anyhow!("olem-store writer dropped reply"))?
    }

    pub async fn save_worktree_overlay(
        &self,
        worktree_id: impl Into<String>,
        base_commit: Option<String>,
        entries: Vec<OverlayFileEntry>,
    ) -> Result<()> {
        self.save_worktree_overlay_with_root(worktree_id, None, base_commit, entries)
            .await
    }

    pub async fn save_worktree_overlay_with_root(
        &self,
        worktree_id: impl Into<String>,
        worktree_root: Option<&Path>,
        base_commit: Option<String>,
        entries: Vec<OverlayFileEntry>,
    ) -> Result<()> {
        let worktree_id = worktree_id.into();
        let worktree_root = worktree_root.map(|p| p.to_string_lossy().into_owned());
        let payload_bytes = worktree_id
            .len()
            .saturating_add(worktree_root.as_deref().map_or(0, str::len))
            .saturating_add(base_commit.as_deref().map_or(0, str::len))
            .saturating_add(
                entries
                    .iter()
                    .map(|e| e.rel_path.len() + e.blake3_hash.len() + e.grammar_id.len() + 32)
                    .sum::<usize>(),
            );
        let (reply, rx) = oneshot::channel();
        self.send_write_cmd(
            StoreCmd::WorktreeOverlaySave {
                worktree_id,
                worktree_root,
                base_commit,
                entries,
                reply,
            },
            payload_bytes,
        )
        .await?;
        rx.await
            .map_err(|_| anyhow::anyhow!("olem-store writer dropped reply"))?
    }

    /// Associates a local `worktree_root` filesystem path with `worktree_id` so retention can
    /// safely prune vanished worktrees after the 7-day grace window.
    pub async fn register_worktree_root(
        &self,
        worktree_id: impl Into<String>,
        worktree_root: impl AsRef<Path>,
    ) -> Result<()> {
        let worktree_id = worktree_id.into();
        let worktree_root = worktree_root.as_ref().to_string_lossy().into_owned();
        let payload_bytes = worktree_id.len().saturating_add(worktree_root.len());
        let (reply, rx) = oneshot::channel();
        self.send_write_cmd(
            StoreCmd::WorktreeRootRegister {
                worktree_id,
                worktree_root,
                reply,
            },
            payload_bytes,
        )
        .await?;
        rx.await
            .map_err(|_| anyhow::anyhow!("olem-store writer dropped reply"))?
    }

    pub async fn load_worktree_overlay(
        &self,
        worktree_id: impl Into<String>,
    ) -> Result<Option<WorktreeOverlayRecord>> {
        let worktree_id = worktree_id.into();
        let wt_read = worktree_id.clone();
        match self
            .try_read_pool(move |conn| db_overlay_load(conn, &wt_read))
            .await
        {
            ReadAttempt::Done(res) => return res,
            ReadAttempt::Fallback(_) => {}
        }
        let (reply, rx) = oneshot::channel();
        self.send_cmd(StoreCmd::WorktreeOverlayLoad { worktree_id, reply })
            .await?;
        rx.await
            .map_err(|_| anyhow::anyhow!("olem-store writer dropped reply"))?
    }

    pub async fn spill_put(
        &self,
        source: impl Into<String>,
        redacted_content: impl Into<String>,
    ) -> Result<SpillMetadata> {
        let source = source.into();
        let content = redacted_content.into();
        let payload_bytes = source.len().saturating_add(content.len());
        let deadline =
            std::time::Instant::now() + std::time::Duration::from_millis(DEFAULT_BUSY_TIMEOUT_MS);
        loop {
            let (reply, rx) = oneshot::channel();
            self.send_write_cmd(
                StoreCmd::SpillPut {
                    source: source.clone(),
                    content: content.clone(),
                    reply,
                },
                payload_bytes,
            )
            .await?;
            let res = rx
                .await
                .map_err(|_| anyhow::anyhow!("olem-store writer dropped reply"))?;
            match res {
                Ok(meta) => return Ok(meta),
                Err(err) if is_anyhow_sqlite_busy(&err) && std::time::Instant::now() < deadline => {
                    tokio::time::sleep(std::time::Duration::from_millis(WRITER_RETRY_BACKOFF_MS))
                        .await;
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Stores a spill whose content has already been chunked with [`chunk_spill_text`] and hashed
    /// with [`blake3_hex`], avoiding redundant chunking in callers that also rank chunks in memory.
    pub async fn spill_put_prechunked(
        &self,
        source: impl Into<String>,
        content_hash: impl Into<String>,
        total_bytes: usize,
        chunks: Arc<[String]>,
    ) -> Result<SpillMetadata> {
        let source = source.into();
        let content_hash = content_hash.into();
        let payload_bytes = source
            .len()
            .saturating_add(content_hash.len())
            .saturating_add(total_bytes);
        let deadline =
            std::time::Instant::now() + std::time::Duration::from_millis(DEFAULT_BUSY_TIMEOUT_MS);
        loop {
            let (reply, rx) = oneshot::channel();
            self.send_write_cmd(
                StoreCmd::SpillPutPrechunked {
                    source: source.clone(),
                    content_hash: content_hash.clone(),
                    total_bytes,
                    chunks: Arc::clone(&chunks),
                    reply,
                },
                payload_bytes,
            )
            .await?;
            let res = rx
                .await
                .map_err(|_| anyhow::anyhow!("olem-store writer dropped reply"))?;
            match res {
                Ok(meta) => return Ok(meta),
                Err(err) if is_anyhow_sqlite_busy(&err) && std::time::Instant::now() < deadline => {
                    tokio::time::sleep(std::time::Duration::from_millis(WRITER_RETRY_BACKOFF_MS))
                        .await;
                }
                Err(err) => return Err(err),
            }
        }
    }

    pub async fn spill_query(
        &self,
        spill_id: impl Into<String>,
        query: Option<String>,
        offset: usize,
        limit: usize,
    ) -> Result<SpillPage> {
        let spill_id = spill_id.into();
        if query.as_deref().is_some_and(|q| !q.trim().is_empty()) {
            let s_read = spill_id.clone();
            let q_read = query.clone();
            match self
                .try_read_pool(move |conn| {
                    let tx = conn.unchecked_transaction()?;
                    if db_spill_has_unindexed(&tx, &s_read)? {
                        Ok(None)
                    } else {
                        db_spill_query(&tx, &s_read, q_read.as_deref(), offset, limit).map(Some)
                    }
                })
                .await
            {
                ReadAttempt::Done(Ok(Some(page))) => return Ok(page),
                ReadAttempt::Done(Err(err)) => return Err(err),
                _ => {}
            }

            let ensure_deadline = std::time::Instant::now()
                + std::time::Duration::from_millis(DEFAULT_BUSY_TIMEOUT_MS);
            loop {
                enum FlightSlot {
                    Leader(SpillIndexFlightGuard),
                    Follower(Arc<Notify>),
                }

                let slot = {
                    let mut map = self
                        .spill_index_inflight
                        .lock()
                        .unwrap_or_else(|p| p.into_inner());
                    if let Some(existing) = map.get(&spill_id) {
                        FlightSlot::Follower(Arc::clone(existing))
                    } else {
                        let notify = Arc::new(Notify::new());
                        map.insert(spill_id.clone(), Arc::clone(&notify));
                        FlightSlot::Leader(SpillIndexFlightGuard {
                            inflight: Arc::clone(&self.spill_index_inflight),
                            spill_id: spill_id.clone(),
                            notify,
                        })
                    }
                };

                match slot {
                    FlightSlot::Follower(notify) => {
                        let mut notified = Box::pin(Arc::clone(&notify).notified_owned());
                        let still_inflight = {
                            let map = self
                                .spill_index_inflight
                                .lock()
                                .unwrap_or_else(|p| p.into_inner());
                            let active = map.get(&spill_id).is_some_and(|n| Arc::ptr_eq(n, &notify));
                            if active {
                                notified.as_mut().enable();
                            }
                            active
                        };
                        if still_inflight {
                            notified.await;
                        }
                        let s_read = spill_id.clone();
                        let q_read = query.clone();
                        match self
                            .try_read_pool(move |conn| {
                                let tx = conn.unchecked_transaction()?;
                                if db_spill_has_unindexed(&tx, &s_read)? {
                                    Ok(None)
                                } else {
                                    db_spill_query(&tx, &s_read, q_read.as_deref(), offset, limit)
                                        .map(Some)
                                }
                            })
                            .await
                        {
                            ReadAttempt::Done(Ok(Some(page))) => return Ok(page),
                            ReadAttempt::Done(Err(err)) => return Err(err),
                            ReadAttempt::Fallback(_) => break,
                            ReadAttempt::Done(Ok(None)) => {
                                if std::time::Instant::now() >= ensure_deadline {
                                    break;
                                }
                                continue;
                            }
                        }
                    }
                    FlightSlot::Leader(_guard) => {
                        let s_read = spill_id.clone();
                        let q_read = query.clone();
                        match self
                            .try_read_pool(move |conn| {
                                let tx = conn.unchecked_transaction()?;
                                if db_spill_has_unindexed(&tx, &s_read)? {
                                    Ok(None)
                                } else {
                                    db_spill_query(&tx, &s_read, q_read.as_deref(), offset, limit)
                                        .map(Some)
                                }
                            })
                            .await
                        {
                            ReadAttempt::Done(Ok(Some(page))) => return Ok(page),
                            ReadAttempt::Done(Err(err)) => return Err(err),
                            _ => {}
                        }
                        let deadline = std::time::Instant::now()
                            + std::time::Duration::from_millis(DEFAULT_BUSY_TIMEOUT_MS);
                        loop {
                            let (reply, rx) = oneshot::channel();
                            self.spill_ensure_indexed_enqueued
                                .fetch_add(1, Ordering::Relaxed);
                            self.send_cmd(StoreCmd::SpillEnsureIndexed {
                                spill_id: spill_id.clone(),
                                reply,
                            })
                            .await?;
                            let result = rx
                                .await
                                .map_err(|_| anyhow::anyhow!("olem-store writer dropped reply"))?;
                            match result {
                                Ok(()) => break,
                                Err(err)
                                    if is_anyhow_sqlite_busy(&err)
                                        && std::time::Instant::now() < deadline =>
                                {
                                    tokio::time::sleep(std::time::Duration::from_millis(
                                        WRITER_RETRY_BACKOFF_MS,
                                    ))
                                    .await;
                                }
                                Err(err) => return Err(err),
                            }
                        }
                        break;
                    }
                }
            }
        }
        let s_read = spill_id.clone();
        let q_read = query.clone();
        match self
            .try_read_pool(move |conn| {
                db_spill_query(conn, &s_read, q_read.as_deref(), offset, limit)
            })
            .await
        {
            ReadAttempt::Done(res) => return res,
            ReadAttempt::Fallback(_) => {}
        }
        let (reply, rx) = oneshot::channel();
        self.send_cmd(StoreCmd::SpillQuery {
            spill_id,
            query,
            offset,
            limit,
            reply,
        })
        .await?;
        rx.await
            .map_err(|_| anyhow::anyhow!("olem-store writer dropped reply"))?
    }

    pub async fn save_semantic_index(&self, snapshot: SemanticIndexSnapshot) -> Result<()> {
        self.save_semantic_index_shared(Arc::new(snapshot)).await
    }

    pub async fn save_semantic_index_shared(
        &self,
        snapshot: Arc<SemanticIndexSnapshot>,
    ) -> Result<()> {
        let large_save = snapshot.edges.len() + snapshot.exports.len() > 200_000;
        let payload_bytes = estimate_semantic_snapshot_bytes(&snapshot);
        let (reply, rx) = oneshot::channel();
        self.send_write_cmd(StoreCmd::SemanticSave { snapshot, reply }, payload_bytes)
            .await?;
        rx.await
            .map_err(|_| anyhow::anyhow!("olem-store writer dropped reply"))??;
        if large_save
            && let Ok(_permits) = Arc::clone(&self.readers.permits)
                .acquire_many_owned(READ_POOL_SIZE as u32)
                .await
        {
            let readers = std::sync::Arc::clone(&self.readers);
            let _ = tokio::task::spawn_blocking(move || readers.release_all()).await;
            let (cp_tx, cp_rx) = oneshot::channel();
            if self
                .send_cmd(StoreCmd::WalCheckpointTruncate { reply: cp_tx })
                .await
                .is_ok()
            {
                let _ = cp_rx.await;
            }
        }
        Ok(())
    }

    pub async fn apply_semantic_delta(
        &self,
        delta: SemanticDeltaUpdate,
    ) -> Result<Option<Vec<ExportedSymbolSig>>> {
        let payload_bytes = estimate_semantic_delta_bytes(&delta);
        let (reply, rx) = oneshot::channel();
        self.send_write_cmd(StoreCmd::SemanticApplyDelta { delta, reply }, payload_bytes)
            .await?;
        rx.await
            .map_err(|_| anyhow::anyhow!("olem-store writer dropped reply"))?
    }

    pub async fn semantic_snapshot_header(
        &self,
        worktree_id: impl Into<String>,
        lang: impl Into<String>,
    ) -> Result<Option<(String, String, usize)>> {
        let worktree_id = worktree_id.into();
        let lang = lang.into();
        let wt_r = worktree_id.clone();
        let lang_r = lang.clone();
        match self
            .try_read_pool(move |conn| db_semantic_header(conn, &wt_r, &lang_r))
            .await
        {
            ReadAttempt::Done(res) => return res,
            ReadAttempt::Fallback(_) => {}
        }
        let (reply, rx) = oneshot::channel();
        self.send_cmd(StoreCmd::SemanticHeader {
            worktree_id,
            lang,
            reply,
        })
        .await?;
        rx.await
            .map_err(|_| anyhow::anyhow!("olem-store writer dropped reply"))?
    }

    pub async fn query_semantic_impact_subgraph(
        &self,
        worktree_id: impl Into<String>,
        lang: impl Into<String>,
        symbols: Vec<String>,
        paths: Vec<String>,
        extra_export_files: Vec<String>,
    ) -> Result<Option<SemanticIndexSnapshot>> {
        let worktree_id = worktree_id.into();
        let lang = lang.into();
        let wt_r = worktree_id.clone();
        let lang_r = lang.clone();
        let sym_r = symbols.clone();
        let path_r = paths.clone();
        let extra_r = extra_export_files.clone();
        match self
            .try_read_pool(move |conn| {
                db_semantic_impact_subgraph(conn, &wt_r, &lang_r, &sym_r, &path_r, &extra_r)
            })
            .await
        {
            ReadAttempt::Done(res) => return res,
            ReadAttempt::Fallback(_) => {}
        }
        let (reply, rx) = oneshot::channel();
        self.send_cmd(StoreCmd::SemanticImpactSubgraph {
            worktree_id,
            lang,
            symbols,
            paths,
            extra_export_files,
            reply,
        })
        .await?;
        rx.await
            .map_err(|_| anyhow::anyhow!("olem-store writer dropped reply"))?
    }

    pub async fn load_semantic_index(
        &self,
        worktree_id: impl Into<String>,
        lang: impl Into<String>,
        config_hash: impl Into<String>,
        tree_stamp: impl Into<String>,
    ) -> Result<Option<SemanticIndexSnapshot>> {
        let worktree_id = worktree_id.into();
        let lang = lang.into();
        let config_hash = config_hash.into();
        let tree_stamp = tree_stamp.into();
        let wt_r = worktree_id.clone();
        let lang_r = lang.clone();
        let cfg_r = config_hash.clone();
        let stamp_r = tree_stamp.clone();
        match self
            .try_read_pool(move |conn| db_semantic_load(conn, &wt_r, &lang_r, &cfg_r, &stamp_r))
            .await
        {
            ReadAttempt::Done(res) => return res,
            ReadAttempt::Fallback(_) => {}
        }
        let (reply, rx) = oneshot::channel();
        self.send_cmd(StoreCmd::SemanticLoad {
            worktree_id,
            lang,
            config_hash,
            tree_stamp,
            reply,
        })
        .await?;
        rx.await
            .map_err(|_| anyhow::anyhow!("olem-store writer dropped reply"))?
    }

    pub async fn load_latest_semantic_exports(
        &self,
        worktree_id: impl Into<String>,
        lang: impl Into<String>,
    ) -> Result<Vec<ExportedSymbolSig>> {
        let worktree_id = worktree_id.into();
        let lang = lang.into();
        let wt_r = worktree_id.clone();
        let lang_r = lang.clone();
        match self
            .try_read_pool(move |conn| db_semantic_load_latest_exports(conn, &wt_r, &lang_r))
            .await
        {
            ReadAttempt::Done(res) => return res,
            ReadAttempt::Fallback(_) => {}
        }
        let (reply, rx) = oneshot::channel();
        self.send_cmd(StoreCmd::SemanticLoadLatestExports {
            worktree_id,
            lang,
            reply,
        })
        .await?;
        rx.await
            .map_err(|_| anyhow::anyhow!("olem-store writer dropped reply"))?
    }

    pub async fn record_pending_failure(
        &self,
        worktree_id: impl Into<String>,
        symbol: impl Into<String>,
        file_path: impl Into<String>,
        error_sig: impl Into<String>,
    ) -> Result<()> {
        let worktree_id = worktree_id.into();
        let symbol = symbol.into();
        let file_path = file_path.into();
        let error_sig = error_sig.into();
        let payload_bytes = worktree_id
            .len()
            .saturating_add(symbol.len())
            .saturating_add(file_path.len())
            .saturating_add(error_sig.len());
        let (reply, rx) = oneshot::channel();
        self.send_write_cmd(
            StoreCmd::PendingFailureRecord {
                worktree_id,
                symbol,
                file_path,
                error_sig,
                reply,
            },
            payload_bytes,
        )
        .await?;
        rx.await
            .map_err(|_| anyhow::anyhow!("olem-store writer dropped reply"))?
    }

    pub async fn resolve_pending_failures(
        &self,
        worktree_id: impl Into<String>,
        fix_files: Vec<String>,
        verified_targets: Vec<String>,
    ) -> Result<Vec<HistoricalFixHint>> {
        let worktree_id = worktree_id.into();
        let payload_bytes = worktree_id
            .len()
            .saturating_add(fix_files.iter().map(String::len).sum::<usize>())
            .saturating_add(verified_targets.iter().map(String::len).sum::<usize>());
        let (reply, rx) = oneshot::channel();
        self.send_write_cmd(
            StoreCmd::PendingFailureResolve {
                worktree_id,
                fix_files,
                verified_targets,
                reply,
            },
            payload_bytes,
        )
        .await?;
        rx.await
            .map_err(|_| anyhow::anyhow!("olem-store writer dropped reply"))?
    }

    pub async fn query_fix_clues(
        &self,
        worktree_id: Option<String>,
        symbols: Vec<String>,
        files: Vec<String>,
        error_hint: Option<String>,
        limit: usize,
    ) -> Result<Vec<HistoricalFixHint>> {
        let wt_r = worktree_id.clone();
        let sym_r = symbols.clone();
        let files_r = files.clone();
        let hint_r = error_hint.clone();
        match self
            .try_read_pool(move |conn| {
                db_fix_clues_query(
                    conn,
                    wt_r.as_deref(),
                    &sym_r,
                    &files_r,
                    hint_r.as_deref(),
                    limit,
                )
            })
            .await
        {
            ReadAttempt::Done(res) => return res,
            ReadAttempt::Fallback(_) => {}
        }
        let (reply, rx) = oneshot::channel();
        self.send_cmd(StoreCmd::FixCluesQuery {
            worktree_id,
            symbols,
            files,
            error_hint,
            limit,
            reply,
        })
        .await?;
        rx.await
            .map_err(|_| anyhow::anyhow!("olem-store writer dropped reply"))?
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn record_telemetry(
        &self,
        worktree_id: impl Into<String>,
        tool: impl Into<String>,
        saved_read_bytes: u64,
        raw_bytes: u64,
        folded_bytes: u64,
        redaction_count: u64,
        detail: impl Into<String>,
    ) -> Result<()> {
        let worktree_id = worktree_id.into();
        let tool = tool.into();
        let detail = detail.into();
        let payload_bytes = worktree_id
            .len()
            .saturating_add(tool.len())
            .saturating_add(detail.len())
            .saturating_add(48);
        let (reply, rx) = oneshot::channel();
        self.send_write_cmd(
            StoreCmd::TelemetryRecord {
                worktree_id,
                tool,
                saved_read_bytes,
                raw_bytes,
                folded_bytes,
                redaction_count,
                detail,
                reply,
            },
            payload_bytes,
        )
        .await?;
        rx.await
            .map_err(|_| anyhow::anyhow!("olem-store writer dropped reply"))?
    }

    /// Fire-and-forget telemetry write: never awaits the writer actor and silently drops the
    /// event when the command channel is full or closed.
    #[allow(clippy::too_many_arguments)]
    pub fn record_telemetry_nowait(
        &self,
        worktree_id: impl Into<String>,
        tool: impl Into<String>,
        saved_read_bytes: u64,
        raw_bytes: u64,
        folded_bytes: u64,
        redaction_count: u64,
        detail: impl Into<String>,
    ) {
        let worktree_id = worktree_id.into();
        let tool = tool.into();
        let detail = detail.into();
        let payload_bytes = worktree_id
            .len()
            .saturating_add(tool.len())
            .saturating_add(detail.len())
            .saturating_add(48);
        let permits = payload_bytes.min(self.write_byte_capacity) as u32;
        let write_permit = if permits > 0 {
            let Ok(permit) = Arc::clone(&self.write_byte_budget).try_acquire_many_owned(permits)
            else {
                return;
            };
            Some(permit)
        } else {
            None
        };
        let (reply, _rx) = oneshot::channel();
        let _ = self.tx.try_send(QueuedStoreCmd {
            cmd: StoreCmd::TelemetryRecord {
                worktree_id,
                tool,
                saved_read_bytes,
                raw_bytes,
                folded_bytes,
                redaction_count,
                detail,
                reply,
            },
            _write_permit: write_permit,
        });
    }

    pub async fn load_telemetry_events(
        &self,
        worktree_id: Option<String>,
        limit: usize,
    ) -> Result<Vec<TelemetryEvent>> {
        let wt_r = worktree_id.clone();
        match self
            .try_read_pool(move |conn| db_telemetry_load(conn, wt_r.as_deref(), limit))
            .await
        {
            ReadAttempt::Done(res) => return res,
            ReadAttempt::Fallback(_) => {}
        }
        let (reply, rx) = oneshot::channel();
        self.send_cmd(StoreCmd::TelemetryLoad {
            worktree_id,
            limit,
            reply,
        })
        .await?;
        rx.await
            .map_err(|_| anyhow::anyhow!("olem-store writer dropped reply"))?
    }

    pub async fn save_log_watermark(&self, watermark: LogWatermark) -> Result<()> {
        let payload_bytes = watermark
            .source_path
            .len()
            .saturating_add(watermark.state_json.len())
            .saturating_add(32);
        let (reply, rx) = oneshot::channel();
        self.send_write_cmd(
            StoreCmd::LogWatermarkSave { watermark, reply },
            payload_bytes,
        )
        .await?;
        rx.await
            .map_err(|_| anyhow::anyhow!("olem-store writer dropped reply"))?
    }

    pub async fn load_log_watermark(
        &self,
        source_path: impl Into<String>,
    ) -> Result<Option<LogWatermark>> {
        let source_path = source_path.into();
        let src_r = source_path.clone();
        match self
            .try_read_pool(move |conn| db_log_watermark_load(conn, &src_r))
            .await
        {
            ReadAttempt::Done(res) => return res,
            ReadAttempt::Fallback(_) => {}
        }
        let (reply, rx) = oneshot::channel();
        self.send_cmd(StoreCmd::LogWatermarkLoad { source_path, reply })
            .await?;
        rx.await
            .map_err(|_| anyhow::anyhow!("olem-store writer dropped reply"))?
    }

    pub async fn shutdown(&self) {
        // Close all read-only WAL connections first so `wal_checkpoint(TRUNCATE)` and Windows file cleanup succeed cleanly.
        let readers = std::sync::Arc::clone(&self.readers);
        let _ = tokio::task::spawn_blocking(move || readers.close_all()).await;
        let (reply, rx) = oneshot::channel();
        if self.send_cmd(StoreCmd::Shutdown { reply }).await.is_ok() {
            let _ = rx.await;
        }
    }
}

fn open_readonly_connection(db_path: &Path) -> Result<Connection> {
    let flags =
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(db_path, flags).with_context(|| {
        format!(
            "failed to open read-only SQLite connection {}",
            db_path.display()
        )
    })?;
    conn.execute_batch(
        r#"
        PRAGMA query_only = ON;
        PRAGMA busy_timeout = 2000;
        PRAGMA mmap_size = 33554432;
        "#,
    )?;
    Ok(conn)
}

/// Synchronous read-only spill query helper for sandboxed `CodeMode` workers (`SQLITE_OPEN_READ_ONLY`).
pub fn query_spill_readonly(
    db_path: &Path,
    spill_id: &str,
    query: Option<&str>,
    offset: usize,
    limit: usize,
) -> Result<SpillPage> {
    let conn = open_readonly_connection(db_path)?;
    db_spill_query(&conn, spill_id, query, offset, limit)
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn open_and_init_connection(db_path: &Path) -> Result<Connection> {
    let conn = Connection::open(db_path)
        .with_context(|| format!("failed to open SQLite database {}", db_path.display()))?;
    conn.execute_batch(
        r#"
        PRAGMA journal_mode = WAL;
        PRAGMA journal_size_limit = 67108864;
        PRAGMA synchronous = NORMAL;
        PRAGMA busy_timeout = 5000;
        PRAGMA mmap_size = 33554432;
        PRAGMA foreign_keys = ON;

        CREATE TABLE IF NOT EXISTS kv_store (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            updated_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS ast_blobs (
            blake3_hash TEXT NOT NULL,
            grammar_id TEXT NOT NULL,
            payload BLOB NOT NULL,
            updated_at INTEGER NOT NULL,
            PRIMARY KEY (blake3_hash, grammar_id)
        );

        CREATE INDEX IF NOT EXISTS idx_ast_blobs_updated_at
            ON ast_blobs(updated_at DESC);

        CREATE TABLE IF NOT EXISTS branch_snapshots (
            worktree_id TEXT PRIMARY KEY,
            base_commit TEXT,
            snapshot_json TEXT NOT NULL,
            updated_at INTEGER NOT NULL,
            worktree_root TEXT
        );

        CREATE TABLE IF NOT EXISTS spills (
            spill_id TEXT PRIMARY KEY,
            source TEXT NOT NULL,
            total_bytes INTEGER NOT NULL,
            total_chunks INTEGER NOT NULL,
            created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS spill_chunks (
            spill_id TEXT NOT NULL,
            chunk_index INTEGER NOT NULL,
            content TEXT NOT NULL,
            PRIMARY KEY (spill_id, chunk_index),
            FOREIGN KEY (spill_id) REFERENCES spills(spill_id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS dev_graph_hints (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            worktree_id TEXT NOT NULL,
            symbol_key TEXT NOT NULL,
            error_signature TEXT NOT NULL,
            hint TEXT NOT NULL,
            created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS pending_test_failures (
            worktree_id TEXT NOT NULL,
            symbol TEXT NOT NULL,
            file_path TEXT NOT NULL,
            error_sig TEXT NOT NULL,
            failed_at INTEGER NOT NULL,
            PRIMARY KEY (worktree_id, symbol)
        );

        CREATE TABLE IF NOT EXISTS historical_fix_clues (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            worktree_id TEXT NOT NULL,
            symbol TEXT NOT NULL,
            file_path TEXT NOT NULL,
            error_sig TEXT NOT NULL,
            hint TEXT NOT NULL,
            match_basis TEXT NOT NULL,
            created_at INTEGER NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_fix_clues_sym
            ON historical_fix_clues(symbol, file_path, created_at DESC);

        CREATE TABLE IF NOT EXISTS telemetry_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts_ms INTEGER NOT NULL,
            worktree_id TEXT NOT NULL,
            tool TEXT NOT NULL,
            saved_read_bytes INTEGER NOT NULL DEFAULT 0,
            raw_bytes INTEGER NOT NULL DEFAULT 0,
            folded_bytes INTEGER NOT NULL DEFAULT 0,
            redaction_count INTEGER NOT NULL DEFAULT 0,
            detail TEXT NOT NULL DEFAULT ''
        );

        CREATE INDEX IF NOT EXISTS idx_telemetry_events_wt_ts
            ON telemetry_events(worktree_id, ts_ms DESC);

        CREATE TABLE IF NOT EXISTS log_watermarks (
            source_path TEXT PRIMARY KEY,
            byte_offset INTEGER NOT NULL,
            file_size INTEGER NOT NULL,
            mtime_ms INTEGER NOT NULL,
            state_json TEXT NOT NULL,
            updated_at INTEGER NOT NULL
        );
        "#,
    )
    .context("failed to initialize Olem SQLite WAL base schema")?;

    let mut conn = conn;
    migrate_schema_if_needed(&mut conn)?;
    if maintenance_value(&conn, RETENTION_MAINTENANCE_KEY)?.is_none() {
        let _ = db_maintain_retention(&mut conn, &RetentionPolicy::default(), false);
    }

    conn.busy_timeout(std::time::Duration::from_millis(
        WRITER_STEP_BUSY_TIMEOUT_MS,
    ))
    .context("failed to set writer step busy_timeout")?;
    Ok(conn)
}

fn table_has_column(conn: &Connection, table: &str, column: &str) -> Result<bool> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let found = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .filter_map(|r| r.ok())
        .any(|c| c == column);
    Ok(found)
}

fn ensure_spill_v4_schema(conn: &mut Connection, user_ver: i32) -> Result<()> {
    if !table_has_column(conn, "spills", "content_hash")? {
        conn.execute_batch("ALTER TABLE spills ADD COLUMN content_hash TEXT;")?;
    }
    if !table_has_column(conn, "spill_chunks", "fts")? {
        conn.execute_batch("ALTER TABLE spill_chunks ADD COLUMN fts INTEGER NOT NULL DEFAULT 0;")?;
    }
    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_spills_content_hash ON spills(content_hash);",
    )?;
    if user_ver < 4 {
        conn.execute_batch(
            r#"
            DROP TRIGGER IF EXISTS trg_spill_chunks_ai;
            DROP TRIGGER IF EXISTS trg_spill_chunks_au;
            DROP TRIGGER IF EXISTS trg_spill_chunks_ad;
            INSERT INTO spill_fts_porter(spill_fts_porter) VALUES ('delete-all');
            INSERT INTO spill_fts_trigram(spill_fts_trigram) VALUES ('delete-all');
            UPDATE spill_chunks SET fts = 0 WHERE fts != 0;
            "#,
        )
        .context("failed to migrate spill store to lazy-indexed v4")?;
    }
    conn.execute_batch(
        r#"
        CREATE TRIGGER IF NOT EXISTS trg_spill_chunks_ad AFTER DELETE ON spill_chunks
        WHEN old.fts = 1 BEGIN
            INSERT INTO spill_fts_porter(spill_fts_porter, rowid, content) VALUES ('delete', old.rowid, old.content);
            INSERT INTO spill_fts_trigram(spill_fts_trigram, rowid, content) VALUES ('delete', old.rowid, old.content);
        END;
        "#,
    )?;
    Ok(())
}

fn migrate_schema_if_needed(conn: &mut Connection) -> Result<()> {
    let user_ver: i32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if user_ver < 2 {
        conn.execute_batch(
            r#"
            DROP TRIGGER IF EXISTS trg_spill_chunks_ai;
            DROP TRIGGER IF EXISTS trg_spill_chunks_ad;
            DROP TRIGGER IF EXISTS trg_spill_chunks_au;
            DROP TABLE IF EXISTS spill_fts_porter;
            DROP TABLE IF EXISTS spill_fts_trigram;

            CREATE VIRTUAL TABLE spill_fts_porter USING fts5(
                content,
                content='spill_chunks',
                content_rowid='rowid',
                tokenize = 'porter unicode61'
            );

            CREATE VIRTUAL TABLE spill_fts_trigram USING fts5(
                content,
                content='spill_chunks',
                content_rowid='rowid',
                tokenize = 'trigram'
            );
            "#,
        )
        .context("failed to migrate SQLite FTS5 tables to external-content v2")?;
    } else {
        conn.execute_batch(
            r#"
            CREATE VIRTUAL TABLE IF NOT EXISTS spill_fts_porter USING fts5(
                content,
                content='spill_chunks',
                content_rowid='rowid',
                tokenize = 'porter unicode61'
            );
            CREATE VIRTUAL TABLE IF NOT EXISTS spill_fts_trigram USING fts5(
                content,
                content='spill_chunks',
                content_rowid='rowid',
                tokenize = 'trigram'
            );
            "#,
        )?;
    }

    ensure_spill_v4_schema(conn, user_ver)?;

    let legacy_sem_schema = {
        let mut stmt = conn.prepare("PRAGMA table_info(semantic_edges)")?;
        let cols: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(1))?
            .filter_map(|r| r.ok())
            .collect();
        !cols.is_empty() && !cols.iter().any(|c| c == "to_symbol_tail")
    };

    if (user_ver > 0 && user_ver < 3) || legacy_sem_schema {
        // Migrate disposable semantic cache tables from v1/v2 (which repeated 64B config_hash & tree_stamp
        // on every row) to compact per-file incremental v3 tables + tail indexes.
        conn.execute_batch(
            r#"
            DROP TABLE IF EXISTS semantic_edges;
            DROP TABLE IF EXISTS semantic_exports;
            DROP TABLE IF EXISTS semantic_file_stamps;
            DROP TABLE IF EXISTS semantic_snapshots;
            "#,
        )
        .context("failed to drop legacy pre-v3 SQLite semantic tables")?;
    }

    conn.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS semantic_snapshots (
            worktree_id TEXT NOT NULL,
            lang TEXT NOT NULL,
            config_hash TEXT NOT NULL,
            tree_stamp TEXT NOT NULL,
            edge_count INTEGER NOT NULL DEFAULT 0,
            export_count INTEGER NOT NULL DEFAULT 0,
            updated_at INTEGER NOT NULL,
            worktree_root TEXT,
            PRIMARY KEY (worktree_id, lang)
        );

        CREATE TABLE IF NOT EXISTS semantic_file_stamps (
            worktree_id TEXT NOT NULL,
            lang TEXT NOT NULL,
            file TEXT NOT NULL,
            edge_digest TEXT NOT NULL,
            export_digest TEXT NOT NULL,
            PRIMARY KEY (worktree_id, lang, file)
        );

        CREATE TABLE IF NOT EXISTS semantic_edges (
            worktree_id TEXT NOT NULL,
            lang TEXT NOT NULL,
            from_file TEXT NOT NULL,
            from_symbol TEXT NOT NULL,
            from_line INTEGER NOT NULL,
            to_file TEXT NOT NULL,
            to_symbol TEXT NOT NULL,
            to_symbol_tail TEXT NOT NULL,
            to_line INTEGER NOT NULL,
            edge_kind TEXT NOT NULL,
            edge_source TEXT NOT NULL,
            detail TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_sem_edges_from
            ON semantic_edges(worktree_id, lang, from_file);
        CREATE INDEX IF NOT EXISTS idx_sem_edges_to_tail
            ON semantic_edges(worktree_id, lang, to_symbol_tail);
        CREATE INDEX IF NOT EXISTS idx_sem_edges_to_file
            ON semantic_edges(worktree_id, lang, to_file);

        CREATE TABLE IF NOT EXISTS semantic_exports (
            worktree_id TEXT NOT NULL,
            lang TEXT NOT NULL,
            file TEXT NOT NULL,
            symbol TEXT NOT NULL,
            symbol_tail TEXT NOT NULL,
            kind TEXT NOT NULL,
            signature TEXT NOT NULL,
            sig_hash TEXT NOT NULL,
            line INTEGER NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_sem_exports_file
            ON semantic_exports(worktree_id, lang, file);
        CREATE INDEX IF NOT EXISTS idx_sem_exports_tail
            ON semantic_exports(worktree_id, lang, symbol_tail);
        "#,
    )
    .context("failed to ensure SQLite v3 incremental semantic tables")?;

    if !table_has_column(conn, "branch_snapshots", "worktree_root")? {
        conn.execute_batch("ALTER TABLE branch_snapshots ADD COLUMN worktree_root TEXT;")?;
    }
    if !table_has_column(conn, "semantic_snapshots", "worktree_root")? {
        conn.execute_batch("ALTER TABLE semantic_snapshots ADD COLUMN worktree_root TEXT;")?;
    }

    if user_ver < CURRENT_SCHEMA_VERSION {
        conn.pragma_update(None, "user_version", CURRENT_SCHEMA_VERSION)?;
    }
    Ok(())
}

fn maintenance_value(conn: &Connection, key: &str) -> Result<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT value FROM kv_store WHERE key = ?1 AND updated_at > ?2 AND updated_at <= ?3",
            params![
                key,
                now_unix_ms().saturating_sub(MAINTENANCE_INTERVAL_MS),
                now_unix_ms()
            ],
            |row| row.get(0),
        )
        .optional()?)
}

fn db_maintain_retention(
    conn: &mut Connection,
    policy: &RetentionPolicy,
    vacuum: bool,
) -> Result<StoreRetentionStats> {
    let now = now_unix_ms();
    let schema_version: i32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    let mut stats = StoreRetentionStats {
        schema_version,
        ..Default::default()
    };

    // 1. Spills: TTL + row cap + byte budget (CASCADE deletes spill_chunks -> triggers prune FTS5!)
    let spill_cutoff = now.saturating_sub(policy.max_spill_age_ms);
    stats.spills_deleted += conn.execute(
        "DELETE FROM spills WHERE created_at < ?1",
        params![spill_cutoff],
    )?;
    stats.spills_deleted += conn.execute(
        "DELETE FROM spills WHERE spill_id NOT IN (
            SELECT spill_id FROM spills ORDER BY created_at DESC LIMIT ?1
         )",
        params![policy.max_spills as i64],
    )?;
    loop {
        let total_spill_bytes: i64 = conn
            .query_row(
                "SELECT COALESCE(SUM(total_bytes), 0) FROM spills",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if (total_spill_bytes as u64) <= policy.max_spill_total_bytes {
            break;
        }
        let deleted = conn.execute(
            "DELETE FROM spills WHERE spill_id IN (
                SELECT spill_id FROM spills ORDER BY created_at ASC LIMIT 8
             )",
            [],
        )?;
        if deleted == 0 {
            break;
        }
        stats.spills_deleted += deleted;
    }

    // 2. Telemetry events: TTL + row cap
    let tel_cutoff = now.saturating_sub(policy.max_telemetry_age_ms);
    stats.telemetry_deleted += conn.execute(
        "DELETE FROM telemetry_events WHERE ts_ms < ?1",
        params![tel_cutoff],
    )?;
    stats.telemetry_deleted += conn.execute(
        "DELETE FROM telemetry_events WHERE id NOT IN (
            SELECT id FROM telemetry_events ORDER BY ts_ms DESC, id DESC LIMIT ?1
         )",
        params![policy.max_telemetry_rows as i64],
    )?;

    // 3. Operation receipts in kv_store (`op:*`): TTL + row cap
    let op_cutoff = now.saturating_sub(policy.max_op_receipt_age_ms);
    {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        stats.op_receipts_deleted += tx.execute(
            "DELETE FROM kv_store WHERE key GLOB 'op:*' AND updated_at < ?1",
            params![op_cutoff],
        )?;
        stats.op_receipts_deleted += tx.execute(
            "DELETE FROM kv_store WHERE key GLOB 'op:*' AND key NOT IN (
                SELECT key FROM kv_store WHERE key GLOB 'op:*' ORDER BY updated_at DESC, key DESC LIMIT ?1
             )",
            params![policy.max_op_receipts as i64],
        )?;
        tx.execute(
            "DELETE FROM kv_store AS fp WHERE key GLOB 'op_fp:*' AND NOT EXISTS (
                SELECT 1 FROM kv_store AS receipt WHERE receipt.key = 'op:' || fp.value
             )",
            [],
        )?;
        tx.commit()?;
    }

    // 4. Historical fix clues & dev_graph_hints
    stats.fix_clues_deleted += conn.execute(
        "DELETE FROM historical_fix_clues WHERE id NOT IN (
            SELECT id FROM historical_fix_clues ORDER BY created_at DESC, id DESC LIMIT ?1
         )",
        params![policy.max_fix_clues as i64],
    )?;
    let _ = conn.execute(
        "DELETE FROM dev_graph_hints WHERE id NOT IN (
            SELECT id FROM dev_graph_hints ORDER BY created_at DESC, id DESC LIMIT ?1
         )",
        params![policy.max_fix_clues as i64],
    );
    let _ = conn.execute(
        "DELETE FROM pending_test_failures WHERE failed_at < ?1",
        params![spill_cutoff],
    );

    // 4b. Prune vanished local worktrees from `branch_snapshots` & `semantic_snapshots`
    // ONLY when their recorded `worktree_root` path no longer exists AND `updated_at`
    // is older than the 7-day grace window (`VANISHED_WORKTREE_GRACE_MS`).
    let pruned_worktrees = prune_vanished_worktrees(conn, now).unwrap_or(0);

    // 5. Unreferenced AST blobs (row cap + byte budget)
    if let Ok(ast_stats) = db_ast_maintain_with_force(
        conn,
        policy.max_unreferenced_ast_rows,
        policy.max_unreferenced_ast_bytes,
        vacuum || pruned_worktrees > 0,
    ) {
        stats.ast_blobs_evicted = ast_stats.evicted_rows;
    }

    db_kv_put(conn, RETENTION_MAINTENANCE_KEY, "1")?;
    if vacuum {
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;");
    } else {
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
    }

    Ok(stats)
}

fn db_kv_put(conn: &Connection, key: &str, value: &str) -> Result<()> {
    conn.execute(
        "INSERT INTO kv_store(key, value, updated_at) VALUES (?1, ?2, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        params![key, value, now_unix_ms()],
    )?;
    Ok(())
}

fn is_rusqlite_busy(err: &rusqlite::Error) -> bool {
    match err {
        rusqlite::Error::SqliteFailure(e, _) => matches!(
            e.code,
            rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
        ),
        _ => false,
    }
}

fn is_anyhow_sqlite_busy(err: &anyhow::Error) -> bool {
    err.downcast_ref::<rusqlite::Error>()
        .is_some_and(is_rusqlite_busy)
}

fn db_kv_put_batch_try(
    conn: &mut Connection,
    items: &[(String, String)],
    busy_timeout_ms: u64,
) -> Result<KvWriteOutcome> {
    if items.is_empty() {
        return Ok(KvWriteOutcome::Written);
    }
    let _ = conn.busy_timeout(std::time::Duration::from_millis(busy_timeout_ms));
    let res = (|| -> Result<KvWriteOutcome> {
        let now = now_unix_ms();
        let tx = match conn.transaction_with_behavior(TransactionBehavior::Immediate) {
            Ok(tx) => tx,
            Err(e) if is_rusqlite_busy(&e) => return Ok(KvWriteOutcome::DeferredBusy),
            Err(e) => return Err(e.into()),
        };
        {
            let mut stmt = match tx.prepare(
                "INSERT INTO kv_store(key, value, updated_at) VALUES (?1, ?2, ?3)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            ) {
                Ok(s) => s,
                Err(e) if is_rusqlite_busy(&e) => return Ok(KvWriteOutcome::DeferredBusy),
                Err(e) => return Err(e.into()),
            };
            for (key, value) in items {
                match stmt.execute(params![key, value, now]) {
                    Ok(_) => {}
                    Err(e) if is_rusqlite_busy(&e) => return Ok(KvWriteOutcome::DeferredBusy),
                    Err(e) => return Err(e.into()),
                }
            }
        }
        match tx.commit() {
            Ok(()) => Ok(KvWriteOutcome::Written),
            Err(e) if is_rusqlite_busy(&e) => Ok(KvWriteOutcome::DeferredBusy),
            Err(e) => Err(e.into()),
        }
    })();
    let _ = conn.busy_timeout(std::time::Duration::from_millis(
        WRITER_STEP_BUSY_TIMEOUT_MS,
    ));
    res
}

fn db_kv_put_batch(conn: &mut Connection, items: &[(String, String)]) -> Result<()> {
    if items.is_empty() {
        return Ok(());
    }
    let now = now_unix_ms();
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    {
        let mut stmt = tx.prepare(
            "INSERT INTO kv_store(key, value, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        )?;
        for (key, value) in items {
            stmt.execute(params![key, value, now])?;
        }
    }
    tx.commit()?;
    Ok(())
}

fn db_kv_mutate_immediate(
    conn: &mut Connection,
    key: &str,
    mutate: KvMutateFn,
) -> Result<KvMutateStep> {
    let tx = match conn.transaction_with_behavior(TransactionBehavior::Immediate) {
        Ok(tx) => tx,
        Err(e) if is_rusqlite_busy(&e) => {
            return Ok(KvMutateStep::Busy(KvMutateClosure(mutate)));
        }
        Err(e) => return Err(e.into()),
    };
    let current: Option<String> = tx
        .query_row(
            "SELECT value FROM kv_store WHERE key = ?1",
            params![key],
            |row| row.get(0),
        )
        .optional()?;
    let Some((new_value, extra_kv)) = mutate(current)? else {
        return Ok(KvMutateStep::Done(None));
    };
    let now = now_unix_ms();
    {
        let mut stmt = tx.prepare(
            "INSERT INTO kv_store(key, value, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        )?;
        stmt.execute(params![key, &new_value, now])?;
        for (ek, ev) in &extra_kv {
            stmt.execute(params![ek, ev, now])?;
        }
    }
    tx.commit()?;
    Ok(KvMutateStep::Done(Some(new_value)))
}

fn db_kv_get(conn: &Connection, key: &str) -> Result<Option<String>> {
    let val = conn
        .query_row(
            "SELECT value FROM kv_store WHERE key = ?1",
            params![key],
            |row| row.get(0),
        )
        .optional()?;
    Ok(val)
}

fn db_ast_put(
    conn: &Connection,
    blake3_hash: &str,
    grammar_id: &str,
    payload: &[u8],
) -> Result<()> {
    conn.execute(
        "INSERT INTO ast_blobs(blake3_hash, grammar_id, payload, updated_at) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(blake3_hash, grammar_id) DO UPDATE SET payload = excluded.payload, updated_at = excluded.updated_at",
        params![blake3_hash, grammar_id, payload, now_unix_ms()],
    )?;
    Ok(())
}

fn db_ast_get(conn: &Connection, blake3_hash: &str, grammar_id: &str) -> Result<Option<Vec<u8>>> {
    let val = conn
        .query_row(
            "SELECT payload FROM ast_blobs WHERE blake3_hash = ?1 AND grammar_id = ?2",
            params![blake3_hash, grammar_id],
            |row| row.get(0),
        )
        .optional()?;
    Ok(val)
}

fn db_ast_get_batch(
    conn: &Connection,
    keys: &[(String, String)],
) -> Result<HashMap<(String, String), Vec<u8>>> {
    let mut out = HashMap::with_capacity(keys.len());
    let mut stmt =
        conn.prepare("SELECT payload FROM ast_blobs WHERE blake3_hash = ?1 AND grammar_id = ?2")?;
    for (hash, grammar) in keys {
        if let Some(payload) = stmt
            .query_row(params![hash, grammar], |row| row.get::<_, Vec<u8>>(0))
            .optional()?
        {
            out.insert((hash.clone(), grammar.clone()), payload);
        }
    }
    Ok(out)
}

fn db_ast_exists_batch(
    conn: &Connection,
    keys: &[(String, String)],
) -> Result<HashSet<(String, String)>> {
    let mut unique: Vec<&(String, String)> = Vec::with_capacity(keys.len());
    let mut seen = HashSet::with_capacity(keys.len());
    for k in keys {
        if seen.insert((k.0.as_str(), k.1.as_str())) {
            unique.push(k);
        }
    }

    let mut out = HashSet::with_capacity(unique.len());
    let mut stmt =
        conn.prepare("SELECT 1 FROM ast_blobs WHERE blake3_hash = ?1 AND grammar_id = ?2")?;
    for (hash, grammar) in unique {
        let exists = stmt
            .query_row(params![hash, grammar], |_row| Ok(()))
            .optional()?
            .is_some();
        if exists {
            out.insert((hash.clone(), grammar.clone()));
        }
    }
    Ok(out)
}

fn db_ast_put_batch(conn: &mut Connection, items: &[(String, String, Vec<u8>)]) -> Result<()> {
    let now = now_unix_ms();
    let tx = conn.transaction()?;
    {
        let mut stmt = tx.prepare(
            "INSERT INTO ast_blobs(blake3_hash, grammar_id, payload, updated_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(blake3_hash, grammar_id) DO UPDATE SET payload = excluded.payload, updated_at = excluded.updated_at",
        )?;
        for (hash, grammar, payload) in items {
            stmt.execute(params![hash, grammar, payload, now])?;
        }
    }
    tx.commit()?;
    Ok(())
}

fn cached_ast_maintenance(
    conn: &Connection,
    max_unreferenced_rows: usize,
    max_unreferenced_bytes: u64,
) -> Result<Option<AstCacheMaintenanceStats>> {
    if let Some(raw) = maintenance_value(conn, AST_MAINTENANCE_KEY)?
        && let Ok((cap_rows, cap_bytes, mut stats)) =
            serde_json::from_str::<(usize, u64, AstCacheMaintenanceStats)>(&raw)
        && cap_rows == max_unreferenced_rows
        && cap_bytes == max_unreferenced_bytes
    {
        let (total_rows, total_bytes): (i64, i64) = conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(LENGTH(payload)), 0) FROM ast_blobs",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        stats.total_rows = total_rows.max(0) as usize;
        stats.total_bytes = total_bytes.max(0) as usize;
        stats.evicted_rows = 0;
        return Ok(Some(stats));
    }
    Ok(None)
}

fn db_ast_maintain(
    conn: &mut Connection,
    max_unreferenced_rows: usize,
) -> Result<AstCacheMaintenanceStats> {
    db_ast_maintain_with_force(
        conn,
        max_unreferenced_rows,
        DEFAULT_MAX_UNREFERENCED_AST_BYTES,
        false,
    )
}

fn db_ast_maintain_with_force(
    conn: &mut Connection,
    max_unreferenced_rows: usize,
    max_unreferenced_bytes: u64,
    force: bool,
) -> Result<AstCacheMaintenanceStats> {
    if !force
        && let Some(stats) =
            cached_ast_maintenance(conn, max_unreferenced_rows, max_unreferenced_bytes)?
    {
        return Ok(stats);
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if !force
        && let Some(stats) =
            cached_ast_maintenance(&tx, max_unreferenced_rows, max_unreferenced_bytes)?
    {
        return Ok(stats);
    }
    let stats = db_ast_maintain_uncached(&tx, max_unreferenced_rows, max_unreferenced_bytes)?;
    db_kv_put(
        &tx,
        AST_MAINTENANCE_KEY,
        &serde_json::to_string(&(max_unreferenced_rows, max_unreferenced_bytes, &stats))?,
    )?;
    tx.commit()?;
    Ok(stats)
}

fn db_ast_maintain_uncached(
    conn: &Connection,
    max_unreferenced_rows: usize,
    max_unreferenced_bytes: u64,
) -> Result<AstCacheMaintenanceStats> {
    let mut live_keys: HashSet<(String, String)> = HashSet::new();
    {
        let mut stmt = conn.prepare("SELECT snapshot_json FROM branch_snapshots")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        for r in rows {
            if let Ok(json_str) = r
                && let Ok(entries) = serde_json::from_str::<Vec<OverlayFileEntry>>(&json_str)
            {
                for e in entries {
                    if !e.is_deleted && !e.blake3_hash.is_empty() {
                        live_keys.insert((e.blake3_hash, e.grammar_id));
                    }
                }
            }
        }
    }

    let mut to_delete: Vec<(String, String)> = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT blake3_hash, grammar_id, LENGTH(payload)
             FROM ast_blobs
             ORDER BY updated_at DESC, rowid DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?.max(0) as u64,
            ))
        })?;
        let mut kept_rows = 0usize;
        let mut kept_bytes = 0u64;
        let mut over_cap = false;
        for r in rows {
            let (hash, grammar, payload_bytes) = r?;
            let key = (hash, grammar);
            if live_keys.contains(&key) {
                continue;
            }
            if !over_cap
                && kept_rows < max_unreferenced_rows
                && kept_bytes.saturating_add(payload_bytes) <= max_unreferenced_bytes
            {
                kept_rows += 1;
                kept_bytes = kept_bytes.saturating_add(payload_bytes);
            } else {
                over_cap = true;
                to_delete.push(key);
            }
        }
    }

    let mut evicted_rows = 0usize;
    if !to_delete.is_empty() {
        let mut del_stmt =
            conn.prepare("DELETE FROM ast_blobs WHERE blake3_hash = ?1 AND grammar_id = ?2")?;
        for (h, g) in &to_delete {
            evicted_rows += del_stmt.execute(params![h, g])?;
        }
    }

    let (total_rows, total_bytes): (i64, i64) = conn.query_row(
        "SELECT COUNT(*), COALESCE(SUM(LENGTH(payload)), 0) FROM ast_blobs",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;

    Ok(AstCacheMaintenanceStats {
        total_rows: total_rows.max(0) as usize,
        total_bytes: total_bytes.max(0) as usize,
        evicted_rows,
    })
}

fn is_vanished_local_worktree_root(root: &str) -> bool {
    let trimmed = root.trim();
    if trimmed.is_empty() {
        return false;
    }
    let path = Path::new(trimmed);
    path.is_absolute() && matches!(path.try_exists(), Ok(false))
}

fn prune_vanished_worktrees(conn: &mut Connection, now_ms: i64) -> Result<usize> {
    let cutoff = now_ms.saturating_sub(VANISHED_WORKTREE_GRACE_MS);

    let mut vanished_branch_wts: Vec<String> = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT b.worktree_id,
                    COALESCE(NULLIF(b.worktree_root, ''), kv.value) AS resolved_root
             FROM branch_snapshots AS b
             LEFT JOIN kv_store AS kv ON kv.key = ?1 || b.worktree_id
             WHERE b.updated_at < ?2",
        )?;
        let rows = stmt.query_map(params![WORKTREE_ROOT_KV_PREFIX, cutoff], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
        })?;
        for r in rows {
            let (wt_id, root_opt) = r?;
            if root_opt
                .as_deref()
                .is_some_and(is_vanished_local_worktree_root)
            {
                vanished_branch_wts.push(wt_id);
            }
        }
    }

    let mut vanished_sem_wts: Vec<(String, String)> = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT s.worktree_id,
                    s.lang,
                    COALESCE(NULLIF(s.worktree_root, ''), kv.value) AS resolved_root
             FROM semantic_snapshots AS s
             LEFT JOIN kv_store AS kv ON kv.key = ?1 || s.worktree_id
             WHERE s.updated_at < ?2",
        )?;
        let rows = stmt.query_map(params![WORKTREE_ROOT_KV_PREFIX, cutoff], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
            ))
        })?;
        for r in rows {
            let (wt_id, lang, root_opt) = r?;
            if root_opt
                .as_deref()
                .is_some_and(is_vanished_local_worktree_root)
            {
                vanished_sem_wts.push((wt_id, lang));
            }
        }
    }

    if vanished_branch_wts.is_empty() && vanished_sem_wts.is_empty() {
        return Ok(0);
    }

    let mut pruned = 0usize;
    let mut touched_wts: HashSet<String> = HashSet::new();
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    for wt_id in &vanished_branch_wts {
        pruned += tx.execute(
            "DELETE FROM branch_snapshots WHERE worktree_id = ?1 AND updated_at < ?2",
            params![wt_id, cutoff],
        )?;
        touched_wts.insert(wt_id.clone());
    }
    for (wt_id, lang) in &vanished_sem_wts {
        let deleted = tx.execute(
            "DELETE FROM semantic_snapshots WHERE worktree_id = ?1 AND lang = ?2 AND updated_at < ?3",
            params![wt_id, lang, cutoff],
        )?;
        if deleted > 0 {
            tx.execute(
                "DELETE FROM semantic_edges WHERE worktree_id = ?1 AND lang = ?2",
                params![wt_id, lang],
            )?;
            tx.execute(
                "DELETE FROM semantic_exports WHERE worktree_id = ?1 AND lang = ?2",
                params![wt_id, lang],
            )?;
            tx.execute(
                "DELETE FROM semantic_file_stamps WHERE worktree_id = ?1 AND lang = ?2",
                params![wt_id, lang],
            )?;
            pruned += deleted;
            touched_wts.insert(wt_id.clone());
        }
    }
    for wt_id in &touched_wts {
        let still_live: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM branch_snapshots WHERE worktree_id = ?1)
                 OR EXISTS(SELECT 1 FROM semantic_snapshots WHERE worktree_id = ?1)",
            params![wt_id],
            |r| r.get(0),
        )?;
        if !still_live {
            tx.execute(
                "DELETE FROM kv_store WHERE key = ?1",
                params![format!("{WORKTREE_ROOT_KV_PREFIX}{wt_id}")],
            )?;
        }
    }
    tx.commit()?;
    Ok(pruned)
}

fn db_register_worktree_root(
    conn: &mut Connection,
    worktree_id: &str,
    worktree_root: &str,
) -> Result<()> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    db_kv_put(
        &tx,
        &format!("{WORKTREE_ROOT_KV_PREFIX}{worktree_id}"),
        worktree_root,
    )?;
    tx.execute(
        "UPDATE branch_snapshots SET worktree_root = ?2 WHERE worktree_id = ?1",
        params![worktree_id, worktree_root],
    )?;
    tx.execute(
        "UPDATE semantic_snapshots SET worktree_root = ?2 WHERE worktree_id = ?1",
        params![worktree_id, worktree_root],
    )?;
    tx.commit()?;
    Ok(())
}

fn lookup_registered_worktree_root(conn: &Connection, worktree_id: &str) -> Option<String> {
    db_kv_get(conn, &format!("{WORKTREE_ROOT_KV_PREFIX}{worktree_id}"))
        .ok()
        .flatten()
        .filter(|s| !s.trim().is_empty())
}

fn db_overlay_save(
    conn: &mut Connection,
    worktree_id: &str,
    worktree_root: Option<&str>,
    base_commit: Option<&str>,
    entries: &[OverlayFileEntry],
) -> Result<()> {
    let json = serde_json::to_string(entries)?;
    let registered_root = worktree_root
        .map(str::to_string)
        .or_else(|| lookup_registered_worktree_root(conn, worktree_id));
    conn.execute(
        "INSERT INTO branch_snapshots(worktree_id, base_commit, snapshot_json, updated_at, worktree_root)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(worktree_id) DO UPDATE SET
            base_commit = excluded.base_commit,
            snapshot_json = excluded.snapshot_json,
            updated_at = excluded.updated_at,
            worktree_root = COALESCE(excluded.worktree_root, branch_snapshots.worktree_root)",
        params![worktree_id, base_commit, json, now_unix_ms(), registered_root],
    )?;
    Ok(())
}

fn db_overlay_load(conn: &Connection, worktree_id: &str) -> Result<Option<WorktreeOverlayRecord>> {
    let row: Option<(Option<String>, String)> = conn
        .query_row(
            "SELECT base_commit, snapshot_json FROM branch_snapshots WHERE worktree_id = ?1",
            params![worktree_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((base_commit, json)) = row else {
        return Ok(None);
    };
    let entries: Vec<OverlayFileEntry> = serde_json::from_str(&json)?;
    Ok(Some(WorktreeOverlayRecord {
        worktree_id: worktree_id.to_string(),
        base_commit,
        entries,
    }))
}

fn is_diagnostic_boundary(line: &str) -> bool {
    let t = line.trim_start();
    t.starts_with("error[")
        || t.starts_with("error:")
        || t.starts_with("warning[")
        || t.starts_with("FAIL ")
        || t.starts_with("FAILED ")
        || t.starts_with("---- ")
        || t.starts_with("Traceback (most recent call last):")
        || t.starts_with("=== ")
        || t.contains("panicked at")
}

fn chunk_text(text: &str, target_bytes: usize) -> Vec<String> {
    if text.is_empty() {
        return vec![String::new()];
    }
    let half_target = (target_bytes / 2).max(1);
    let soft_blank_target = (target_bytes * 3 / 4).max(1);
    let mut chunks = Vec::new();
    let mut cur = String::new();
    for line in text.split_inclusive('\n') {
        let should_flush_for_boundary = !cur.is_empty()
            && ((cur.len() >= half_target && is_diagnostic_boundary(line))
                || (cur.len() >= soft_blank_target && line.trim().is_empty()));
        if should_flush_for_boundary || (!cur.is_empty() && cur.len() + line.len() > target_bytes) {
            chunks.push(std::mem::take(&mut cur));
        }
        if line.len() > target_bytes * 2 {
            // Split oversized single lines safely on UTF-8 char boundaries.
            let mut start = 0;
            while start < line.len() {
                let mut end = (start + target_bytes).min(line.len());
                while end < line.len() && !line.is_char_boundary(end) {
                    end -= 1;
                }
                if end == start {
                    end = line.len();
                }
                chunks.push(line[start..end].to_string());
                start = end;
            }
        } else {
            cur.push_str(line);
        }
    }
    if !cur.is_empty() {
        chunks.push(cur);
    }
    chunks
}

fn db_spill_put(conn: &mut Connection, source: &str, content: &str) -> Result<SpillMetadata> {
    let content_hash = blake3_hex(content.as_bytes());
    let now = now_unix_ms();

    let existing: Option<(String, i64, i64)> = conn
        .query_row(
            "SELECT spill_id, total_bytes, total_chunks FROM spills
             WHERE content_hash = ?1 AND source = ?2
             ORDER BY created_at DESC LIMIT 1",
            params![&content_hash, source],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    if let Some((spill_id, total_bytes, total_chunks)) = existing {
        conn.execute(
            "UPDATE spills SET created_at = ?1 WHERE spill_id = ?2",
            params![now, &spill_id],
        )?;
        return Ok(SpillMetadata {
            spill_id,
            total_bytes: total_bytes as usize,
            total_chunks: total_chunks as usize,
        });
    }

    let chunks = chunk_text(content, SPILL_CHUNK_TARGET_BYTES);
    db_spill_put_prechunked(conn, source, &content_hash, content.len(), &chunks)
}

fn db_spill_put_prechunked(
    conn: &mut Connection,
    source: &str,
    content_hash: &str,
    total_bytes: usize,
    chunks: &[String],
) -> Result<SpillMetadata> {
    let now = now_unix_ms();

    let existing: Option<(String, i64, i64)> = conn
        .query_row(
            "SELECT spill_id, total_bytes, total_chunks FROM spills
             WHERE content_hash = ?1 AND source = ?2
             ORDER BY created_at DESC LIMIT 1",
            params![content_hash, source],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    if let Some((spill_id, total_bytes, total_chunks)) = existing {
        conn.execute(
            "UPDATE spills SET created_at = ?1 WHERE spill_id = ?2",
            params![now, &spill_id],
        )?;
        return Ok(SpillMetadata {
            spill_id,
            total_bytes: total_bytes as usize,
            total_chunks: total_chunks as usize,
        });
    }

    let spill_id = format!("spill-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let total_chunks = chunks.len();

    let tx = conn.transaction()?;
    tx.execute(
        "INSERT INTO spills(spill_id, source, total_bytes, total_chunks, created_at, content_hash) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![&spill_id, source, total_bytes as i64, total_chunks as i64, now, content_hash],
    )?;

    {
        let mut stmt_chunk = tx.prepare(
            "INSERT INTO spill_chunks(spill_id, chunk_index, content) VALUES (?1, ?2, ?3)",
        )?;

        for (idx, chunk) in chunks.iter().enumerate() {
            stmt_chunk.execute(params![&spill_id, idx as i64, chunk])?;
        }
    }

    tx.commit()?;

    Ok(SpillMetadata {
        spill_id,
        total_bytes,
        total_chunks,
    })
}

fn db_spill_has_unindexed(conn: &Connection, spill_id: &str) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM spill_chunks WHERE spill_id = ?1 AND fts = 0)",
        params![spill_id],
        |r| r.get(0),
    )?)
}

fn db_spill_ensure_indexed(conn: &mut Connection, spill_id: &str) -> Result<()> {
    if !db_spill_has_unindexed(conn, spill_id)? {
        return Ok(());
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute(
        "INSERT INTO spill_fts_porter(rowid, content)
         SELECT rowid, content FROM spill_chunks WHERE spill_id = ?1 AND fts = 0",
        params![spill_id],
    )?;
    tx.execute(
        "INSERT INTO spill_fts_trigram(rowid, content)
         SELECT rowid, content FROM spill_chunks WHERE spill_id = ?1 AND fts = 0",
        params![spill_id],
    )?;
    tx.execute(
        "UPDATE spill_chunks SET fts = 1 WHERE spill_id = ?1 AND fts = 0",
        params![spill_id],
    )?;
    tx.commit()?;
    Ok(())
}

/// Chunks spill text exactly as the store does, so callers can rank chunks in memory.
pub fn chunk_spill_text(content: &str) -> Vec<String> {
    chunk_text(content, SPILL_CHUNK_TARGET_BYTES)
}

/// BM25 (k1 = 1.2, b = 0.75) over substring term frequencies; returns chunks with a positive
/// score ordered by score descending then chunk index ascending.
pub fn score_spill_chunks(chunks: &[&str], query: &str) -> Vec<(usize, f64)> {
    const K1: f64 = 1.2;
    const B: f64 = 0.75;
    let mut terms: Vec<String> = Vec::new();
    for t in query.split(|c: char| !c.is_alphanumeric() && c != '_') {
        let t = t.to_ascii_lowercase();
        if t.len() >= 2 && !terms.contains(&t) {
            terms.push(t);
        }
    }
    if terms.is_empty() || chunks.is_empty() {
        return Vec::new();
    }
    let lowered: Vec<String> = chunks.iter().map(|c| c.to_ascii_lowercase()).collect();
    let n = chunks.len() as f64;
    let avg_len = (lowered.iter().map(String::len).sum::<usize>() as f64 / n).max(1.0);
    let mut scores = vec![0.0f64; chunks.len()];
    for term in &terms {
        let tfs: Vec<usize> = lowered
            .iter()
            .map(|c| c.matches(term.as_str()).count())
            .collect();
        let df = tfs.iter().filter(|&&tf| tf > 0).count() as f64;
        if df == 0.0 {
            continue;
        }
        let idf = (1.0 + (n - df + 0.5) / (df + 0.5)).ln();
        for (i, &tf) in tfs.iter().enumerate() {
            if tf == 0 {
                continue;
            }
            let tf = tf as f64;
            let len = lowered[i].len() as f64;
            scores[i] += idf * (tf * (K1 + 1.0)) / (tf + K1 * (1.0 - B + B * len / avg_len));
        }
    }
    let mut ranked: Vec<(usize, f64)> = scores
        .into_iter()
        .enumerate()
        .filter(|(_, s)| *s > 0.0)
        .collect();
    ranked.sort_by(|a, b| {
        b.1.partial_cmp(&a.1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.0.cmp(&b.0))
    });
    ranked
}

fn build_porter_fts_query(raw: &str) -> Option<String> {
    let terms: Vec<String> = raw
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|s| !s.is_empty())
        .map(|s| format!("\"{}\"", s.replace('"', "")))
        .collect();
    if terms.is_empty() {
        None
    } else {
        Some(terms.join(" OR "))
    }
}

fn build_trigram_fts_query(raw: &str) -> Option<String> {
    let terms: Vec<String> = raw
        .split_whitespace()
        .map(|s| s.trim_matches('"'))
        .filter(|s| s.chars().count() >= 3)
        .map(|s| format!("\"{}\"", s.replace('"', "")))
        .collect();
    if terms.is_empty() {
        None
    } else {
        Some(terms.join(" OR "))
    }
}

fn db_spill_query(
    conn: &Connection,
    spill_id: &str,
    query: Option<&str>,
    offset: usize,
    limit: usize,
) -> Result<SpillPage> {
    let limit = limit.clamp(1, 50);
    let total_chunks: Option<i64> = conn
        .query_row(
            "SELECT total_chunks FROM spills WHERE spill_id = ?1",
            params![spill_id],
            |row| row.get(0),
        )
        .optional()?;
    let total_chunks =
        total_chunks.ok_or_else(|| anyhow::anyhow!("unknown spill_id: {spill_id}"))? as usize;

    let trimmed_query = query.map(str::trim).filter(|q| !q.is_empty());
    let Some(q) = trimmed_query else {
        let mut stmt = conn.prepare(
            "SELECT chunk_index, content FROM spill_chunks
             WHERE spill_id = ?1
             ORDER BY chunk_index ASC
             LIMIT ?2 OFFSET ?3",
        )?;
        let rows = stmt.query_map(params![spill_id, limit as i64, offset as i64], |row| {
            Ok(SpillChunkView {
                chunk_index: row.get::<_, i64>(0)? as usize,
                score: 1.0,
                content: row.get(1)?,
            })
        })?;
        let mut chunks = Vec::new();
        for r in rows {
            chunks.push(r?);
        }
        return Ok(SpillPage {
            spill_id: spill_id.to_string(),
            total_chunks,
            offset,
            chunks,
        });
    };

    let has_unindexed = db_spill_has_unindexed(conn, spill_id)?;

    let mut rrf_scores: HashMap<usize, f64> = HashMap::new();

    if has_unindexed {
        let mut stmt = conn.prepare(
            "SELECT chunk_index, content FROM spill_chunks WHERE spill_id = ?1 ORDER BY chunk_index ASC",
        )?;
        let rows = stmt.query_map(params![spill_id], |row| {
            Ok((row.get::<_, i64>(0)? as usize, row.get::<_, String>(1)?))
        })?;
        let mut indexes = Vec::new();
        let mut contents = Vec::new();
        for r in rows {
            let (idx, content) = r?;
            indexes.push(idx);
            contents.push(content);
        }
        let refs: Vec<&str> = contents.iter().map(String::as_str).collect();
        let ranked = score_spill_chunks(&refs, q);
        if !ranked.is_empty() {
            let page_slice = ranked.into_iter().skip(offset).take(limit);
            let chunks = page_slice
                .map(|(pos, score)| SpillChunkView {
                    chunk_index: indexes[pos],
                    score,
                    content: contents[pos].clone(),
                })
                .collect();
            return Ok(SpillPage {
                spill_id: spill_id.to_string(),
                total_chunks,
                offset,
                chunks,
            });
        }
    } else {
        let bounds: Option<(i64, i64)> = conn
            .query_row(
                "SELECT MIN(rowid), MAX(rowid) FROM spill_chunks WHERE spill_id = ?1",
                params![spill_id],
                |r| Ok((r.get::<_, Option<i64>>(0)?, r.get::<_, Option<i64>>(1)?)),
            )
            .ok()
            .and_then(|(lo, hi)| lo.zip(hi));
        if let Some((lo, hi)) = bounds {
            // Dual-tokenizer FTS5 (Porter + Trigram) Reciprocal Rank Fusion (RRF).
            if let Some(porter_q) = build_porter_fts_query(q)
                && let Ok(mut stmt) = conn.prepare(
                    "SELECT sc.chunk_index
                     FROM spill_fts_porter
                     JOIN spill_chunks sc ON sc.rowid = spill_fts_porter.rowid
                     WHERE sc.spill_id = ?1 AND spill_fts_porter MATCH ?2
                       AND spill_fts_porter.rowid BETWEEN ?3 AND ?4
                     ORDER BY bm25(spill_fts_porter)
                     LIMIT 100",
                )
                && let Ok(rows) = stmt.query_map(params![spill_id, &porter_q, lo, hi], |row| {
                    row.get::<_, i64>(0).map(|v| v as usize)
                })
            {
                for (rank, idx_res) in rows.enumerate() {
                    if let Ok(idx) = idx_res {
                        *rrf_scores.entry(idx).or_insert(0.0) += 1.0 / (RRF_K + (rank + 1) as f64);
                    }
                }
            }

            if let Some(trigram_q) = build_trigram_fts_query(q)
                && let Ok(mut stmt) = conn.prepare(
                    "SELECT sc.chunk_index
                     FROM spill_fts_trigram
                     JOIN spill_chunks sc ON sc.rowid = spill_fts_trigram.rowid
                     WHERE sc.spill_id = ?1 AND spill_fts_trigram MATCH ?2
                       AND spill_fts_trigram.rowid BETWEEN ?3 AND ?4
                     ORDER BY bm25(spill_fts_trigram)
                     LIMIT 100",
                )
                && let Ok(rows) = stmt.query_map(params![spill_id, &trigram_q, lo, hi], |row| {
                    row.get::<_, i64>(0).map(|v| v as usize)
                })
            {
                for (rank, idx_res) in rows.enumerate() {
                    if let Ok(idx) = idx_res {
                        *rrf_scores.entry(idx).or_insert(0.0) += 1.0 / (RRF_K + (rank + 1) as f64);
                    }
                }
            }
        }
    }

    // Fallback substring match for short (<3 char) or punctuation queries if FTS returned nothing.
    if rrf_scores.is_empty() {
        let needle = q.to_ascii_lowercase();
        let mut stmt = conn.prepare(
            "SELECT chunk_index, content FROM spill_chunks WHERE spill_id = ?1 ORDER BY chunk_index ASC",
        )?;
        let rows = stmt.query_map(params![spill_id], |row| {
            Ok((row.get::<_, i64>(0)? as usize, row.get::<_, String>(1)?))
        })?;
        for r in rows {
            let (idx, content) = r?;
            if content.to_ascii_lowercase().contains(&needle) {
                rrf_scores.insert(idx, 1.0 / (RRF_K + (idx + 1) as f64));
            }
        }
    }

    let mut ranked: Vec<(usize, f64)> = rrf_scores.into_iter().collect();
    ranked.sort_by(|a, b| {
        b.1.partial_cmp(&a.1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.0.cmp(&b.0))
    });

    let page_slice = ranked.into_iter().skip(offset).take(limit);
    let mut chunks = Vec::new();
    for (idx, score) in page_slice {
        if let Some(content) = conn
            .query_row(
                "SELECT content FROM spill_chunks WHERE spill_id = ?1 AND chunk_index = ?2",
                params![spill_id, idx as i64],
                |row| row.get::<_, String>(0),
            )
            .optional()?
        {
            chunks.push(SpillChunkView {
                chunk_index: idx,
                score,
                content,
            });
        }
    }

    Ok(SpillPage {
        spill_id: spill_id.to_string(),
        total_chunks,
        offset,
        chunks,
    })
}

fn digest_file_edges(edges: &[&SemanticEdge]) -> String {
    let mut h = blake3::Hasher::new();
    for e in edges {
        h.update(e.from_symbol.as_bytes());
        h.update(b"\0");
        h.update(&(e.from_line as u64).to_le_bytes());
        h.update(e.to_file.as_bytes());
        h.update(b"\0");
        h.update(e.to_symbol.as_bytes());
        h.update(b"\0");
        h.update(&(e.to_line as u64).to_le_bytes());
        h.update(e.kind.as_str().as_bytes());
        h.update(b"\0");
        h.update(e.source.as_str().as_bytes());
        h.update(b"\0");
        h.update(e.detail.as_bytes());
        h.update(b"\n");
    }
    h.finalize().to_hex()[..32].to_string()
}

fn digest_file_exports(exports: &[&ExportedSymbolSig]) -> String {
    let mut h = blake3::Hasher::new();
    for ex in exports {
        h.update(ex.symbol.as_bytes());
        h.update(b"\0");
        h.update(ex.kind.as_bytes());
        h.update(b"\0");
        h.update(ex.sig_hash.as_bytes());
        h.update(b"\0");
        h.update(&(ex.line as u64).to_le_bytes());
        h.update(b"\n");
    }
    h.finalize().to_hex()[..32].to_string()
}

fn db_semantic_header(
    conn: &Connection,
    worktree_id: &str,
    lang: &str,
) -> Result<Option<(String, String, usize)>> {
    let row: Option<(String, String, i64, i64)> = conn
        .query_row(
            "SELECT config_hash, tree_stamp, edge_count, export_count
             FROM semantic_snapshots
             WHERE worktree_id = ?1 AND lang = ?2",
            params![worktree_id, lang],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    Ok(row.map(|(cfg, tree, ec, exc)| {
        let total = (ec.max(0) as usize).saturating_add(exc.max(0) as usize);
        (cfg, tree, total)
    }))
}

fn db_semantic_save(conn: &mut Connection, snapshot: &SemanticIndexSnapshot) -> Result<()> {
    let now = now_unix_ms();
    let mut edges_by_file: HashMap<&str, Vec<&SemanticEdge>> = HashMap::new();
    for e in &snapshot.edges {
        edges_by_file
            .entry(e.from_file.as_str())
            .or_default()
            .push(e);
    }
    let mut exports_by_file: HashMap<&str, Vec<&ExportedSymbolSig>> = HashMap::new();
    for ex in &snapshot.exports {
        exports_by_file
            .entry(ex.file.as_str())
            .or_default()
            .push(ex);
    }

    let mut all_files: HashSet<&str> =
        HashSet::with_capacity(edges_by_file.len().max(exports_by_file.len()));
    all_files.extend(edges_by_file.keys().copied());
    all_files.extend(exports_by_file.keys().copied());

    let prev_cfg: Option<String> = conn
        .query_row(
            "SELECT config_hash FROM semantic_snapshots WHERE worktree_id = ?1 AND lang = ?2",
            params![&snapshot.worktree_id, &snapshot.lang],
            |r| r.get(0),
        )
        .optional()?;

    let mut existing_stamps: HashMap<String, (String, String)> = HashMap::new();
    if prev_cfg.as_deref() == Some(snapshot.config_hash.as_str()) {
        let mut stmt = conn.prepare(
            "SELECT file, edge_digest, export_digest
             FROM semantic_file_stamps
             WHERE worktree_id = ?1 AND lang = ?2",
        )?;
        let rows = stmt.query_map(params![&snapshot.worktree_id, &snapshot.lang], |r| {
            Ok((
                r.get::<_, String>(0)?,
                (r.get::<_, String>(1)?, r.get::<_, String>(2)?),
            ))
        })?;
        for r in rows {
            let (f, pair) = r?;
            existing_stamps.insert(f, pair);
        }
    }

    let can_incremental =
        prev_cfg.as_deref() == Some(snapshot.config_hash.as_str()) && !existing_stamps.is_empty();

    let tx = conn.transaction()?;
    if can_incremental {
        let mut del_edges = tx.prepare(
            "DELETE FROM semantic_edges WHERE worktree_id = ?1 AND lang = ?2 AND from_file = ?3",
        )?;
        let mut del_exports = tx.prepare(
            "DELETE FROM semantic_exports WHERE worktree_id = ?1 AND lang = ?2 AND file = ?3",
        )?;
        let mut del_stamp = tx.prepare(
            "DELETE FROM semantic_file_stamps WHERE worktree_id = ?1 AND lang = ?2 AND file = ?3",
        )?;
        let mut upsert_stamp = tx.prepare(
            "INSERT INTO semantic_file_stamps(worktree_id, lang, file, edge_digest, export_digest)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(worktree_id, lang, file) DO UPDATE SET
                edge_digest = excluded.edge_digest,
                export_digest = excluded.export_digest",
        )?;
        let mut ins_edge = tx.prepare(
            "INSERT INTO semantic_edges(
                worktree_id, lang, from_file, from_symbol, from_line,
                to_file, to_symbol, to_symbol_tail, to_line,
                edge_kind, edge_source, detail
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        )?;
        let mut ins_export = tx.prepare(
            "INSERT INTO semantic_exports(
                worktree_id, lang, file, symbol, symbol_tail, kind, signature, sig_hash, line
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )?;

        for old_file in existing_stamps.keys() {
            if !all_files.contains(old_file.as_str()) {
                del_edges.execute(params![&snapshot.worktree_id, &snapshot.lang, old_file])?;
                del_exports.execute(params![&snapshot.worktree_id, &snapshot.lang, old_file])?;
                del_stamp.execute(params![&snapshot.worktree_id, &snapshot.lang, old_file])?;
            }
        }

        for &file in &all_files {
            let f_edges = edges_by_file.get(file).map(Vec::as_slice).unwrap_or(&[]);
            let f_exports = exports_by_file.get(file).map(Vec::as_slice).unwrap_or(&[]);
            let ed_dig = digest_file_edges(f_edges);
            let ex_dig = digest_file_exports(f_exports);
            let old = existing_stamps.get(file);
            let edges_same = old.is_some_and(|(oe, _)| oe == &ed_dig);
            let exports_same = old.is_some_and(|(_, ox)| ox == &ex_dig);
            if edges_same && exports_same {
                continue;
            }
            if !edges_same {
                del_edges.execute(params![&snapshot.worktree_id, &snapshot.lang, file])?;
                for e in f_edges {
                    ins_edge.execute(params![
                        &snapshot.worktree_id,
                        &snapshot.lang,
                        &e.from_file,
                        &e.from_symbol,
                        e.from_line as i64,
                        &e.to_file,
                        &e.to_symbol,
                        symbol_tail_name(&e.to_symbol),
                        e.to_line as i64,
                        e.kind.as_str(),
                        e.source.as_str(),
                        &e.detail,
                    ])?;
                }
            }
            if !exports_same {
                del_exports.execute(params![&snapshot.worktree_id, &snapshot.lang, file])?;
                for ex in f_exports {
                    ins_export.execute(params![
                        &snapshot.worktree_id,
                        &snapshot.lang,
                        &ex.file,
                        &ex.symbol,
                        symbol_tail_name(&ex.symbol),
                        &ex.kind,
                        &ex.signature,
                        &ex.sig_hash,
                        ex.line as i64,
                    ])?;
                }
            }
            upsert_stamp.execute(params![
                &snapshot.worktree_id,
                &snapshot.lang,
                file,
                &ed_dig,
                &ex_dig,
            ])?;
        }
    } else {
        tx.execute(
            "DELETE FROM semantic_edges WHERE worktree_id = ?1 AND lang = ?2",
            params![&snapshot.worktree_id, &snapshot.lang],
        )?;
        tx.execute(
            "DELETE FROM semantic_exports WHERE worktree_id = ?1 AND lang = ?2",
            params![&snapshot.worktree_id, &snapshot.lang],
        )?;
        tx.execute(
            "DELETE FROM semantic_file_stamps WHERE worktree_id = ?1 AND lang = ?2",
            params![&snapshot.worktree_id, &snapshot.lang],
        )?;
        {
            let mut ins_edge = tx.prepare(
                "INSERT INTO semantic_edges(
                    worktree_id, lang, from_file, from_symbol, from_line,
                    to_file, to_symbol, to_symbol_tail, to_line,
                    edge_kind, edge_source, detail
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            )?;
            for e in &snapshot.edges {
                ins_edge.execute(params![
                    &snapshot.worktree_id,
                    &snapshot.lang,
                    &e.from_file,
                    &e.from_symbol,
                    e.from_line as i64,
                    &e.to_file,
                    &e.to_symbol,
                    symbol_tail_name(&e.to_symbol),
                    e.to_line as i64,
                    e.kind.as_str(),
                    e.source.as_str(),
                    &e.detail,
                ])?;
            }
        }
        {
            let mut ins_export = tx.prepare(
                "INSERT INTO semantic_exports(
                    worktree_id, lang, file, symbol, symbol_tail, kind, signature, sig_hash, line
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            )?;
            for ex in &snapshot.exports {
                ins_export.execute(params![
                    &snapshot.worktree_id,
                    &snapshot.lang,
                    &ex.file,
                    &ex.symbol,
                    symbol_tail_name(&ex.symbol),
                    &ex.kind,
                    &ex.signature,
                    &ex.sig_hash,
                    ex.line as i64,
                ])?;
            }
        }
        {
            let mut ins_stamp = tx.prepare(
                "INSERT INTO semantic_file_stamps(worktree_id, lang, file, edge_digest, export_digest)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            for &file in &all_files {
                let f_edges = edges_by_file.get(file).map(Vec::as_slice).unwrap_or(&[]);
                let f_exports = exports_by_file.get(file).map(Vec::as_slice).unwrap_or(&[]);
                ins_stamp.execute(params![
                    &snapshot.worktree_id,
                    &snapshot.lang,
                    file,
                    digest_file_edges(f_edges),
                    digest_file_exports(f_exports),
                ])?;
            }
        }
    }

    let registered_root = lookup_registered_worktree_root(&tx, &snapshot.worktree_id);
    tx.execute(
        "INSERT INTO semantic_snapshots(
            worktree_id, lang, config_hash, tree_stamp, edge_count, export_count, updated_at, worktree_root
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT(worktree_id, lang) DO UPDATE SET
            config_hash = excluded.config_hash,
            tree_stamp = excluded.tree_stamp,
            edge_count = excluded.edge_count,
            export_count = excluded.export_count,
            updated_at = excluded.updated_at,
            worktree_root = COALESCE(excluded.worktree_root, semantic_snapshots.worktree_root)",
        params![
            &snapshot.worktree_id,
            &snapshot.lang,
            &snapshot.config_hash,
            &snapshot.tree_stamp,
            snapshot.edges.len() as i64,
            snapshot.exports.len() as i64,
            now,
            registered_root,
        ],
    )?;

    tx.commit()?;
    Ok(())
}

fn db_semantic_apply_delta(
    conn: &mut Connection,
    delta: &SemanticDeltaUpdate,
) -> Result<Option<Vec<ExportedSymbolSig>>> {
    let now = now_unix_ms();
    let tx = conn.transaction()?;
    let meta: Option<(String, String, i64, i64)> = tx
        .query_row(
            "SELECT config_hash, tree_stamp, edge_count, export_count
             FROM semantic_snapshots
             WHERE worktree_id = ?1 AND lang = ?2",
            params![&delta.worktree_id, &delta.lang],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((saved_cfg, saved_stamp, mut edge_count, mut export_count)) = meta else {
        return Ok(None);
    };
    if saved_cfg != delta.config_hash || saved_stamp != delta.prev_tree_stamp {
        return Ok(None);
    }

    let mut touched_files: Vec<&str> =
        Vec::with_capacity(delta.dirty_files.len() + delta.removed_files.len());
    for f in &delta.dirty_files {
        touched_files.push(f.as_str());
    }
    for f in &delta.removed_files {
        touched_files.push(f.as_str());
    }
    touched_files.sort_unstable();
    touched_files.dedup();

    let mut prev_exports = Vec::new();
    {
        let mut sel_exp = tx.prepare(
            "SELECT file, symbol, kind, signature, sig_hash, line
             FROM semantic_exports
             WHERE worktree_id = ?1 AND lang = ?2 AND file = ?3",
        )?;
        for &f in &touched_files {
            let rows = sel_exp.query_map(params![&delta.worktree_id, &delta.lang, f], |r| {
                Ok(ExportedSymbolSig {
                    file: r.get(0)?,
                    symbol: r.get(1)?,
                    kind: r.get(2)?,
                    signature: r.get(3)?,
                    sig_hash: r.get(4)?,
                    line: r.get::<_, i64>(5)?.max(0) as usize,
                })
            })?;
            for r in rows {
                prev_exports.push(r?);
            }
        }
    }

    {
        let mut del_edges = tx.prepare(
            "DELETE FROM semantic_edges WHERE worktree_id = ?1 AND lang = ?2 AND from_file = ?3",
        )?;
        let mut del_exports = tx.prepare(
            "DELETE FROM semantic_exports WHERE worktree_id = ?1 AND lang = ?2 AND file = ?3",
        )?;
        let mut del_stamp = tx.prepare(
            "DELETE FROM semantic_file_stamps WHERE worktree_id = ?1 AND lang = ?2 AND file = ?3",
        )?;
        for &f in &touched_files {
            let de = del_edges.execute(params![&delta.worktree_id, &delta.lang, f])? as i64;
            let dx = del_exports.execute(params![&delta.worktree_id, &delta.lang, f])? as i64;
            let _ = del_stamp.execute(params![&delta.worktree_id, &delta.lang, f])?;
            edge_count = (edge_count - de).max(0);
            export_count = (export_count - dx).max(0);
        }
    }

    let mut edges_by_file: HashMap<&str, Vec<&SemanticEdge>> = HashMap::new();
    for e in &delta.edges {
        edges_by_file
            .entry(e.from_file.as_str())
            .or_default()
            .push(e);
    }
    let mut exports_by_file: HashMap<&str, Vec<&ExportedSymbolSig>> = HashMap::new();
    for ex in &delta.exports {
        exports_by_file
            .entry(ex.file.as_str())
            .or_default()
            .push(ex);
    }

    {
        let mut ins_edge = tx.prepare(
            "INSERT INTO semantic_edges(
                worktree_id, lang, from_file, from_symbol, from_line,
                to_file, to_symbol, to_symbol_tail, to_line,
                edge_kind, edge_source, detail
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        )?;
        for e in &delta.edges {
            ins_edge.execute(params![
                &delta.worktree_id,
                &delta.lang,
                &e.from_file,
                &e.from_symbol,
                e.from_line as i64,
                &e.to_file,
                &e.to_symbol,
                symbol_tail_name(&e.to_symbol),
                e.to_line as i64,
                e.kind.as_str(),
                e.source.as_str(),
                &e.detail,
            ])?;
        }
        edge_count += delta.edges.len() as i64;
    }

    {
        let mut ins_export = tx.prepare(
            "INSERT INTO semantic_exports(
                worktree_id, lang, file, symbol, symbol_tail, kind, signature, sig_hash, line
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )?;
        for ex in &delta.exports {
            ins_export.execute(params![
                &delta.worktree_id,
                &delta.lang,
                &ex.file,
                &ex.symbol,
                symbol_tail_name(&ex.symbol),
                &ex.kind,
                &ex.signature,
                &ex.sig_hash,
                ex.line as i64,
            ])?;
        }
        export_count += delta.exports.len() as i64;
    }

    {
        let mut upsert_stamp = tx.prepare(
            "INSERT INTO semantic_file_stamps(worktree_id, lang, file, edge_digest, export_digest)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(worktree_id, lang, file) DO UPDATE SET
                edge_digest = excluded.edge_digest,
                export_digest = excluded.export_digest",
        )?;
        for f in &delta.dirty_files {
            let f_edges = edges_by_file
                .get(f.as_str())
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let f_exports = exports_by_file
                .get(f.as_str())
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            if !f_edges.is_empty() || !f_exports.is_empty() {
                upsert_stamp.execute(params![
                    &delta.worktree_id,
                    &delta.lang,
                    f,
                    digest_file_edges(f_edges),
                    digest_file_exports(f_exports),
                ])?;
            }
        }
    }

    tx.execute(
        "UPDATE semantic_snapshots
         SET tree_stamp = ?3, edge_count = ?4, export_count = ?5, updated_at = ?6
         WHERE worktree_id = ?1 AND lang = ?2",
        params![
            &delta.worktree_id,
            &delta.lang,
            &delta.tree_stamp,
            edge_count,
            export_count,
            now
        ],
    )?;

    tx.commit()?;
    Ok(Some(prev_exports))
}

fn norm_db_rel_path(p: &str) -> String {
    p.replace('\\', "/").trim_start_matches("./").to_string()
}

fn db_semantic_impact_subgraph(
    conn: &Connection,
    worktree_id: &str,
    lang: &str,
    symbols: &[String],
    paths: &[String],
    extra_export_files: &[String],
) -> Result<Option<SemanticIndexSnapshot>> {
    let meta: Option<(String, String)> = conn
        .query_row(
            "SELECT config_hash, tree_stamp
             FROM semantic_snapshots
             WHERE worktree_id = ?1 AND lang = ?2",
            params![worktree_id, lang],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((config_hash, tree_stamp)) = meta else {
        return Ok(None);
    };

    let target_paths: BTreeSet<String> = paths
        .iter()
        .map(|p| norm_db_rel_path(p))
        .filter(|p| !p.is_empty())
        .collect();
    let mut seed_tails: BTreeSet<String> = symbols
        .iter()
        .map(|s| symbol_tail_name(s).to_string())
        .filter(|t| !t.is_empty())
        .collect();
    let mut seed_symbols_full: BTreeSet<String> = symbols
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let mut export_files_to_fetch: BTreeSet<String> = target_paths.clone();
    for ef in extra_export_files {
        let nf = norm_db_rel_path(ef);
        if !nf.is_empty() {
            export_files_to_fetch.insert(nf);
        }
    }

    let mut exports: Vec<ExportedSymbolSig> = Vec::new();
    let mut seen_exports: HashSet<(String, String, usize, String)> = HashSet::new();
    let mut push_exp = |ex: ExportedSymbolSig| {
        let k = (
            ex.file.clone(),
            ex.symbol.clone(),
            ex.line,
            ex.sig_hash.clone(),
        );
        if seen_exports.insert(k) {
            exports.push(ex);
        }
    };

    {
        let mut stmt_by_file = conn.prepare(
            "SELECT file, symbol, kind, signature, sig_hash, line
             FROM semantic_exports
             WHERE worktree_id = ?1 AND lang = ?2 AND file = ?3",
        )?;
        for f in &export_files_to_fetch {
            let rows = stmt_by_file.query_map(params![worktree_id, lang, f], |r| {
                Ok(ExportedSymbolSig {
                    file: r.get(0)?,
                    symbol: r.get(1)?,
                    kind: r.get(2)?,
                    signature: r.get(3)?,
                    sig_hash: r.get(4)?,
                    line: r.get::<_, i64>(5)?.max(0) as usize,
                })
            })?;
            for r in rows {
                let ex = r?;
                if target_paths.contains(&norm_db_rel_path(&ex.file)) {
                    let tail = symbol_tail_name(&ex.symbol).to_string();
                    if !tail.is_empty() {
                        seed_tails.insert(tail);
                    }
                    seed_symbols_full.insert(ex.symbol.clone());
                }
                push_exp(ex);
            }
        }
    }

    {
        let mut stmt_by_tail = conn.prepare(
            "SELECT file, symbol, kind, signature, sig_hash, line
             FROM semantic_exports
             WHERE worktree_id = ?1 AND lang = ?2 AND symbol_tail = ?3",
        )?;
        let initial_tails: Vec<String> = seed_tails.iter().cloned().collect();
        for tail in initial_tails {
            let rows = stmt_by_tail.query_map(params![worktree_id, lang, &tail], |r| {
                Ok(ExportedSymbolSig {
                    file: r.get(0)?,
                    symbol: r.get(1)?,
                    kind: r.get(2)?,
                    signature: r.get(3)?,
                    sig_hash: r.get(4)?,
                    line: r.get::<_, i64>(5)?.max(0) as usize,
                })
            })?;
            for r in rows {
                let ex = r?;
                seed_symbols_full.insert(ex.symbol.clone());
                push_exp(ex);
            }
        }
    }

    let mut edges: Vec<SemanticEdge> = Vec::new();
    let mut seen_edges: HashSet<(String, String, usize, String, String, String, String)> =
        HashSet::new();
    let mut push_edge = |e: SemanticEdge| -> bool {
        let k = (
            e.from_file.clone(),
            e.from_symbol.clone(),
            e.from_line,
            e.to_file.clone(),
            e.to_symbol.clone(),
            e.kind.as_str().to_string(),
            e.source.as_str().to_string(),
        );
        if seen_edges.insert(k) {
            edges.push(e);
            true
        } else {
            false
        }
    };

    let map_edge_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<SemanticEdge> {
        let kind_s: String = r.get(6)?;
        let src_s: String = r.get(7)?;
        Ok(SemanticEdge {
            from_file: r.get(0)?,
            from_symbol: r.get(1)?,
            from_line: r.get::<_, i64>(2)?.max(0) as usize,
            to_file: r.get(3)?,
            to_symbol: r.get(4)?,
            to_line: r.get::<_, i64>(5)?.max(0) as usize,
            kind: EdgeKind::from_db_str(&kind_s),
            source: EdgeSource::from_db_str(&src_s),
            detail: r.get(8)?,
        })
    };

    let mut hop1_pairs: BTreeSet<(String, String)> = BTreeSet::new();
    let mut trait_tails: BTreeSet<String> = BTreeSet::new();
    for s in &seed_symbols_full {
        if let Some((prefix, _)) = s.split_once("::") {
            let pt = symbol_tail_name(prefix);
            if !pt.is_empty() {
                trait_tails.insert(pt.to_string());
            }
        }
        let st = symbol_tail_name(s);
        if !st.is_empty() {
            trait_tails.insert(st.to_string());
        }
    }

    // 1-hop by `to_file`
    {
        let mut stmt_to_file = conn.prepare(
            "SELECT from_file, from_symbol, from_line, to_file, to_symbol, to_line, edge_kind, edge_source, detail
             FROM semantic_edges
             WHERE worktree_id = ?1 AND lang = ?2 AND to_file = ?3",
        )?;
        for tf in &target_paths {
            let rows = stmt_to_file.query_map(params![worktree_id, lang, tf], map_edge_row)?;
            for r in rows {
                let e = r?;
                if e.kind == EdgeKind::ImplementsTrait {
                    let tt = symbol_tail_name(&e.to_symbol);
                    if !tt.is_empty() {
                        trait_tails.insert(tt.to_string());
                    }
                }
                let ftail = symbol_tail_name(&e.from_symbol).to_string();
                if !ftail.is_empty() {
                    hop1_pairs.insert((norm_db_rel_path(&e.from_file), ftail));
                }
                push_edge(e);
            }
        }
    }

    // 1-hop by `to_symbol_tail`
    {
        let mut stmt_to_tail = conn.prepare(
            "SELECT from_file, from_symbol, from_line, to_file, to_symbol, to_line, edge_kind, edge_source, detail
             FROM semantic_edges
             WHERE worktree_id = ?1 AND lang = ?2 AND to_symbol_tail = ?3",
        )?;
        for tail in &seed_tails {
            let rows = stmt_to_tail.query_map(params![worktree_id, lang, tail], map_edge_row)?;
            for r in rows {
                let e = r?;
                if e.kind == EdgeKind::ImplementsTrait {
                    let tt = symbol_tail_name(&e.to_symbol);
                    if !tt.is_empty() {
                        trait_tails.insert(tt.to_string());
                    }
                }
                let t_sym = symbol_tail_name(&e.to_symbol);
                if !t_sym.is_empty()
                    && let Some((pref, _)) = e.to_symbol.split_once("::")
                {
                    let pt = symbol_tail_name(pref);
                    if !pt.is_empty() {
                        trait_tails.insert(pt.to_string());
                    }
                }
                let ftail = symbol_tail_name(&e.from_symbol).to_string();
                if !ftail.is_empty() {
                    hop1_pairs.insert((norm_db_rel_path(&e.from_file), ftail));
                }
                push_edge(e);
            }
        }
    }

    // Dynamic trait dispatch candidates (`ImplementsTrait` edges matching `trait_tails`)
    if !trait_tails.is_empty() {
        let mut stmt_traits = conn.prepare(
            "SELECT from_file, from_symbol, from_line, to_file, to_symbol, to_line, edge_kind, edge_source, detail
             FROM semantic_edges
             WHERE worktree_id = ?1 AND lang = ?2 AND edge_kind = 'implements_trait' AND to_symbol_tail = ?3",
        )?;
        for tt in &trait_tails {
            let rows = stmt_traits.query_map(params![worktree_id, lang, tt], map_edge_row)?;
            for r in rows {
                push_edge(r?);
            }
        }
    }

    // 2-hop static callers (`to_file = hop1.from_file AND to_symbol_tail = tail(hop1.from_symbol)`)
    if !hop1_pairs.is_empty() {
        let mut stmt_hop2 = conn.prepare(
            "SELECT from_file, from_symbol, from_line, to_file, to_symbol, to_line, edge_kind, edge_source, detail
             FROM semantic_edges
             WHERE worktree_id = ?1 AND lang = ?2 AND to_file = ?3 AND to_symbol_tail = ?4",
        )?;
        for (hf, htail) in hop1_pairs.into_iter().take(512) {
            let rows =
                stmt_hop2.query_map(params![worktree_id, lang, &hf, &htail], map_edge_row)?;
            for r in rows {
                push_edge(r?);
            }
        }
    }

    Ok(Some(SemanticIndexSnapshot {
        worktree_id: worktree_id.to_string(),
        lang: lang.to_string(),
        config_hash,
        tree_stamp,
        edges,
        exports,
    }))
}

fn db_semantic_load(
    conn: &Connection,
    worktree_id: &str,
    lang: &str,
    config_hash: &str,
    tree_stamp: &str,
) -> Result<Option<SemanticIndexSnapshot>> {
    let meta: Option<(String, String)> = conn
        .query_row(
            "SELECT config_hash, tree_stamp FROM semantic_snapshots WHERE worktree_id = ?1 AND lang = ?2",
            params![worktree_id, lang],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((saved_cfg, saved_stamp)) = meta else {
        return Ok(None);
    };
    if saved_cfg != config_hash || saved_stamp != tree_stamp {
        return Ok(None);
    }

    let mut edges = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT from_file, from_symbol, from_line, to_file, to_symbol, to_line, edge_kind, edge_source, detail
             FROM semantic_edges
             WHERE worktree_id = ?1 AND lang = ?2",
        )?;
        let rows = stmt.query_map(params![worktree_id, lang], |r| {
            let kind_s: String = r.get(6)?;
            let src_s: String = r.get(7)?;
            Ok(SemanticEdge {
                from_file: r.get(0)?,
                from_symbol: r.get(1)?,
                from_line: r.get::<_, i64>(2)?.max(0) as usize,
                to_file: r.get(3)?,
                to_symbol: r.get(4)?,
                to_line: r.get::<_, i64>(5)?.max(0) as usize,
                kind: EdgeKind::from_db_str(&kind_s),
                source: EdgeSource::from_db_str(&src_s),
                detail: r.get(8)?,
            })
        })?;
        for r in rows {
            edges.push(r?);
        }
    }

    let mut exports = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT file, symbol, kind, signature, sig_hash, line
             FROM semantic_exports
             WHERE worktree_id = ?1 AND lang = ?2",
        )?;
        let rows = stmt.query_map(params![worktree_id, lang], |r| {
            Ok(ExportedSymbolSig {
                file: r.get(0)?,
                symbol: r.get(1)?,
                kind: r.get(2)?,
                signature: r.get(3)?,
                sig_hash: r.get(4)?,
                line: r.get::<_, i64>(5)?.max(0) as usize,
            })
        })?;
        for r in rows {
            exports.push(r?);
        }
    }

    Ok(Some(SemanticIndexSnapshot {
        worktree_id: worktree_id.to_string(),
        lang: lang.to_string(),
        config_hash: config_hash.to_string(),
        tree_stamp: tree_stamp.to_string(),
        edges,
        exports,
    }))
}

fn db_semantic_load_latest_exports(
    conn: &Connection,
    worktree_id: &str,
    lang: &str,
) -> Result<Vec<ExportedSymbolSig>> {
    let mut exports = Vec::new();
    let mut stmt = conn.prepare(
        "SELECT file, symbol, kind, signature, sig_hash, line
         FROM semantic_exports
         WHERE worktree_id = ?1 AND lang = ?2",
    )?;
    let rows = stmt.query_map(params![worktree_id, lang], |r| {
        Ok(ExportedSymbolSig {
            file: r.get(0)?,
            symbol: r.get(1)?,
            kind: r.get(2)?,
            signature: r.get(3)?,
            sig_hash: r.get(4)?,
            line: r.get::<_, i64>(5)?.max(0) as usize,
        })
    })?;
    for r in rows {
        exports.push(r?);
    }
    Ok(exports)
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_string();
    }
    if max_chars <= 1 {
        return s.chars().take(max_chars).collect();
    }
    let mut out: String = s.chars().take(max_chars - 1).collect();
    out.push('…');
    out
}

fn db_pending_failure_record(
    conn: &Connection,
    worktree_id: &str,
    symbol: &str,
    file_path: &str,
    error_sig: &str,
) -> Result<()> {
    conn.execute(
        "INSERT INTO pending_test_failures(worktree_id, symbol, file_path, error_sig, failed_at)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(worktree_id, symbol) DO UPDATE SET
            file_path = excluded.file_path,
            error_sig = excluded.error_sig,
            failed_at = excluded.failed_at",
        params![worktree_id, symbol, file_path, error_sig, now_unix_ms()],
    )?;
    Ok(())
}

fn db_pending_failure_resolve(
    conn: &mut Connection,
    worktree_id: &str,
    fix_files: &[String],
    verified_targets: &[String],
) -> Result<Vec<HistoricalFixHint>> {
    let mut pending: Vec<(String, String, String)> = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT symbol, file_path, error_sig FROM pending_test_failures WHERE worktree_id = ?1",
        )?;
        let rows = stmt.query_map(params![worktree_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        for r in rows {
            pending.push(r?);
        }
    }
    if pending.is_empty() {
        return Ok(Vec::new());
    }

    let now = now_unix_ms();
    let files_str = if fix_files.is_empty() {
        "target file".to_string()
    } else {
        fix_files
            .iter()
            .take(3)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ")
    };
    let tests_str = if verified_targets.is_empty() {
        "verify".to_string()
    } else {
        verified_targets
            .iter()
            .take(2)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ")
    };

    let tx = conn.transaction()?;
    let mut created = Vec::new();
    {
        let mut ins = tx.prepare(
            "INSERT INTO historical_fix_clues(worktree_id, symbol, file_path, error_sig, hint, match_basis, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )?;
        for (symbol, file_path, error_sig) in &pending {
            let short_err = truncate_chars(error_sig, 45);
            let raw_hint = format!(
                "{symbol} failed ({short_err}); fixed by updating {files_str} & passing {tests_str}"
            );
            let hint = truncate_chars(&raw_hint, 120);
            let match_basis = format!(
                "worktree={}, symbol={}, error_sig={}",
                &worktree_id[..worktree_id.len().min(8)],
                symbol,
                short_err
            );
            ins.execute(params![
                worktree_id,
                symbol,
                file_path,
                error_sig,
                &hint,
                &match_basis,
                now
            ])?;
            created.push(HistoricalFixHint {
                symbol: symbol.clone(),
                error_sig: error_sig.clone(),
                hint,
                match_basis,
            });
        }
    }
    tx.execute(
        "DELETE FROM pending_test_failures WHERE worktree_id = ?1",
        params![worktree_id],
    )?;
    tx.commit()?;
    Ok(created)
}

fn db_fix_clues_query(
    conn: &Connection,
    worktree_id: Option<&str>,
    symbols: &[String],
    files: &[String],
    error_hint: Option<&str>,
    limit: usize,
) -> Result<Vec<HistoricalFixHint>> {
    let cap = limit.min(2);
    if cap == 0 {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare(
        "SELECT worktree_id, symbol, file_path, error_sig, hint, match_basis
         FROM historical_fix_clues
         ORDER BY created_at DESC, id DESC
         LIMIT 200",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
        ))
    })?;

    let err_needle = error_hint
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let mut scored: Vec<(i32, HistoricalFixHint)> = Vec::new();
    for r in rows {
        let (wt, sym, fp, err_sig, hint, basis) = r?;
        let mut score = 0i32;
        let sym_hit = symbols.iter().any(|q| {
            let ql = q.to_ascii_lowercase();
            let sl = sym.to_ascii_lowercase();
            sl == ql || sl.ends_with(&format!("::{ql}")) || ql.ends_with(&format!("::{sl}"))
        });
        let file_hit = files.iter().any(|f| {
            let fn_norm = f.replace('\\', "/");
            let fp_norm = fp.replace('\\', "/");
            fp_norm == fn_norm || fp_norm.ends_with(&fn_norm)
        });
        let err_hit = err_needle.as_ref().is_some_and(|needle| {
            let el = err_sig.to_ascii_lowercase();
            el.contains(needle) || needle.contains(&el)
        });
        if !sym_hit && !file_hit && !err_hit {
            continue;
        }
        if sym_hit {
            score += 10;
        }
        if file_hit {
            score += 4;
        }
        if err_hit {
            score += 6;
        }
        if worktree_id.is_some_and(|w| w == wt) {
            score += 2;
        }
        let mut matched_reasons = Vec::new();
        if sym_hit {
            matched_reasons.push(format!("symbol={sym}"));
        }
        if file_hit {
            matched_reasons.push(format!("file={fp}"));
        }
        if err_hit {
            matched_reasons.push(format!("error={}", truncate_chars(&err_sig, 32)));
        }
        let full_basis = if basis.is_empty() {
            matched_reasons.join(", ")
        } else {
            basis
        };
        scored.push((
            score,
            HistoricalFixHint {
                symbol: sym,
                error_sig: err_sig,
                hint: truncate_chars(&hint, 120),
                match_basis: full_basis,
            },
        ));
    }

    scored.sort_by_key(|b| std::cmp::Reverse(b.0));
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for (_, item) in scored {
        if seen.insert((item.symbol.clone(), item.hint.clone())) {
            out.push(item);
            if out.len() >= cap {
                break;
            }
        }
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn db_telemetry_record(
    conn: &Connection,
    worktree_id: &str,
    tool: &str,
    saved_read_bytes: u64,
    raw_bytes: u64,
    folded_bytes: u64,
    redaction_count: u64,
    detail: &str,
) -> Result<()> {
    conn.execute(
        "INSERT INTO telemetry_events(ts_ms, worktree_id, tool, saved_read_bytes, raw_bytes, folded_bytes, redaction_count, detail)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            now_unix_ms(),
            worktree_id,
            tool,
            saved_read_bytes as i64,
            raw_bytes as i64,
            folded_bytes as i64,
            redaction_count as i64,
            detail
        ],
    )?;
    Ok(())
}

fn db_telemetry_load(
    conn: &Connection,
    worktree_id: Option<&str>,
    limit: usize,
) -> Result<Vec<TelemetryEvent>> {
    let lim = if limit == 0 { 10_000 } else { limit as i64 };
    let mut out = Vec::new();
    if let Some(wt) = worktree_id {
        let mut stmt = conn.prepare(
            "SELECT id, ts_ms, worktree_id, tool, saved_read_bytes, raw_bytes, folded_bytes, redaction_count, detail
             FROM telemetry_events
             WHERE worktree_id = ?1
             ORDER BY ts_ms DESC, id DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![wt, lim], map_telemetry_row)?;
        for r in rows {
            out.push(r?);
        }
    } else {
        let mut stmt = conn.prepare(
            "SELECT id, ts_ms, worktree_id, tool, saved_read_bytes, raw_bytes, folded_bytes, redaction_count, detail
             FROM telemetry_events
             ORDER BY ts_ms DESC, id DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![lim], map_telemetry_row)?;
        for r in rows {
            out.push(r?);
        }
    }
    Ok(out)
}

fn map_telemetry_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<TelemetryEvent> {
    Ok(TelemetryEvent {
        id: r.get(0)?,
        ts_ms: r.get(1)?,
        worktree_id: r.get(2)?,
        tool: r.get(3)?,
        saved_read_bytes: r.get::<_, i64>(4)?.max(0) as u64,
        raw_bytes: r.get::<_, i64>(5)?.max(0) as u64,
        folded_bytes: r.get::<_, i64>(6)?.max(0) as u64,
        redaction_count: r.get::<_, i64>(7)?.max(0) as u64,
        detail: r.get(8)?,
    })
}

fn db_log_watermark_save(conn: &Connection, wm: &LogWatermark) -> Result<()> {
    let updated_at = if wm.updated_at > 0 {
        wm.updated_at
    } else {
        now_unix_ms()
    };
    conn.execute(
        "INSERT INTO log_watermarks(source_path, byte_offset, file_size, mtime_ms, state_json, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(source_path) DO UPDATE SET
            byte_offset = excluded.byte_offset,
            file_size = excluded.file_size,
            mtime_ms = excluded.mtime_ms,
            state_json = excluded.state_json,
            updated_at = excluded.updated_at",
        params![
            wm.source_path,
            wm.byte_offset as i64,
            wm.file_size as i64,
            wm.mtime_ms,
            wm.state_json,
            updated_at
        ],
    )?;
    Ok(())
}

fn db_log_watermark_load(conn: &Connection, source_path: &str) -> Result<Option<LogWatermark>> {
    let row = conn
        .query_row(
            "SELECT source_path, byte_offset, file_size, mtime_ms, state_json, updated_at
             FROM log_watermarks WHERE source_path = ?1",
            params![source_path],
            |r| {
                Ok(LogWatermark {
                    source_path: r.get(0)?,
                    byte_offset: r.get::<_, i64>(1)?.max(0) as u64,
                    file_size: r.get::<_, i64>(2)?.max(0) as u64,
                    mtime_ms: r.get(3)?,
                    state_json: r.get(4)?,
                    updated_at: r.get(5)?,
                })
            },
        )
        .optional()?;
    Ok(row)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[tokio::test]
    async fn reader_cleanup_reopens_but_shutdown_wakes_waiters_without_reopening() {
        let dir = tempdir().unwrap();
        let store = StoreHandle::open(dir.path().join("olem.db")).unwrap();
        store.kv_put("seed", "ready").await.unwrap();
        assert!(matches!(
            store.try_read_pool(|_| Ok(())).await,
            ReadAttempt::Done(Ok(()))
        ));
        let pool = store.readers.clone();
        tokio::task::spawn_blocking(move || pool.release_all())
            .await
            .unwrap();
        assert!(
            store
                .readers
                .slots
                .iter()
                .all(|slot| slot.lock().unwrap().is_none())
        );
        assert!(matches!(
            store.try_read_pool(|_| Ok(())).await,
            ReadAttempt::Done(Ok(()))
        ));

        let permits = store
            .readers
            .permits
            .clone()
            .acquire_many_owned(READ_POOL_SIZE as u32)
            .await
            .unwrap();
        let read_store = store.clone();
        let waiter = tokio::spawn(async move {
            matches!(
                read_store.try_read_pool(|_| Ok(())).await,
                ReadAttempt::Fallback(_)
            )
        });
        tokio::task::yield_now().await;
        let pool = store.readers.clone();
        let (_, cleanup) = tokio::join!(
            store.shutdown(),
            tokio::task::spawn_blocking(move || pool.release_all())
        );
        cleanup.unwrap();
        assert!(waiter.await.unwrap());
        drop(permits);
        assert!(matches!(
            store.try_read_pool(|_| Ok(())).await,
            ReadAttempt::Fallback(_)
        ));
        assert!(
            store
                .readers
                .slots
                .iter()
                .all(|slot| slot.lock().unwrap().is_none())
        );
    }

    #[tokio::test]
    async fn large_semantic_save_keeps_read_pool_usable() {
        let dir = tempdir().unwrap();
        let store = StoreHandle::open(dir.path().join("olem.db")).unwrap();
        assert!(matches!(
            store.try_read_pool(|_| Ok(())).await,
            ReadAttempt::Done(Ok(()))
        ));
        let exports = (0..200_001)
            .map(|i| ExportedSymbolSig {
                file: "large.rs".into(),
                symbol: format!("symbol_{i}"),
                kind: "fn".into(),
                signature: String::new(),
                sig_hash: String::new(),
                line: i + 1,
            })
            .collect();
        store
            .save_semantic_index(SemanticIndexSnapshot {
                worktree_id: "wt".into(),
                lang: "rust".into(),
                config_hash: "config".into(),
                tree_stamp: "tree".into(),
                edges: vec![],
                exports,
            })
            .await
            .unwrap();
        assert!(matches!(
            store
                .try_read_pool(|conn| Ok(
                    conn.query_row("PRAGMA query_only", [], |row| row.get::<_, i64>(0))?
                ))
                .await,
            ReadAttempt::Done(Ok(1))
        ));
        store.shutdown().await;
    }

    #[test]
    fn reader_waiters_do_not_occupy_blocking_threads() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let dir = tempdir().unwrap();
            let store = StoreHandle::open(dir.path().join("olem.db")).unwrap();
            let permits = store
                .readers
                .permits
                .clone()
                .acquire_many_owned(READ_POOL_SIZE as u32)
                .await
                .unwrap();
            let guards: Vec<_> = store
                .readers
                .slots
                .iter()
                .map(|slot| slot.lock().unwrap())
                .collect();
            let mut reads = Vec::new();
            for _ in 0..32 {
                let store = store.clone();
                reads.push(tokio::spawn(async move { store.kv_get("seed").await }));
            }
            tokio::task::yield_now().await;
            let probe = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                tokio::task::spawn_blocking(|| 42),
            )
            .await;
            drop(guards);
            drop(permits);
            for task in reads {
                task.await.unwrap().unwrap();
            }
            store.shutdown().await;
            assert_eq!(probe.unwrap().unwrap(), 42);
        });
    }

    #[tokio::test]
    async fn indexed_spill_search_bypasses_busy_writer_and_first_search_is_atomic() {
        let dir = tempdir().unwrap();
        let store = StoreHandle::open(dir.path().join("olem.db")).unwrap();
        let spill = store
            .spill_put("test", big_log(1500, 500, "fastneedle"))
            .await
            .unwrap();
        let other_store = StoreHandle::open(store.db_path()).unwrap();
        let mut searches = Vec::new();
        for i in 0..12 {
            let store = if i % 2 == 0 {
                store.clone()
            } else {
                other_store.clone()
            };
            let id = spill.spill_id.clone();
            searches.push(tokio::spawn(async move {
                store.spill_query(id, Some("fastneedle".into()), 0, 1).await
            }));
        }
        for search in searches {
            assert_eq!(search.await.unwrap().unwrap().chunks.len(), 1);
        }
        let conn = Connection::open(store.db_path()).unwrap();
        fts_integrity_ok(&conn);
        let (started_tx, started_rx) = oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let writer_store = store.clone();
        let writer = tokio::spawn(async move {
            writer_store
                .kv_mutate_immediate("blocked", move |_| {
                    let _ = started_tx.send(());
                    release_rx.recv().unwrap();
                    Ok(None)
                })
                .await
        });
        started_rx.await.unwrap();
        let page = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            store.spill_query(&spill.spill_id, Some("fastneedle".into()), 0, 1),
        )
        .await;
        release_tx.send(()).unwrap();
        writer.await.unwrap().unwrap();
        assert_eq!(page.unwrap().unwrap().chunks.len(), 1);
        other_store.shutdown().await;
        store.shutdown().await;
    }

    #[test]
    fn retention_prunes_only_fingerprints_without_live_receipts() {
        let dir = tempdir().unwrap();
        let mut conn = open_and_init_connection(&dir.path().join("olem.db")).unwrap();
        let now = now_unix_ms();
        for (key, value, stamp) in [
            ("op:expired", "{}", 1),
            ("op:older", "{}", now - 100),
            ("op:live", "{}", now),
            ("op_fp:wt:expired", "expired", now),
            ("op_fp:legacy", "older", now),
            ("op_fp:wt:live", "live", 1),
            ("op_fp:orphan", "missing", now),
            ("opXfp:unrelated", "missing", now),
        ] {
            conn.execute(
                "INSERT INTO kv_store VALUES (?1, ?2, ?3)",
                params![key, value, stamp],
            )
            .unwrap();
        }
        let policy = RetentionPolicy {
            max_op_receipts: 1,
            ..Default::default()
        };
        assert_eq!(
            db_maintain_retention(&mut conn, &policy, false)
                .unwrap()
                .op_receipts_deleted,
            2
        );
        assert_eq!(
            db_kv_get(&conn, "op_fp:wt:live").unwrap().as_deref(),
            Some("live")
        );
        assert_eq!(
            db_kv_get(&conn, "opXfp:unrelated").unwrap().as_deref(),
            Some("missing")
        );
        for key in ["op_fp:wt:expired", "op_fp:legacy", "op_fp:orphan"] {
            assert_eq!(db_kv_get(&conn, key).unwrap(), None);
        }
        assert_eq!(
            db_maintain_retention(&mut conn, &policy, false)
                .unwrap()
                .op_receipts_deleted,
            0
        );
    }

    #[test]
    fn maintenance_throttles_across_reopen_and_expires_without_extending_window() {
        let dir = tempdir().unwrap();
        let db = dir.path().join("olem.db");
        let mut conn = open_and_init_connection(&db).unwrap();
        db_ast_put(&conn, "one", "rust", b"ast").unwrap();
        assert_eq!(db_ast_maintain(&mut conn, 0).unwrap().evicted_rows, 1);
        db_ast_put(&conn, "two", "rust", b"ast").unwrap();
        let stamp: i64 = conn
            .query_row(
                "SELECT updated_at FROM kv_store WHERE key = ?1",
                [AST_MAINTENANCE_KEY],
                |r| r.get(0),
            )
            .unwrap();
        db_kv_put(&conn, "op_fp:orphan", "missing").unwrap();
        drop(conn);
        let mut conn = open_and_init_connection(&db).unwrap();
        assert!(db_kv_get(&conn, "op_fp:orphan").unwrap().is_some());
        let cached = db_ast_maintain(&mut conn, 0).unwrap();
        assert_eq!(
            (cached.total_rows, cached.total_bytes, cached.evicted_rows),
            (1, 3, 0)
        );
        assert_eq!(
            conn.query_row(
                "SELECT updated_at FROM kv_store WHERE key = ?1",
                [AST_MAINTENANCE_KEY],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            stamp
        );
        conn.execute(
            "UPDATE kv_store SET updated_at = 0 WHERE key = ?1",
            [AST_MAINTENANCE_KEY],
        )
        .unwrap();
        assert_eq!(db_ast_maintain(&mut conn, 0).unwrap().evicted_rows, 1);
        conn.execute(
            "UPDATE kv_store SET updated_at = 0 WHERE key = ?1",
            [RETENTION_MAINTENANCE_KEY],
        )
        .unwrap();
        drop(conn);
        let conn = open_and_init_connection(&db).unwrap();
        assert!(db_kv_get(&conn, "op_fp:orphan").unwrap().is_none());
    }

    #[tokio::test]
    async fn kv_persists_across_reopen_in_wal_mode() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("olem.db");

        {
            let store = StoreHandle::open(&db_path).unwrap();
            store.kv_put("session_key", "persisted_val").await.unwrap();
            assert_eq!(
                store.kv_get("session_key").await.unwrap().as_deref(),
                Some("persisted_val")
            );
            store.shutdown().await;
        }

        // Reopen to simulate daemon restart
        let store2 = StoreHandle::open(&db_path).unwrap();
        assert_eq!(
            store2.kv_get("session_key").await.unwrap().as_deref(),
            Some("persisted_val")
        );
        store2.shutdown().await;
    }

    #[tokio::test]
    async fn dual_key_ast_cache_separates_ts_and_tsx() {
        let dir = tempdir().unwrap();
        let store = StoreHandle::open(dir.path().join("olem.db")).unwrap();
        let hash = blake3::hash(b"const x = <Foo/>;").to_hex().to_string();
        store
            .ast_put(&hash, "typescript", b"ts-ast".to_vec())
            .await
            .unwrap();
        store
            .ast_put(&hash, "tsx", b"tsx-ast".to_vec())
            .await
            .unwrap();

        assert_eq!(
            store.ast_get(&hash, "typescript").await.unwrap().as_deref(),
            Some(&b"ts-ast"[..])
        );
        assert_eq!(
            store.ast_get(&hash, "tsx").await.unwrap().as_deref(),
            Some(&b"tsx-ast"[..])
        );
        store.shutdown().await;
    }

    #[tokio::test]
    async fn fts5_porter_and_trigram_rrf_retrieves_and_paginates() {
        let dir = tempdir().unwrap();
        let store = StoreHandle::open(dir.path().join("olem.db")).unwrap();

        let mut big = String::new();
        for i in 0..120 {
            big.push_str(&format!(
                "test module::case_{i} ... ok (elapsed 1ms padding padding padding padding)\n"
            ));
        }
        big.push_str(
            "error[E0308]: mismatched types in BillingCalculator::compute_discount_rate\n",
        );
        big.push_str("  --> src/billing/calculator.rs:88:12\n");
        for i in 120..240 {
            big.push_str(&format!(
                "test module::case_{i} ... ok (elapsed 1ms padding padding padding padding)\n"
            ));
        }

        let meta = store.spill_put("verify", &big).await.unwrap();
        assert!(meta.total_chunks > 5);

        // Trigram substring match on identifier fragment + Porter stemming match
        let hit = store
            .spill_query(&meta.spill_id, Some("compute_discount_rate".into()), 0, 3)
            .await
            .unwrap();
        assert!(!hit.chunks.is_empty());
        assert!(
            hit.chunks[0]
                .content
                .contains("BillingCalculator::compute_discount_rate")
        );

        // Sequential pagination without query
        let page0 = store.spill_query(&meta.spill_id, None, 0, 2).await.unwrap();
        let page1 = store.spill_query(&meta.spill_id, None, 2, 2).await.unwrap();
        assert_eq!(page0.chunks.len(), 2);
        assert_eq!(page1.chunks.len(), 2);
        assert_eq!(page0.chunks[0].chunk_index, 0);
        assert_eq!(page1.chunks[0].chunk_index, 2);

        store.shutdown().await;
    }

    #[tokio::test]
    async fn telemetry_and_log_watermarks_roundtrip() {
        let dir = tempdir().unwrap();
        let store = StoreHandle::open(dir.path().join("olem.db")).unwrap();

        store
            .record_telemetry("wt1", "explore", 4200, 12000, 3200, 2, "slice dedup")
            .await
            .unwrap();
        store
            .record_telemetry("wt1", "verify", 0, 18000, 1500, 1, "cargo test")
            .await
            .unwrap();
        let events = store
            .load_telemetry_events(Some("wt1".into()), 10)
            .await
            .unwrap();
        assert_eq!(events.len(), 2);
        let saved_sum: u64 = events.iter().map(|e| e.saved_read_bytes).sum();
        assert_eq!(saved_sum, 4200);

        let wm = LogWatermark {
            source_path: "/tmp/transcript.jsonl".into(),
            byte_offset: 1024,
            file_size: 1024,
            mtime_ms: 1700000000000,
            state_json: "{\"steps\":3}".into(),
            updated_at: 0,
        };
        store.save_log_watermark(wm.clone()).await.unwrap();
        let loaded = store
            .load_log_watermark("/tmp/transcript.jsonl")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(loaded.byte_offset, 1024);
        assert_eq!(loaded.state_json, "{\"steps\":3}");

        store.shutdown().await;
    }

    #[tokio::test]
    async fn kv_put_batch_commits_atomically_and_rolls_back_all_keys_on_trigger_fault() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("olem.db");
        let store = StoreHandle::open(&db_path).unwrap();

        // Normal atomic multi-key upsert
        store
            .kv_put_batch(vec![
                ("op:ok".into(), "rec-ok".into()),
                ("op_fp:wt1:ok".into(), "ok".into()),
            ])
            .await
            .unwrap();
        assert_eq!(
            store.kv_get("op:ok").await.unwrap().as_deref(),
            Some("rec-ok")
        );
        assert_eq!(
            store.kv_get("op_fp:wt1:ok").await.unwrap().as_deref(),
            Some("ok")
        );

        // Trigger failing the second key (`op_fp:`) must roll back the first key (`op:`) too
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TRIGGER fail_fp BEFORE INSERT ON kv_store
                 WHEN NEW.key LIKE 'op_fp:wt1:fail%'
                 BEGIN SELECT RAISE(FAIL, 'injected fp write failure'); END;",
            )
            .unwrap();
        }
        let err = store
            .kv_put_batch(vec![
                ("op:fail-second".into(), "rec-2".into()),
                ("op_fp:wt1:fail-second".into(), "fail-second".into()),
            ])
            .await
            .expect_err("second key fault must fail the batch");
        assert!(err.to_string().contains("injected fp write failure"));
        assert_eq!(store.kv_get("op:fail-second").await.unwrap(), None);
        assert_eq!(store.kv_get("op_fp:wt1:fail-second").await.unwrap(), None);

        // Trigger failing the first key (`op:`) must prevent the second key (`op_fp:`) too
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "DROP TRIGGER fail_fp;
                 CREATE TRIGGER fail_op BEFORE INSERT ON kv_store
                 WHEN NEW.key LIKE 'op:fail%'
                 BEGIN SELECT RAISE(FAIL, 'injected op write failure'); END;",
            )
            .unwrap();
        }
        let err = store
            .kv_put_batch(vec![
                ("op:fail-first".into(), "rec-1".into()),
                ("op_fp:wt1:fail-first".into(), "fail-first".into()),
            ])
            .await
            .expect_err("first key fault must fail the batch");
        assert!(err.to_string().contains("injected op write failure"));
        assert_eq!(store.kv_get("op:fail-first").await.unwrap(), None);
        assert_eq!(store.kv_get("op_fp:wt1:fail-first").await.unwrap(), None);

        store.shutdown().await;
    }

    #[tokio::test]
    async fn kv_mutate_immediate_serializes_concurrent_handles_under_external_write_lock() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("olem.db");
        let s1 = StoreHandle::open(&db_path).unwrap();
        let s2 = StoreHandle::open(&db_path).unwrap();
        s1.kv_put("counter", "0").await.unwrap();

        let ext = Connection::open(&db_path).unwrap();
        ext.execute_batch("BEGIN IMMEDIATE;").unwrap();

        let h1 = {
            let s = s1.clone();
            tokio::spawn(async move {
                s.kv_mutate_immediate("counter", |cur| {
                    let n: u64 = cur.as_deref().unwrap_or("0").parse().unwrap();
                    let next = n + 1;
                    Ok(Some((next.to_string(), vec![])))
                })
                .await
                .unwrap()
                .unwrap()
                .parse::<u64>()
                .unwrap()
            })
        };
        let h2 = {
            let s = s2.clone();
            tokio::spawn(async move {
                s.kv_mutate_immediate("counter", |cur| {
                    let n: u64 = cur.as_deref().unwrap_or("0").parse().unwrap();
                    let next = n + 1;
                    Ok(Some((next.to_string(), vec![])))
                })
                .await
                .unwrap()
                .unwrap()
                .parse::<u64>()
                .unwrap()
            })
        };

        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
        assert!(!h1.is_finished() && !h2.is_finished());

        ext.execute_batch("COMMIT;").unwrap();
        drop(ext);

        let mut got = vec![h1.await.unwrap(), h2.await.unwrap()];
        got.sort();
        assert_eq!(got, vec![1, 2], "BEGIN IMMEDIATE must prevent lost updates");
        assert_eq!(s1.kv_get("counter").await.unwrap().as_deref(), Some("2"));

        s1.shutdown().await;
        s2.shutdown().await;
    }

    #[tokio::test]
    async fn kv_put_batch_try_returns_deferred_busy_quickly_under_external_write_lock_and_restores_timeout()
     {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("olem.db");
        let store = StoreHandle::open(&db).unwrap();
        store.kv_put("existing", "ok").await.unwrap();

        let ext = Connection::open(&db).unwrap();
        ext.execute_batch("BEGIN IMMEDIATE;").unwrap();

        let started = std::time::Instant::now();
        let outcome = store
            .kv_put_batch_try(
                vec![
                    ("op:1".to_string(), "v1".to_string()),
                    ("op_fp:1".to_string(), "1".to_string()),
                ],
                20,
            )
            .await
            .unwrap();
        let elapsed = started.elapsed();
        assert_eq!(outcome, KvWriteOutcome::DeferredBusy);
        assert!(
            elapsed < std::time::Duration::from_millis(300),
            "expected fast DeferredBusy return, took {elapsed:?}"
        );
        // WAL readers remain immediately responsive after DeferredBusy.
        assert_eq!(
            store.kv_get("existing").await.unwrap().as_deref(),
            Some("ok")
        );

        ext.execute_batch("COMMIT;").unwrap();
        drop(ext);

        let after = store
            .kv_put_batch_try(
                vec![
                    ("op:1".to_string(), "v1".to_string()),
                    ("op_fp:1".to_string(), "1".to_string()),
                ],
                20,
            )
            .await
            .unwrap();
        assert_eq!(after, KvWriteOutcome::Written);
        assert_eq!(store.kv_get("op:1").await.unwrap().as_deref(), Some("v1"));

        store.shutdown().await;
    }

    #[tokio::test]
    async fn kv_mutate_immediate_out_of_queue_retry_does_not_block_concurrent_kv_get() {
        let dir = tempdir().unwrap();
        let db = dir.path().join("olem.db");
        let store = StoreHandle::open(&db).unwrap();
        store.kv_put("seed", "ready").await.unwrap();

        let ext = Connection::open(&db).unwrap();
        ext.execute_batch("BEGIN IMMEDIATE;").unwrap();

        // Spawn a `kv_mutate_immediate` call that must wait for the external SQLite write lock.
        let store_for_mutate = store.clone();
        let mutate_task = tokio::spawn(async move {
            store_for_mutate
                .kv_mutate_immediate("counter", |cur| {
                    let n: u64 = cur.and_then(|s| s.parse().ok()).unwrap_or(0);
                    Ok(Some(((n + 1).to_string(), vec![])))
                })
                .await
        });

        // Give `mutate_task` time to enter its retry loop.
        tokio::time::sleep(std::time::Duration::from_millis(60)).await;
        assert!(!mutate_task.is_finished());

        // Concurrent `kv_get` and `kv_put_batch_try` MUST NOT stall behind `mutate_task`!
        let t0 = std::time::Instant::now();
        let read_val = store.kv_get("seed").await.unwrap();
        let read_elapsed = t0.elapsed();
        assert_eq!(read_val.as_deref(), Some("ready"));
        assert!(
            read_elapsed < std::time::Duration::from_millis(120),
            "kv_get stalled behind contended kv_mutate_immediate: {read_elapsed:?}"
        );

        let t1 = std::time::Instant::now();
        let try_out = store
            .kv_put_batch_try(vec![("deferred".into(), "1".into())], 15)
            .await
            .unwrap();
        let try_elapsed = t1.elapsed();
        assert_eq!(try_out, KvWriteOutcome::DeferredBusy);
        assert!(
            try_elapsed < std::time::Duration::from_millis(120),
            "kv_put_batch_try stalled behind contended kv_mutate_immediate: {try_elapsed:?}"
        );

        ext.execute_batch("COMMIT;").unwrap();
        drop(ext);

        let updated = mutate_task.await.unwrap().unwrap();
        assert_eq!(updated.as_deref(), Some("1"));
        assert_eq!(store.kv_get("counter").await.unwrap().as_deref(), Some("1"));

        store.shutdown().await;
    }

    #[tokio::test]
    async fn v2_database_migrates_cleanly_to_v3_preserving_kv_and_telemetry() {
        let dir = tempdir().unwrap();
        let db = dir.path().join("legacy_v2.db");
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute_batch(
                r#"
                PRAGMA journal_mode = WAL;
                PRAGMA user_version = 2;
                CREATE TABLE kv_store (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                INSERT INTO kv_store(key, value, updated_at) VALUES ('keep_me', 'v2_val', 100);
                CREATE TABLE semantic_snapshots (
                    worktree_id TEXT NOT NULL,
                    lang TEXT NOT NULL,
                    config_hash TEXT NOT NULL,
                    tree_stamp TEXT NOT NULL,
                    updated_at INTEGER NOT NULL,
                    PRIMARY KEY (worktree_id, lang)
                );
                CREATE TABLE semantic_edges (
                    worktree_id TEXT NOT NULL,
                    lang TEXT NOT NULL,
                    config_hash TEXT NOT NULL,
                    tree_stamp TEXT NOT NULL,
                    from_file TEXT NOT NULL,
                    from_symbol TEXT NOT NULL,
                    from_line INTEGER NOT NULL,
                    to_file TEXT NOT NULL,
                    to_symbol TEXT NOT NULL,
                    to_line INTEGER NOT NULL,
                    edge_kind TEXT NOT NULL,
                    edge_source TEXT NOT NULL,
                    detail TEXT NOT NULL
                );
                CREATE TABLE semantic_exports (
                    worktree_id TEXT NOT NULL,
                    lang TEXT NOT NULL,
                    config_hash TEXT NOT NULL,
                    tree_stamp TEXT NOT NULL,
                    file TEXT NOT NULL,
                    symbol TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    signature TEXT NOT NULL,
                    sig_hash TEXT NOT NULL,
                    line INTEGER NOT NULL
                );
                "#,
            )
            .unwrap();
        }

        let store = StoreHandle::open(&db).unwrap();
        assert_eq!(
            store.kv_get("keep_me").await.unwrap().as_deref(),
            Some("v2_val")
        );
        let stats = store
            .maintain_retention(RetentionPolicy::default(), false)
            .await
            .unwrap();
        assert_eq!(stats.schema_version, 4);
        store.shutdown().await;
    }

    fn fts_integrity_ok(conn: &Connection) {
        conn.execute(
            "INSERT INTO spill_fts_porter(spill_fts_porter) VALUES('integrity-check')",
            [],
        )
        .expect("porter integrity-check");
        conn.execute(
            "INSERT INTO spill_fts_trigram(spill_fts_trigram) VALUES('integrity-check')",
            [],
        )
        .expect("trigram integrity-check");
    }

    fn count(conn: &Connection, sql: &str) -> i64 {
        conn.query_row(sql, [], |r| r.get(0)).unwrap()
    }

    fn big_log(lines: usize, needle_line: usize, needle: &str) -> String {
        let mut s = String::new();
        for i in 0..lines {
            if i == needle_line {
                s.push_str(&format!(
                    "marker {needle} appears in this single line only\n"
                ));
            } else {
                s.push_str(&format!(
                    "filler line {i:05} lorem ipsum dolor sit amet padding padding padding\n"
                ));
            }
        }
        s
    }

    #[tokio::test]
    async fn v3_spill_database_migrates_to_lazy_indexed_v4() {
        let dir = tempdir().unwrap();
        let db = dir.path().join("legacy_v3.db");
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute_batch(
                r#"
                PRAGMA journal_mode = WAL;
                PRAGMA foreign_keys = ON;
                PRAGMA user_version = 3;
                CREATE TABLE spills (
                    spill_id TEXT PRIMARY KEY,
                    source TEXT NOT NULL,
                    total_bytes INTEGER NOT NULL,
                    total_chunks INTEGER NOT NULL,
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE spill_chunks (
                    spill_id TEXT NOT NULL,
                    chunk_index INTEGER NOT NULL,
                    content TEXT NOT NULL,
                    PRIMARY KEY (spill_id, chunk_index),
                    FOREIGN KEY (spill_id) REFERENCES spills(spill_id) ON DELETE CASCADE
                );
                CREATE VIRTUAL TABLE spill_fts_porter USING fts5(
                    content, content='spill_chunks', content_rowid='rowid',
                    tokenize = 'porter unicode61'
                );
                CREATE VIRTUAL TABLE spill_fts_trigram USING fts5(
                    content, content='spill_chunks', content_rowid='rowid',
                    tokenize = 'trigram'
                );
                CREATE TRIGGER trg_spill_chunks_ai AFTER INSERT ON spill_chunks BEGIN
                    INSERT INTO spill_fts_porter(rowid, content) VALUES (new.rowid, new.content);
                    INSERT INTO spill_fts_trigram(rowid, content) VALUES (new.rowid, new.content);
                END;
                CREATE TRIGGER trg_spill_chunks_ad AFTER DELETE ON spill_chunks BEGIN
                    INSERT INTO spill_fts_porter(spill_fts_porter, rowid, content) VALUES ('delete', old.rowid, old.content);
                    INSERT INTO spill_fts_trigram(spill_fts_trigram, rowid, content) VALUES ('delete', old.rowid, old.content);
                END;
                CREATE TRIGGER trg_spill_chunks_au AFTER UPDATE ON spill_chunks BEGIN
                    INSERT INTO spill_fts_porter(spill_fts_porter, rowid, content) VALUES ('delete', old.rowid, old.content);
                    INSERT INTO spill_fts_trigram(spill_fts_trigram, rowid, content) VALUES ('delete', old.rowid, old.content);
                    INSERT INTO spill_fts_porter(rowid, content) VALUES (new.rowid, new.content);
                    INSERT INTO spill_fts_trigram(rowid, content) VALUES (new.rowid, new.content);
                END;
                INSERT INTO spills VALUES ('spill-old000001', 'verify', 30, 2, CAST(strftime('%s','now') AS INTEGER) * 1000);
                INSERT INTO spill_chunks VALUES ('spill-old000001', 0, 'alpha chunk about widgets');
                INSERT INTO spill_chunks VALUES ('spill-old000001', 1, 'beta chunk zebraquux here');
                INSERT INTO spills VALUES ('spill-old000002', 'verify', 20, 1, CAST(strftime('%s','now') AS INTEGER) * 1000);
                INSERT INTO spill_chunks VALUES ('spill-old000002', 0, 'gamma only chunk');
                "#,
            )
            .unwrap();
        }

        let store = StoreHandle::open(&db).unwrap();
        {
            let conn = Connection::open(&db).unwrap();
            assert_eq!(count(&conn, "PRAGMA user_version"), 4);
            assert_eq!(
                count(
                    &conn,
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND name IN ('trg_spill_chunks_ai','trg_spill_chunks_au')"
                ),
                0
            );
            assert_eq!(
                count(&conn, "SELECT COUNT(*) FROM spill_chunks WHERE fts != 0"),
                0
            );
            fts_integrity_ok(&conn);
        }

        let page = store
            .spill_query("spill-old000001", Some("zebraquux".into()), 0, 3)
            .await
            .unwrap();
        assert_eq!(page.chunks.first().map(|c| c.chunk_index), Some(1));
        {
            let conn = Connection::open(&db).unwrap();
            assert_eq!(
                count(
                    &conn,
                    "SELECT COUNT(*) FROM spill_chunks WHERE spill_id='spill-old000001' AND fts = 1"
                ),
                2
            );
            fts_integrity_ok(&conn);
        }

        let conn = Connection::open(&db).unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        conn.execute("DELETE FROM spills WHERE spill_id = 'spill-old000001'", [])
            .unwrap();
        fts_integrity_ok(&conn);
        conn.execute("DELETE FROM spills WHERE spill_id = 'spill-old000002'", [])
            .unwrap();
        fts_integrity_ok(&conn);
        store.shutdown().await;
    }

    #[tokio::test]
    async fn spill_put_dedupes_by_content_hash_and_source() {
        let dir = tempdir().unwrap();
        let store = StoreHandle::open(dir.path().join("olem.db")).unwrap();
        let text = big_log(80, 40, "dedupetoken");
        let a = store.spill_put("verify", &text).await.unwrap();
        {
            let conn = Connection::open(store.db_path()).unwrap();
            conn.execute("UPDATE spills SET created_at = 1", [])
                .unwrap();
        }
        let b = store.spill_put("verify", &text).await.unwrap();
        assert_eq!(a.spill_id, b.spill_id);
        assert_eq!(a.total_chunks, b.total_chunks);
        assert_eq!(a.total_bytes, b.total_bytes);
        assert!(a.spill_id.starts_with("spill-") && a.spill_id.len() == 18);

        let c = store.spill_put("explore", &text).await.unwrap();
        assert_ne!(a.spill_id, c.spill_id);
        let d = store
            .spill_put("verify", &big_log(80, 41, "dedupetoken"))
            .await
            .unwrap();
        assert_ne!(a.spill_id, d.spill_id);
        assert_ne!(c.spill_id, d.spill_id);

        let conn = Connection::open(store.db_path()).unwrap();
        assert_eq!(count(&conn, "SELECT COUNT(*) FROM spills"), 3);
        assert_eq!(
            count(
                &conn,
                &format!(
                    "SELECT COUNT(*) FROM spill_chunks WHERE spill_id = '{}'",
                    a.spill_id
                )
            ),
            a.total_chunks as i64
        );
        assert!(
            count(
                &conn,
                &format!(
                    "SELECT created_at FROM spills WHERE spill_id = '{}'",
                    a.spill_id
                )
            ) > 1
        );
        store.shutdown().await;
    }

    #[tokio::test]
    async fn spill_chunks_are_indexed_lazily_per_spill_on_first_text_query() {
        let dir = tempdir().unwrap();
        let store = StoreHandle::open(dir.path().join("olem.db")).unwrap();
        let first = store
            .spill_put("verify", &big_log(2500, 1200, "lazytokenalpha"))
            .await
            .unwrap();
        let second = store
            .spill_put("verify", &big_log(2500, 1300, "lazytokenbeta"))
            .await
            .unwrap();
        assert!(first.total_chunks > 10);

        let conn = Connection::open(store.db_path()).unwrap();
        assert_eq!(
            count(&conn, "SELECT COUNT(*) FROM spill_fts_porter_docsize"),
            0
        );
        assert_eq!(
            count(&conn, "SELECT COUNT(*) FROM spill_fts_trigram_docsize"),
            0
        );
        assert_eq!(
            count(&conn, "SELECT COUNT(*) FROM spill_chunks WHERE fts != 0"),
            0
        );

        store
            .spill_query(&first.spill_id, Some("lazytokenalpha".into()), 0, 2)
            .await
            .unwrap();
        let n = first.total_chunks as i64;
        assert_eq!(
            count(
                &conn,
                &format!(
                    "SELECT COUNT(*) FROM spill_chunks WHERE spill_id='{}' AND fts = 1",
                    first.spill_id
                )
            ),
            n
        );
        assert_eq!(
            count(&conn, "SELECT COUNT(*) FROM spill_fts_porter_docsize"),
            n
        );
        assert_eq!(
            count(&conn, "SELECT COUNT(*) FROM spill_fts_trigram_docsize"),
            n
        );
        assert_eq!(
            count(
                &conn,
                &format!(
                    "SELECT COUNT(*) FROM spill_chunks WHERE spill_id='{}' AND fts = 1",
                    second.spill_id
                )
            ),
            0
        );
        fts_integrity_ok(&conn);
        store.shutdown().await;
    }

    #[tokio::test]
    async fn unique_token_chunk_ranks_first_in_fts_in_memory_and_scorer_paths() {
        let dir = tempdir().unwrap();
        let store = StoreHandle::open(dir.path().join("olem.db")).unwrap();
        let text = big_log(1500, 900, "zxqvuniquetoken");
        let chunks = chunk_spill_text(&text);
        assert!(chunks.len() >= 40);
        let k = chunks
            .iter()
            .position(|c| c.contains("zxqvuniquetoken"))
            .unwrap();

        let refs: Vec<&str> = chunks.iter().map(String::as_str).collect();
        let ranked = score_spill_chunks(&refs, "zxqvuniquetoken");
        assert_eq!(ranked.first().map(|r| r.0), Some(k));
        assert_eq!(ranked.len(), 1);
        assert!(score_spill_chunks(&refs, "nonexistentterm_qq").is_empty());

        let indexed = store.spill_put("verify", &text).await.unwrap();
        let page = store
            .spill_query(&indexed.spill_id, Some("zxqvuniquetoken".into()), 0, 3)
            .await
            .unwrap();
        assert_eq!(page.chunks.first().map(|c| c.chunk_index), Some(k));

        let never_indexed = store
            .spill_put(
                "explore",
                &big_log(1500, 900, "zxqvuniquetoken").replace("filler", "other"),
            )
            .await
            .unwrap();
        let page = query_spill_readonly(
            store.db_path(),
            &never_indexed.spill_id,
            Some("zxqvuniquetoken"),
            0,
            3,
        )
        .unwrap();
        assert_eq!(page.chunks.first().map(|c| c.chunk_index), Some(k));
        let conn = Connection::open(store.db_path()).unwrap();
        assert_eq!(
            count(
                &conn,
                &format!(
                    "SELECT COUNT(*) FROM spill_chunks WHERE spill_id='{}' AND fts = 1",
                    never_indexed.spill_id
                )
            ),
            0
        );
        store.shutdown().await;
    }

    #[tokio::test]
    async fn retention_deletes_indexed_and_unindexed_spills_without_corrupting_fts() {
        let dir = tempdir().unwrap();
        let store = StoreHandle::open(dir.path().join("olem.db")).unwrap();
        let mut ids = Vec::new();
        for i in 0..6 {
            let meta = store
                .spill_put("verify", &big_log(300, 100 + i, &format!("retaintoken{i}")))
                .await
                .unwrap();
            if i % 2 == 0 {
                store
                    .spill_query(&meta.spill_id, Some(format!("retaintoken{i}")), 0, 1)
                    .await
                    .unwrap();
            }
            ids.push(meta.spill_id);
            tokio::time::sleep(std::time::Duration::from_millis(3)).await;
        }
        let policy = RetentionPolicy {
            max_spills: 2,
            ..RetentionPolicy::default()
        };
        let stats = store.maintain_retention(policy, false).await.unwrap();
        assert_eq!(stats.spills_deleted, 4);

        let conn = Connection::open(store.db_path()).unwrap();
        fts_integrity_ok(&conn);
        assert_eq!(count(&conn, "SELECT COUNT(*) FROM spills"), 2);
        let page = store
            .spill_query(&ids[5], Some("retaintoken5".into()), 0, 2)
            .await
            .unwrap();
        assert!(!page.chunks.is_empty());
        let page = store
            .spill_query(&ids[4], Some("retaintoken4".into()), 0, 2)
            .await
            .unwrap();
        assert!(!page.chunks.is_empty());
        fts_integrity_ok(&conn);
        store.shutdown().await;
    }

    #[tokio::test]
    async fn record_telemetry_nowait_returns_immediately_and_row_lands_shortly_after() {
        let dir = tempdir().unwrap();
        let store = StoreHandle::open(dir.path().join("olem.db")).unwrap();
        store.record_telemetry_nowait("wt-nowait", "explore", 1, 2, 3, 4, "nowait");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let events = store
                .load_telemetry_events(Some("wt-nowait".into()), 10)
                .await
                .unwrap();
            if events.iter().any(|e| e.tool == "explore") {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "telemetry row never landed"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        store.shutdown().await;
    }

    #[tokio::test]
    async fn spill_query_singleflight_coalesces_concurrent_first_time_indexing() {
        let dir = tempdir().unwrap();
        let store = StoreHandle::open(dir.path().join("olem.db")).unwrap();
        let spill = store
            .spill_put("verify", big_log(1200, 600, "singleflightneedle"))
            .await
            .unwrap();

        // Hold the writer thread briefly so all 16 concurrent queries enter the singleflight map
        // before the leader's `SpillEnsureIndexed` finishes.
        let (started_tx, started_rx) = oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let blocker_store = store.clone();
        let blocker = tokio::spawn(async move {
            blocker_store
                .kv_mutate_immediate("sf-gate", move |_| {
                    let _ = started_tx.send(());
                    release_rx.recv().unwrap();
                    Ok(None)
                })
                .await
        });
        started_rx.await.unwrap();

        let barrier = Arc::new(tokio::sync::Barrier::new(16));
        let mut tasks = Vec::new();
        for _ in 0..16 {
            let s = store.clone();
            let id = spill.spill_id.clone();
            let b = Arc::clone(&barrier);
            tasks.push(tokio::spawn(async move {
                b.wait().await;
                s.spill_query(id, Some("singleflightneedle".into()), 0, 2)
                    .await
            }));
        }

        // Give all 16 tasks time to observe unindexed state and join singleflight.
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        release_tx.send(()).unwrap();
        blocker.await.unwrap().unwrap();

        for t in tasks {
            let page = t.await.unwrap().unwrap();
            assert!(!page.chunks.is_empty());
        }
        assert_eq!(
            store.spill_ensure_indexed_enqueued.load(Ordering::Relaxed),
            1,
            "concurrent first-time queries on an unindexed spill must enqueue only 1 SpillEnsureIndexed"
        );
        let conn = Connection::open(store.db_path()).unwrap();
        fts_integrity_ok(&conn);
        store.shutdown().await;
    }

    #[tokio::test]
    async fn writer_queue_byte_budget_applies_backpressure_and_clamps_oversized_payloads() {
        assert_eq!(WRITER_QUEUE_MAX_BYTES, 64 * 1024 * 1024);
        let dir = tempdir().unwrap();
        let store = StoreHandle::open_with_write_budget(dir.path().join("olem.db"), 256).unwrap();

        let (started_tx, started_rx) = oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let gate_store = store.clone();
        let gate = tokio::spawn(async move {
            gate_store
                .kv_mutate_immediate("budget-gate", move |_| {
                    let _ = started_tx.send(());
                    release_rx.recv().unwrap();
                    Ok(None)
                })
                .await
        });
        started_rx.await.unwrap();

        // Queue one 200-byte write (fits in 256-byte budget).
        let s1 = store.clone();
        let w1 = tokio::spawn(async move { s1.kv_put("k1", "a".repeat(200)).await });
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        assert!(
            store.write_byte_budget.available_permits() < 100,
            "queued write should consume byte-budget permits"
        );

        // Second 200-byte write must wait on the semaphore until the writer processes w1.
        let s2 = store.clone();
        let w2 = tokio::spawn(async move { s2.kv_put("k2", "b".repeat(200)).await });
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        assert!(!w2.is_finished());

        release_tx.send(()).unwrap();
        gate.await.unwrap().unwrap();
        w1.await.unwrap().unwrap();
        w2.await.unwrap().unwrap();
        assert_eq!(store.write_byte_budget.available_permits(), 256);

        // Single payload larger than total budget (1024 > 256) clamps to 256 and completes without deadlock.
        let huge = "z".repeat(1024);
        store.kv_put("huge", huge.clone()).await.unwrap();
        assert_eq!(store.kv_get("huge").await.unwrap().as_deref(), Some(huge.as_str()));
        assert_eq!(store.write_byte_budget.available_permits(), 256);
        store.shutdown().await;
    }

    #[tokio::test]
    async fn retention_ast_byte_cap_index_vanished_worktrees_and_vacuum_drain() {
        assert_eq!(
            RetentionPolicy::default().max_unreferenced_ast_bytes,
            128 * 1024 * 1024
        );
        let dir = tempdir().unwrap();
        let db = dir.path().join("olem.db");
        let store = StoreHandle::open(&db).unwrap();

        // Verify idx_ast_blobs_updated_at index exists.
        {
            let conn = Connection::open(&db).unwrap();
            let has_idx: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'idx_ast_blobs_updated_at')",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(has_idx, "idx_ast_blobs_updated_at index must exist");
        }

        // Create worktree directories: one live, two vanished (one old >7d, one recent <7d), plus one without root.
        let live_dir = dir.path().join("wt-live");
        let vanished_old_dir = dir.path().join("wt-vanished-old");
        let vanished_recent_dir = dir.path().join("wt-vanished-recent");
        std::fs::create_dir_all(&live_dir).unwrap();
        std::fs::create_dir_all(&vanished_old_dir).unwrap();
        std::fs::create_dir_all(&vanished_recent_dir).unwrap();

        let live_blob_hash = blake3_hex(b"live-blob");
        let vanished_blob_hash = blake3_hex(b"vanished-blob");
        let unref_old_hash = blake3_hex(b"unref-old");
        let unref_new_hash = blake3_hex(b"unref-new");

        store
            .ast_put(&live_blob_hash, "rust", vec![1u8; 500])
            .await
            .unwrap();
        store
            .ast_put(&vanished_blob_hash, "rust", vec![2u8; 500])
            .await
            .unwrap();
        store
            .ast_put(&unref_old_hash, "rust", vec![3u8; 120])
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        store
            .ast_put(&unref_new_hash, "rust", vec![4u8; 120])
            .await
            .unwrap();

        let make_overlay = |hash: &str| {
            vec![OverlayFileEntry {
                rel_path: "src/lib.rs".into(),
                blake3_hash: hash.into(),
                grammar_id: "rust".into(),
                is_deleted: false,
            }]
        };
        store
            .save_worktree_overlay_with_root("wt-live", Some(&live_dir), None, make_overlay(&live_blob_hash))
            .await
            .unwrap();
        store
            .save_worktree_overlay_with_root(
                "wt-vanished-old",
                Some(&vanished_old_dir),
                None,
                make_overlay(&vanished_blob_hash),
            )
            .await
            .unwrap();
        store
            .save_worktree_overlay_with_root(
                "wt-vanished-recent",
                Some(&vanished_recent_dir),
                None,
                vec![],
            )
            .await
            .unwrap();
        store
            .save_worktree_overlay("wt-no-root", None, vec![])
            .await
            .unwrap();

        // Save semantic snapshots for vanished_old and live
        for (wt, root) in [
            ("wt-live", Some(&live_dir)),
            ("wt-vanished-old", Some(&vanished_old_dir)),
            ("wt-vanished-recent", Some(&vanished_recent_dir)),
        ] {
            if let Some(r) = root {
                store.register_worktree_root(wt, r).await.unwrap();
            }
            store
                .save_semantic_index(SemanticIndexSnapshot {
                    worktree_id: wt.into(),
                    lang: "rust".into(),
                    config_hash: "cfg".into(),
                    tree_stamp: "st".into(),
                    edges: vec![],
                    exports: vec![ExportedSymbolSig {
                        file: "src/lib.rs".into(),
                        symbol: "f".into(),
                        kind: "fn".into(),
                        signature: "pub fn f()".into(),
                        sig_hash: "h".into(),
                        line: 1,
                    }],
                })
                .await
                .unwrap();
        }

        // Remove the two vanished worktrees from disk and backdate ONLY `wt-vanished-old`, `wt-live`, and `wt-no-root` > 7d.
        std::fs::remove_dir_all(&vanished_old_dir).unwrap();
        std::fs::remove_dir_all(&vanished_recent_dir).unwrap();
        let old_ts = now_unix_ms() - VANISHED_WORKTREE_GRACE_MS - 60_000;
        {
            let conn = Connection::open(&db).unwrap();
            conn.busy_timeout(std::time::Duration::from_secs(5)).unwrap();
            for wt in ["wt-vanished-old", "wt-live", "wt-no-root"] {
                conn.execute(
                    "UPDATE branch_snapshots SET updated_at = ?1 WHERE worktree_id = ?2",
                    params![old_ts, wt],
                )
                .unwrap();
                conn.execute(
                    "UPDATE semantic_snapshots SET updated_at = ?1 WHERE worktree_id = ?2",
                    params![old_ts, wt],
                )
                .unwrap();
            }
        }

        // Warm the ReaderPool before running maintain_retention(..., vacuum = true).
        let _ = store.kv_get("nonexistent").await.unwrap();

        // Policy: allow 5000 unreferenced rows, but cap unreferenced AST bytes at 150 bytes:
        // - `live_blob_hash` (500B) is referenced by `wt-live` -> MUST be preserved!
        // - `vanished_blob_hash` (500B) was referenced ONLY by `wt-vanished-old` -> becomes unreferenced and evicted!
        // - `unref_new_hash` (120B) fits in 150B cap -> kept!
        // - `unref_old_hash` (120B) exceeds 150B cap (120+120=240>150) -> evicted!
        let policy = RetentionPolicy {
            max_unreferenced_ast_rows: 5000,
            max_unreferenced_ast_bytes: 150,
            ..RetentionPolicy::default()
        };
        let stats = store.maintain_retention(policy, true).await.unwrap();
        assert_eq!(stats.ast_blobs_evicted, 2);

        assert!(store.ast_get(&live_blob_hash, "rust").await.unwrap().is_some());
        assert!(store.ast_get(&unref_new_hash, "rust").await.unwrap().is_some());
        assert!(store.ast_get(&unref_old_hash, "rust").await.unwrap().is_none());
        assert!(store.ast_get(&vanished_blob_hash, "rust").await.unwrap().is_none());

        assert!(store.load_worktree_overlay("wt-live").await.unwrap().is_some());
        assert!(store.load_worktree_overlay("wt-vanished-recent").await.unwrap().is_some());
        assert!(store.load_worktree_overlay("wt-no-root").await.unwrap().is_some());
        assert!(store.load_worktree_overlay("wt-vanished-old").await.unwrap().is_none());

        assert!(
            store
                .semantic_snapshot_header("wt-vanished-old", "rust")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .load_latest_semantic_exports("wt-vanished-old", "rust")
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            store
                .semantic_snapshot_header("wt-live", "rust")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .semantic_snapshot_header("wt-vanished-recent", "rust")
                .await
                .unwrap()
                .is_some()
        );
        store.shutdown().await;
    }
}
