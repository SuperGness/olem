use anyhow::{Context, Result};
use olem_proto::encoding::truncate_chars;
use olem_proto::{
    CsrSemanticGraph, EncodedSegment, ExportedSymbolSig, HistoricalFixHint, SegmentedDeltaPlan,
    SegmentedGraphBuilder, SegmentedSemanticGraph, SemanticDeltaUpdate, SemanticIndexSnapshot,
    SpillChunkView, SpillPage, VerifiedCoverage, norm_rel_path,
};
#[cfg(test)]
use olem_proto::{EdgeKind, SemanticEdge};
use rusqlite::{
    CachedStatement, Connection, OpenFlags, OptionalExtension, Statement, Transaction,
    TransactionBehavior, params,
};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};

mod callers;
mod daily;
use callers::CallerSummaries;
pub use callers::{CachedCallGraph, StoredCallers};
pub use daily::{DailyTelemetry, DailyToolTotals};

pub const CURRENT_SCHEMA_VERSION: i32 = 7;

const SPILL_CHUNK_TARGET_BYTES: usize = 1200;
/// One returned spill page. Both byte columns hold its unchanged payload length.
pub const SPILL_READ_TOOL: &str = "olem_spill_read";
const DEFAULT_BUSY_TIMEOUT_MS: u64 = 5_000;
const WRITER_STEP_BUSY_TIMEOUT_MS: u64 = 15;
const WRITER_RETRY_BACKOFF_MS: u64 = 20;
const IMMEDIATE_TX_MAX_WAIT_MS: u64 = 2_000;
const OPEN_BUSY_TIMEOUT_MS: u64 = 5_000;
const OPEN_INIT_MAX_WAIT_MS: u64 = 10_000;
const READ_POOL_SIZE: usize = 4;
const STMT_CACHE_CAPACITY: usize = 64;
#[cfg(unix)]
const RO_SPILL_CONN_CACHE_CAP: usize = 4;
const CSR_CACHE_CAP: usize = 8;
const MAX_COALESCED_BATCH: usize = 256;
const WRITER_QUEUE_MAX_BYTES: usize = 64 * 1024 * 1024;
const DEFAULT_MAX_UNREFERENCED_AST_BYTES: u64 = 128 * 1024 * 1024;
const VANISHED_WORKTREE_GRACE_MS: i64 = 604_800_000;
const WORKTREE_ROOT_KV_PREFIX: &str = "wt_root:";
const MAINTENANCE_INTERVAL_MS: i64 = 600_000;
const AST_MAINTENANCE_KEY: &str = "__olem:ast_maintenance:v1";
const RETENTION_MAINTENANCE_KEY: &str = "__olem:retention_maintenance:v1";

type AstBlobMap = HashMap<(String, String), Vec<u8>>;
type KvMutateFn = Box<
    dyn FnOnce(Option<String>) -> Result<Option<(String, Vec<(String, String)>)>> + Send + 'static,
>;
type CoalescedOp = Box<dyn FnOnce(&Connection) -> Result<()> + Send + 'static>;
type CoalescedDone = Box<dyn FnOnce(Result<()>) + Send + 'static>;
type BatchWrite = (
    CoalescedOp,
    Option<CoalescedDone>,
    Option<OwnedSemaphorePermit>,
);

/// Returns the lowercase hexadecimal BLAKE3 digest of `bytes`.
pub fn blake3_hex(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

/// Outcome of a bounded-wait SQLite KV batch write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KvWriteOutcome {
    Written,
    DeferredBusy,
}

/// Outcome of a single non-blocking `BEGIN IMMEDIATE` read-modify-write KV attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KvMutateTryOutcome {
    Committed(Option<String>),
    DeferredBusy,
}

enum KvMutateStep {
    Done(Option<String>),
    Busy(KvMutateFn),
}

enum WriteJobKind {
    Exclusive(Box<dyn FnOnce(&mut Connection) + Send + 'static>),
    Coalesced {
        op: CoalescedOp,
        done: Option<CoalescedDone>,
    },
    Shutdown(oneshot::Sender<()>),
}

struct WriteJob {
    permit: Option<OwnedSemaphorePermit>,
    enqueued_at: Instant,
    kind: WriteJobKind,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorePerformanceSnapshot {
    pub writer_jobs: u64,
    pub writer_queue_wait_us: u64,
    pub writer_exec_us: u64,
    pub sqlite_busy_retries: u64,
    pub sqlite_busy_wait_us: u64,
    pub reader_queries: u64,
    pub reader_pool_wait_us: u64,
    pub spill_queries: u64,
    pub spill_query_us: u64,
    pub csr_cache_hits: u64,
    pub csr_cache_misses: u64,
    pub csr_legacy_fallbacks: u64,
    pub csr_lazy_migrations: u64,
    pub csr_segments_rewritten: u64,
    pub csr_segments_deleted: u64,
    pub csr_segments_reused: u64,
    pub csr_bytes_written: u64,
    pub csr_encode_us: u64,
    pub csr_decode_us: u64,
    pub telemetry_dropped: u64,
}

#[derive(Default)]
struct StoreMetrics {
    writer_jobs: AtomicU64,
    writer_queue_wait_us: AtomicU64,
    writer_exec_us: AtomicU64,
    sqlite_busy_retries: AtomicU64,
    sqlite_busy_wait_us: AtomicU64,
    reader_queries: AtomicU64,
    reader_pool_wait_us: AtomicU64,
    spill_queries: AtomicU64,
    spill_query_us: AtomicU64,
    csr_cache_hits: AtomicU64,
    csr_cache_misses: AtomicU64,
    csr_legacy_fallbacks: AtomicU64,
    csr_lazy_migrations: AtomicU64,
    csr_segments_rewritten: AtomicU64,
    csr_segments_deleted: AtomicU64,
    csr_segments_reused: AtomicU64,
    csr_bytes_written: AtomicU64,
    csr_encode_us: AtomicU64,
    csr_decode_us: AtomicU64,
    telemetry_dropped: AtomicU64,
}

impl StoreMetrics {
    fn snapshot(&self, read: impl Fn(&AtomicU64) -> u64) -> StorePerformanceSnapshot {
        StorePerformanceSnapshot {
            writer_jobs: read(&self.writer_jobs),
            writer_queue_wait_us: read(&self.writer_queue_wait_us),
            writer_exec_us: read(&self.writer_exec_us),
            sqlite_busy_retries: read(&self.sqlite_busy_retries),
            sqlite_busy_wait_us: read(&self.sqlite_busy_wait_us),
            reader_queries: read(&self.reader_queries),
            reader_pool_wait_us: read(&self.reader_pool_wait_us),
            spill_queries: read(&self.spill_queries),
            spill_query_us: read(&self.spill_query_us),
            csr_cache_hits: read(&self.csr_cache_hits),
            csr_cache_misses: read(&self.csr_cache_misses),
            csr_legacy_fallbacks: read(&self.csr_legacy_fallbacks),
            csr_lazy_migrations: read(&self.csr_lazy_migrations),
            csr_segments_rewritten: read(&self.csr_segments_rewritten),
            csr_segments_deleted: read(&self.csr_segments_deleted),
            csr_segments_reused: read(&self.csr_segments_reused),
            csr_bytes_written: read(&self.csr_bytes_written),
            csr_encode_us: read(&self.csr_encode_us),
            csr_decode_us: read(&self.csr_decode_us),
            telemetry_dropped: read(&self.telemetry_dropped),
        }
    }

    fn record_csr_write(&self, delta: CsrWriteMetricDelta, encode_us: u64) {
        self.csr_segments_rewritten
            .fetch_add(delta.written, Ordering::Relaxed);
        self.csr_segments_deleted
            .fetch_add(delta.deleted, Ordering::Relaxed);
        self.csr_segments_reused
            .fetch_add(delta.reused, Ordering::Relaxed);
        self.csr_bytes_written
            .fetch_add(delta.bytes_written, Ordering::Relaxed);
        self.csr_lazy_migrations
            .fetch_add(delta.migrated, Ordering::Relaxed);
        self.csr_encode_us.fetch_add(encode_us, Ordering::Relaxed);
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct CsrWriteMetricDelta {
    written: u64,
    deleted: u64,
    reused: u64,
    bytes_written: u64,
    migrated: u64,
}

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ToolTelemetryTotals {
    pub events: usize,
    pub saved_read_bytes: u64,
    pub raw_bytes: u64,
    pub folded_bytes: u64,
    pub saved_log_bytes: u64,
    pub expanded_log_bytes: u64,
    pub expanded_log_events: usize,
    pub redaction_count: u64,
}

impl ToolTelemetryTotals {
    pub fn add(&mut self, other: &Self) -> Result<()> {
        fn sum(a: u64, b: u64) -> Result<u64> {
            a.checked_add(b)
                .context("telemetry_events counter overflow")
        }
        *self = Self {
            events: self
                .events
                .checked_add(other.events)
                .context("telemetry_events count overflow")?,
            saved_read_bytes: sum(self.saved_read_bytes, other.saved_read_bytes)?,
            raw_bytes: sum(self.raw_bytes, other.raw_bytes)?,
            folded_bytes: sum(self.folded_bytes, other.folded_bytes)?,
            saved_log_bytes: sum(self.saved_log_bytes, other.saved_log_bytes)?,
            expanded_log_bytes: sum(self.expanded_log_bytes, other.expanded_log_bytes)?,
            expanded_log_events: self
                .expanded_log_events
                .checked_add(other.expanded_log_events)
                .context("telemetry_events count overflow")?,
            redaction_count: sum(self.redaction_count, other.redaction_count)?,
        };
        Ok(())
    }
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

#[derive(Clone)]
enum DbTarget {
    File(PathBuf),
    SharedMemory(String),
}

impl DbTarget {
    fn display_name(&self) -> String {
        match self {
            DbTarget::File(path) => path.display().to_string(),
            DbTarget::SharedMemory(uri) => uri.clone(),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
struct SemanticHeader {
    updated_at_ms: i64,
    config_hash: String,
    tree_stamp: String,
    edge_count: usize,
    export_count: usize,
    // Only the old monolithic format has no segment count and sequence number.
    segments: Option<(usize, i64)>,
}

impl SemanticHeader {
    fn matches(&self, config: &str, stamp: &str) -> bool {
        self.config_hash == config && self.tree_stamp == stamp
    }
}

#[derive(Clone)]
struct StoredGraph {
    worktree_id: String,
    lang: String,
    header: SemanticHeader,
    graph: Arc<SegmentedSemanticGraph>,
}

impl StoredGraph {
    fn new(
        worktree_id: String,
        lang: String,
        config_hash: String,
        tree_stamp: String,
        graph: SegmentedSemanticGraph,
    ) -> Self {
        Self {
            worktree_id,
            lang,
            header: SemanticHeader {
                updated_at_ms: now_unix_ms(),
                config_hash,
                tree_stamp,
                edge_count: graph.edge_count(),
                export_count: graph.export_count(),
                segments: Some((graph.segment_count(), graph.next_db_seq())),
            },
            graph: Arc::new(graph),
        }
    }
}

struct PendingDelta {
    base: SemanticHeader,
    next: StoredGraph,
    plan: SegmentedDeltaPlan,
    callers: CallerSummaries,
    previous: Vec<ExportedSymbolSig>,
    encode_us: u64,
}

impl PendingDelta {
    fn build(base: StoredGraph, delta: &SemanticDeltaUpdate) -> Result<Self> {
        let start = Instant::now();
        let migrated = base.header.segments.is_none();
        let (previous, graph, plan) = base.graph.apply_delta(delta, migrated);
        let callers = if migrated {
            CallerSummaries::full(&graph)?
        } else {
            CallerSummaries::delta(&base.graph, &graph, &plan)?
        };
        let next = StoredGraph::new(
            base.worktree_id,
            base.lang,
            base.header.config_hash.clone(),
            delta.tree_stamp.clone(),
            graph,
        );
        Ok(Self {
            base: base.header,
            next,
            plan,
            callers,
            previous,
            encode_us: start.elapsed().as_micros() as u64,
        })
    }
}

#[derive(Default)]
struct CsrLruCache {
    entries: olem_proto::Lock<Vec<StoredGraph>>,
    tainted: olem_proto::Lock<HashSet<(String, String)>>,
}

impl CsrLruCache {
    fn get(
        &self,
        worktree_id: &str,
        lang: &str,
        header: &SemanticHeader,
    ) -> Option<Arc<SegmentedSemanticGraph>> {
        let mut entries = self.entries.lock();
        let pos = entries
            .iter()
            .position(|e| e.worktree_id == worktree_id && e.lang == lang && &e.header == header)?;
        let entry = entries.remove(pos);
        let graph = Arc::clone(&entry.graph);
        entries.push(entry);
        Some(graph)
    }

    fn put(&self, entry: StoredGraph) {
        let mut entries = self.entries.lock();
        entries.retain(|e| e.worktree_id != entry.worktree_id || e.lang != entry.lang);
        if entries.len() >= CSR_CACHE_CAP {
            entries.remove(0);
        }
        entries.push(entry);
    }

    fn clear(&self) {
        self.entries.lock().clear();
        self.tainted.lock().clear();
    }
}

struct CachedAstMaint {
    checked_at_ms: i64,
    max_rows: usize,
    stats: AstCacheMaintenanceStats,
}

struct ReaderPool {
    target: DbTarget,
    slots: olem_proto::Lock<VecDeque<Option<Connection>>>,
    permits: Arc<Semaphore>,
}

impl ReaderPool {
    fn new(target: DbTarget) -> Self {
        Self {
            target,
            slots: olem_proto::Lock::new(VecDeque::from([const { None }; READ_POOL_SIZE])),
            permits: Arc::new(Semaphore::new(READ_POOL_SIZE)),
        }
    }

    fn open_conn(&self) -> Result<Connection> {
        match &self.target {
            DbTarget::File(path) => open_readonly_connection(path, OpenFlags::empty()),
            DbTarget::SharedMemory(uri) => {
                open_readonly_connection(Path::new(uri), OpenFlags::SQLITE_OPEN_URI)
            }
        }
    }

    async fn close_all(&self) {
        // Queue behind admitted reads. No new leases can start once all permits are held.
        if let Ok(_all) = self.permits.acquire_many(READ_POOL_SIZE as u32).await {
            self.permits.close();
            self.slots.lock().clear();
        }
    }
}

fn retry_busy<T>(
    metrics: Option<&StoreMetrics>,
    mut attempt: impl FnMut() -> Result<T>,
) -> Result<T> {
    let deadline = Instant::now() + Duration::from_millis(IMMEDIATE_TX_MAX_WAIT_MS);
    let mut backoff_ms = 5u64;
    loop {
        match attempt() {
            Err(err) if is_anyhow_sqlite_busy(&err) && Instant::now() < deadline => {
                let started = Instant::now();
                thread::sleep(Duration::from_millis(backoff_ms));
                if let Some(m) = metrics {
                    m.sqlite_busy_retries.fetch_add(1, Ordering::Relaxed);
                    m.sqlite_busy_wait_us
                        .fetch_add(started.elapsed().as_micros() as u64, Ordering::Relaxed);
                }
                backoff_ms = (backoff_ms * 2).min(160);
            }
            result => return result,
        }
    }
}

fn run_coalesced_batch(conn: &mut Connection, batch: Vec<BatchWrite>, metrics: &StoreMetrics) {
    // Only best-effort telemetry omits the reply channel.
    let mut logged = false;
    let mut finish = |done: Option<CoalescedDone>, result: Result<()>| {
        if let Some(reply) = done {
            reply(result);
        } else if let Err(error) = result {
            metrics.telemetry_dropped.fetch_add(1, Ordering::Relaxed);
            if !logged {
                olem_proto::log_daemon_event(
                    "warn",
                    "store_telemetry_write_failed",
                    &format!("{error:#}"),
                );
                logged = true;
            }
        }
    };
    // Jobs are FnOnce. Only opening the transaction may be retried.
    let mut tx = match retry_busy(Some(metrics), || {
        Ok(Transaction::new_unchecked(
            conn,
            TransactionBehavior::Immediate,
        )?)
    }) {
        Ok(tx) => tx,
        Err(err) => {
            let msg = err.to_string();
            for (_, done, permit) in batch {
                drop(permit);
                finish(done, Err(anyhow::anyhow!("{msg}")));
            }
            return;
        }
    };

    let use_savepoints = batch.len() > 1;
    let mut outcomes = Vec::with_capacity(batch.len());
    let mut any_ok = false;

    for (op, done, permit) in batch {
        let res = if tx.is_autocommit() {
            // After a full rollback, a SAVEPOINT would silently open another transaction.
            Err(anyhow::anyhow!(
                "SQLite rolled back the batch before this write"
            ))
        } else if use_savepoints {
            (|| {
                let savepoint = tx.savepoint()?;
                op(conn)?;
                savepoint.commit()?;
                Ok(())
            })()
        } else {
            op(conn)
        };
        any_ok |= res.is_ok();
        outcomes.push((done, res, permit));
    }

    let commit_error = if any_ok {
        tx.commit().err()
    } else {
        drop(tx);
        None
    };
    for (done, result, permit) in outcomes {
        drop(permit);
        let result = match (result, &commit_error) {
            (Ok(()), Some(error)) => Err(anyhow::anyhow!("SQLite commit failed: {error}")),
            (other, _) => other,
        };
        finish(done, result);
    }
}

fn run_writer(mut conn: Connection, mut rx: mpsc::Receiver<WriteJob>, metrics: &StoreMetrics) {
    let mut pending = None;
    let mut shutdown = Vec::new();
    let waited = |since: Instant| {
        metrics
            .writer_queue_wait_us
            .fetch_add(since.elapsed().as_micros() as u64, Ordering::Relaxed);
    };
    let start = |jobs| {
        metrics.writer_jobs.fetch_add(jobs, Ordering::Relaxed);
        Instant::now()
    };
    while let Some(job) = pending.take().or_else(|| rx.blocking_recv()) {
        waited(job.enqueued_at);
        let started = match job.kind {
            WriteJobKind::Shutdown(ack) => {
                // Refuse new submissions but finish every write the queue already accepted.
                rx.close();
                shutdown.push(ack);
                continue;
            }
            WriteJobKind::Exclusive(run) => {
                let t = start(1);
                run(&mut conn);
                t
            }
            WriteJobKind::Coalesced { op, done } => {
                let mut batch = vec![(op, done, job.permit)];
                while batch.len() < MAX_COALESCED_BATCH {
                    let Ok(next) = rx.try_recv() else { break };
                    let WriteJobKind::Coalesced { op, done } = next.kind else {
                        pending = Some(next);
                        break;
                    };
                    waited(next.enqueued_at);
                    batch.push((op, done, next.permit));
                }
                let t = start(batch.len() as u64);
                run_coalesced_batch(&mut conn, batch, metrics);
                t
            }
        };
        metrics
            .writer_exec_us
            .fetch_add(started.elapsed().as_micros() as u64, Ordering::Relaxed);
    }
    if let Err(error) = conn.execute_batch("PRAGMA optimize; PRAGMA wal_checkpoint(PASSIVE);") {
        olem_proto::log_daemon_event("warn", "store_checkpoint_failed", &error.to_string());
    }
    drop(conn);
    for ack in shutdown {
        let _ = ack.send(());
    }
}

#[derive(Clone)]
pub struct StoreHandle {
    tx: mpsc::Sender<WriteJob>,
    db_path: PathBuf,
    readers: Arc<ReaderPool>,
    write_byte_budget: Arc<Semaphore>,
    write_byte_capacity: usize,
    csr_cache: Arc<CsrLruCache>,
    ast_maint_cache: Arc<olem_proto::Lock<Option<CachedAstMaint>>>,
    metrics: Arc<StoreMetrics>,
}

impl StoreHandle {
    pub fn open(db_path: impl AsRef<Path>) -> Result<Self> {
        Self::open_with_legacy_op_db(db_path, None)
    }

    pub fn open_with_legacy_op_db(
        db_path: impl AsRef<Path>,
        legacy_op_db: Option<(&Path, bool)>,
    ) -> Result<Self> {
        let db_path = db_path.as_ref().to_path_buf();
        let target = if db_path.to_str() == Some(":memory:") {
            DbTarget::SharedMemory(format!(
                "file:olem_{}?mode=memory&cache=shared",
                olem_proto::next_unique_id("mem")
            ))
        } else {
            if let Some(parent) = db_path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent).with_context(|| {
                    format!("failed to create SQLite parent dir {}", parent.display())
                })?;
            }
            DbTarget::File(db_path.clone())
        };
        let mut conn = open_and_init_connection(&target)?;
        if let Some((legacy_path, mark_complete)) = legacy_op_db {
            db_import_legacy_op_kv(&mut conn, legacy_path, mark_complete).with_context(|| {
                format!(
                    "failed to import legacy receipts from {}",
                    legacy_path.display()
                )
            })?;
        }
        let metrics = Arc::new(StoreMetrics::default());
        let writer_metrics = Arc::clone(&metrics);
        let (tx, rx) = mpsc::channel(256);
        thread::Builder::new()
            .name("olem-store-writer".into())
            .spawn(move || run_writer(conn, rx, &writer_metrics))
            .context("failed to spawn olem-store writer thread")?;
        Ok(Self {
            tx,
            db_path,
            readers: Arc::new(ReaderPool::new(target)),
            write_byte_budget: Arc::new(Semaphore::new(WRITER_QUEUE_MAX_BYTES)),
            write_byte_capacity: WRITER_QUEUE_MAX_BYTES,
            csr_cache: Arc::new(CsrLruCache::default()),
            ast_maint_cache: Arc::new(olem_proto::Lock::new(None)),
            metrics,
        })
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn performance_snapshot(&self) -> StorePerformanceSnapshot {
        self.metrics
            .snapshot(|counter| counter.load(Ordering::Relaxed))
    }

    pub fn reset_performance_snapshot(&self) {
        self.metrics
            .snapshot(|counter| counter.swap(0, Ordering::Relaxed));
    }

    async fn submit<T>(
        &self,
        est_bytes: usize,
        job: impl FnOnce(oneshot::Sender<Result<T>>) -> WriteJobKind,
    ) -> Result<T> {
        let permits = est_bytes.min(self.write_byte_capacity) as u32;
        let permit = if permits == 0 {
            None
        } else {
            Some(
                Arc::clone(&self.write_byte_budget)
                    .acquire_many_owned(permits)
                    .await
                    .context("olem-store write budget closed")?,
            )
        };
        let (reply, result) = oneshot::channel();
        self.tx
            .send(WriteJob {
                permit,
                enqueued_at: Instant::now(),
                kind: job(reply),
            })
            .await
            .map_err(|_| anyhow::anyhow!("olem-store writer actor stopped"))?;
        result.await.context("olem-store writer dropped reply")?
    }

    async fn submit_write<T: Send + 'static>(
        &self,
        est_bytes: usize,
        f: impl FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        self.submit(est_bytes, |reply| {
            WriteJobKind::Exclusive(Box::new(move |conn| {
                let _ = reply.send(f(conn));
            }))
        })
        .await
    }

    async fn submit_coalesced(
        &self,
        est_bytes: usize,
        f: impl FnOnce(&Connection) -> Result<()> + Send + 'static,
    ) -> Result<()> {
        self.submit(est_bytes, |reply| WriteJobKind::Coalesced {
            op: Box::new(f),
            done: Some(Box::new(move |result| {
                let _ = reply.send(result);
            })),
        })
        .await
    }

    async fn with_reader<
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    >(
        &self,
        f: F,
    ) -> Result<T> {
        let wait_t0 = Instant::now();
        let permit = Arc::clone(&self.readers.permits)
            .acquire_owned()
            .await
            .map_err(|_| anyhow::anyhow!("olem-store reader pool closed"))?;
        self.metrics
            .reader_pool_wait_us
            .fetch_add(wait_t0.elapsed().as_micros() as u64, Ordering::Relaxed);
        self.metrics.reader_queries.fetch_add(1, Ordering::Relaxed);
        let readers = Arc::clone(&self.readers);
        tokio::task::spawn_blocking(move || {
            // Cancelling the awaiting future cannot stop a running SQLite call.
            let _permit = permit;
            let slot = readers.slots.lock().pop_front().flatten();
            let mut conn = match slot {
                Some(conn) => conn,
                None => readers.open_conn()?,
            };
            let result = f(&mut conn);
            readers
                .slots
                .lock()
                .push_back(reusable_reader(&result).then_some(conn));
            result
        })
        .await
        .map_err(|e| anyhow::anyhow!("olem-store reader task failed: {e}"))?
    }

    async fn submit_tx<T: Send + 'static, F: FnMut(&Connection) -> Result<T> + Send + 'static>(
        &self,
        est_bytes: usize,
        f: F,
    ) -> Result<T> {
        let metrics = Arc::clone(&self.metrics);
        self.submit_write(est_bytes, move |conn| {
            with_immediate_tx_metrics(conn, Some(&metrics), f)
        })
        .await
    }

    pub async fn maintain_retention(
        &self,
        policy: RetentionPolicy,
        vacuum: bool,
    ) -> Result<StoreRetentionStats> {
        let csr_cache = Arc::clone(&self.csr_cache);
        let ast_maint_cache = Arc::clone(&self.ast_maint_cache);
        let metrics = Arc::clone(&self.metrics);
        self.submit_write(0, move |conn| {
            let res = db_maintain_retention(conn, &policy, vacuum, Some(&metrics), || {
                csr_cache.clear();
                *ast_maint_cache.lock() = None;
            })?;
            Ok(res)
        })
        .await
    }

    pub async fn maintain_retention_default(&self) -> Result<StoreRetentionStats> {
        self.maintain_retention(RetentionPolicy::default(), false)
            .await
    }

    pub async fn kv_put(&self, key: impl Into<String>, value: impl Into<String>) -> Result<()> {
        let (k, v) = (key.into(), value.into());
        self.submit_coalesced(k.len().saturating_add(v.len()), move |tx| {
            db_kv_put(tx, &k, &v)
        })
        .await
    }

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
            Duration::from_millis(DEFAULT_BUSY_TIMEOUT_MS),
            mutate,
        )
        .await
    }

    pub async fn kv_mutate_immediate_bounded<F>(
        &self,
        key: impl Into<String>,
        max_wait: Duration,
        mutate: F,
    ) -> Result<Option<String>>
    where
        F: FnOnce(Option<String>) -> Result<Option<(String, Vec<(String, String)>)>>
            + Send
            + 'static,
    {
        let (key, deadline, mut func): (String, Instant, KvMutateFn) =
            (key.into(), Instant::now() + max_wait, Box::new(mutate));
        loop {
            let k = key.clone();
            match self
                .submit_write(k.len(), move |conn| db_kv_mutate_immediate(conn, &k, func))
                .await?
            {
                KvMutateStep::Done(val) => return Ok(val),
                KvMutateStep::Busy(returned) => {
                    anyhow::ensure!(
                        Instant::now() < deadline,
                        "database is locked after {}ms waiting for immediate KV transaction on '{key}'",
                        max_wait.as_millis()
                    );
                    func = returned;
                    tokio::time::sleep(Duration::from_millis(WRITER_RETRY_BACKOFF_MS)).await;
                }
            }
        }
    }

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
        let (key, func): (String, KvMutateFn) = (key.into(), Box::new(mutate));
        match self
            .submit_write(key.len(), move |conn| {
                db_kv_mutate_immediate(conn, &key, func)
            })
            .await?
        {
            KvMutateStep::Done(val) => Ok(KvMutateTryOutcome::Committed(val)),
            KvMutateStep::Busy(_) => Ok(KvMutateTryOutcome::DeferredBusy),
        }
    }

    pub async fn kv_get(&self, key: impl Into<String>) -> Result<Option<String>> {
        let k = key.into();
        self.with_reader(move |c| db_kv_get(c, &k)).await
    }

    pub async fn import_legacy_op_kv(
        &self,
        legacy_db_path: PathBuf,
        mark_complete: bool,
    ) -> Result<usize> {
        self.submit_write(1024, move |conn| {
            db_import_legacy_op_kv(conn, &legacy_db_path, mark_complete)
        })
        .await
    }

    pub async fn ast_get_batch(&self, keys: Vec<(String, String)>) -> Result<AstBlobMap> {
        if keys.is_empty() {
            return Ok(HashMap::new());
        }
        self.with_reader(move |c| db_ast_get_batch(c, &keys)).await
    }

    pub async fn ast_exists_batch(
        &self,
        keys: Vec<(String, String)>,
    ) -> Result<HashSet<(String, String)>> {
        if keys.is_empty() {
            return Ok(HashSet::new());
        }
        self.with_reader(move |c| db_ast_exists_batch(c, &keys))
            .await
    }

    pub async fn ast_put_batch(&self, items: Vec<(String, String, Vec<u8>)>) -> Result<()> {
        if items.is_empty() {
            return Ok(());
        }
        let est = items
            .iter()
            .map(|(h, g, p)| h.len() + g.len() + p.len())
            .sum();
        self.write_ast(est, move |tx| db_ast_put_batch(tx, &items))
            .await
    }

    // Both blob writes and overlay changes can change which rows may be evicted.
    async fn write_ast(
        &self,
        estimate: usize,
        mut write: impl FnMut(&Connection) -> Result<()> + Send + 'static,
    ) -> Result<()> {
        let cache = Arc::clone(&self.ast_maint_cache);
        self.submit_tx(estimate, move |tx| {
            write(tx)?;
            tx.prepare_cached("DELETE FROM kv_store WHERE key = ?1")?
                .execute([AST_MAINTENANCE_KEY])?;
            *cache.lock() = None;
            Ok(())
        })
        .await
    }

    pub async fn ast_maintain(
        &self,
        max_unreferenced_rows: usize,
    ) -> Result<AstCacheMaintenanceStats> {
        let now = now_unix_ms();
        if let Some(cached) = self.ast_maint_cache.lock().as_ref()
            && cached.max_rows == max_unreferenced_rows
            && now >= cached.checked_at_ms
            && now.saturating_sub(cached.checked_at_ms) < MAINTENANCE_INTERVAL_MS
        {
            return Ok(AstCacheMaintenanceStats {
                evicted_rows: 0,
                ..cached.stats.clone()
            });
        }

        let cache = Arc::clone(&self.ast_maint_cache);
        let metrics = Arc::clone(&self.metrics);
        self.submit_write(0, move |conn| {
            let stats = with_immediate_tx_metrics(conn, Some(&metrics), |tx| {
                db_ast_maintain(
                    tx,
                    max_unreferenced_rows,
                    DEFAULT_MAX_UNREFERENCED_AST_BYTES,
                    false,
                )
            })?;
            *cache.lock() = Some(CachedAstMaint {
                checked_at_ms: now_unix_ms(),
                max_rows: max_unreferenced_rows,
                stats: stats.clone(),
            });
            Ok(stats)
        })
        .await
    }

    pub async fn save_worktree_overlay(
        &self,
        worktree_id: impl Into<String>,
        base_commit: Option<String>,
        entries: Vec<OverlayFileEntry>,
    ) -> Result<()> {
        let w = worktree_id.into();
        let est = w.len()
            + base_commit.as_deref().map_or(0, str::len)
            + entries
                .iter()
                .map(|e| e.rel_path.len() + e.blake3_hash.len() + e.grammar_id.len() + 32)
                .sum::<usize>();
        self.write_ast(est, move |tx| {
            db_overlay_save(tx, &w, base_commit.as_deref(), &entries)
        })
        .await
    }

    pub async fn load_worktree_overlay(
        &self,
        worktree_id: impl Into<String>,
    ) -> Result<Option<WorktreeOverlayRecord>> {
        let w = worktree_id.into();
        self.with_reader(move |c| db_overlay_load(c, &w)).await
    }

    pub async fn spill_put(
        &self,
        source: impl Into<String>,
        redacted_content: impl Into<String>,
    ) -> Result<SpillMetadata> {
        let (source, content) = (source.into(), redacted_content.into());
        let (hash, len) = (blake3_hex(content.as_bytes()), content.len());
        self.spill_put_prechunked(source, hash, len, chunk_spill_text(&content).into())
            .await
    }

    pub async fn spill_put_prechunked(
        &self,
        source: impl Into<String>,
        content_hash: impl Into<String>,
        total_bytes: usize,
        chunks: Arc<[String]>,
    ) -> Result<SpillMetadata> {
        let (source, content_hash) = (source.into(), content_hash.into());
        let size: usize = chunks.iter().map(String::len).sum();
        anyhow::ensure!(
            total_bytes == size,
            "spill total_bytes={total_bytes}, but the chunks contain {size} bytes"
        );
        let est = source.len() + content_hash.len() + size;
        self.submit_tx(est, move |tx| {
            db_spill_put_prechunked(tx, &source, &content_hash, total_bytes, &chunks)
        })
        .await
    }

    pub async fn spill_query(
        &self,
        spill_id: impl Into<String>,
        query: Option<String>,
        offset: usize,
        limit: usize,
    ) -> Result<SpillPage> {
        let s = spill_id.into();
        let t0 = Instant::now();
        let res = self
            .with_reader(move |c| db_spill_query(c, &s, query.as_deref(), offset, limit))
            .await;
        self.metrics.spill_queries.fetch_add(1, Ordering::Relaxed);
        self.metrics
            .spill_query_us
            .fetch_add(t0.elapsed().as_micros() as u64, Ordering::Relaxed);
        res
    }

    pub async fn save_semantic_index(&self, snapshot: SemanticIndexSnapshot) -> Result<()> {
        self.save_semantic_index_shared(Arc::new(snapshot)).await
    }

    pub async fn save_semantic_index_shared(
        &self,
        snapshot: Arc<SemanticIndexSnapshot>,
    ) -> Result<()> {
        if let Some(issue) = &snapshot.parse_issue {
            anyhow::bail!("{issue}. Cannot persist a partial semantic index.");
        }
        let (entry, encoded, legacy_blob, callers, encode_us) =
            tokio::task::spawn_blocking(move || {
                let start = Instant::now();
                let (graph, encoded) = SegmentedSemanticGraph::build_and_encode_snapshot(&snapshot);
                let callers = CallerSummaries::full(&graph)?;
                // Older recovery tools still read the compact shadow for small indexes.
                let legacy_blob = (graph.edge_count() + graph.export_count() <= 4_096)
                    .then(|| CsrSemanticGraph::from_snapshots([snapshot.as_ref()]).encode());
                let entry = StoredGraph::new(
                    snapshot.worktree_id.clone(),
                    snapshot.lang.clone(),
                    snapshot.config_hash.clone(),
                    snapshot.tree_stamp.clone(),
                    graph,
                );
                Ok::<_, anyhow::Error>((
                    entry,
                    encoded,
                    legacy_blob,
                    callers,
                    start.elapsed().as_micros() as u64,
                ))
            })
            .await
            .context("CSR segment encode task failed")??;

        let est = encoded
            .iter()
            .map(|(_, seg)| seg.blob.len() + 64)
            .sum::<usize>()
            + callers.bytes()
            + 256;
        let key = (entry.worktree_id.clone(), entry.lang.clone());
        let csr_cache = Arc::clone(&self.csr_cache);
        let force_overwrite = csr_cache.tainted.lock().contains(&key);
        let metrics = Arc::clone(&self.metrics);
        let written = self
            .submit_write(est, move |conn| {
                let written = with_immediate_tx_metrics(conn, Some(&metrics), |tx| {
                    let written = db_semantic_save_segments(
                        tx,
                        &entry,
                        &encoded,
                        legacy_blob.as_deref(),
                        force_overwrite,
                    )?;
                    callers.save(tx, &entry)?;
                    Ok(written)
                })?;
                // Publish cache state inside the serialized writer closure so concurrent
                // async wakeups cannot overwrite a newer commit with a stale graph.
                csr_cache.tainted.lock().remove(&key);
                csr_cache.put(entry);
                if written.bytes_written > 4 * 1024 * 1024
                    && let Err(error) = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);")
                {
                    olem_proto::log_daemon_event(
                        "warn",
                        "store_checkpoint_failed",
                        &error.to_string(),
                    );
                }
                Ok(written)
            })
            .await?;
        self.metrics.record_csr_write(written, encode_us);
        Ok(())
    }

    /// The manifest and segments must come from the same SQLite snapshot, even when
    /// another process commits a replacement with an identical number of edges.
    async fn read_semantic<T: Send + 'static>(
        &self,
        worktree_id: String,
        lang: String,
        expected: Option<(String, String)>,
        read: impl FnOnce(StoredGraph) -> T + Send + 'static,
    ) -> Result<Option<T>> {
        let cache = Arc::clone(&self.csr_cache);
        let metrics = Arc::clone(&self.metrics);
        self.with_reader(move |conn| {
            let tx = conn.unchecked_transaction()?;
            let Some(header) = db_semantic_header_row(conn, &worktree_id, &lang)? else {
                return Ok(None);
            };
            if expected.is_some_and(|(cfg, stamp)| !header.matches(&cfg, &stamp)) {
                return Ok(None);
            }
            let entry = if let Some(graph) = cache.get(&worktree_id, &lang, &header) {
                metrics.csr_cache_hits.fetch_add(1, Ordering::Relaxed);
                StoredGraph {
                    worktree_id,
                    lang,
                    header,
                    graph,
                }
            } else {
                let entry = cache.load(conn, &metrics, worktree_id, lang, header)?;
                cache.put(entry.clone());
                entry
            };
            tx.commit()?;
            Ok(Some(read(entry)))
        })
        .await
    }

    /// Returns prior exports of dirty and removed files, or None when a concurrent
    /// writer has already replaced the expected revision.
    pub async fn apply_semantic_delta(
        &self,
        delta: SemanticDeltaUpdate,
    ) -> Result<Option<Vec<ExportedSymbolSig>>> {
        let Some(base) = self
            .read_semantic(
                delta.worktree_id.clone(),
                delta.lang.clone(),
                Some((delta.config_hash.clone(), delta.prev_tree_stamp.clone())),
                std::convert::identity,
            )
            .await?
        else {
            return Ok(None);
        };
        let (delta, mut pending) = tokio::task::spawn_blocking(move || {
            let pending = PendingDelta::build(base, &delta)?;
            Ok::<_, anyhow::Error>((delta, pending))
        })
        .await
        .context("CSR delta encode task failed")??;
        let plan = &pending.plan;
        let est = plan
            .upserts
            .iter()
            .map(|(_, seg)| seg.blob.len())
            .sum::<usize>()
            + plan.deletes.len() * 64
            + pending.callers.bytes()
            + 256;
        let cache = Arc::clone(&self.csr_cache);
        let cache_for_publish = Arc::clone(&cache);
        let metrics = Arc::clone(&self.metrics);
        let committed = self
            .submit_write(est, move |conn| {
                let written = with_immediate_tx_metrics(conn, Some(&metrics), |tx| {
                    // BEGIN IMMEDIATE excludes competing writers until commit. Compare
                    // the base stamp before changing either the manifest or its segments.
                    let Some(current) =
                        db_semantic_header_row(tx, &delta.worktree_id, &delta.lang)?
                    else {
                        return Ok(None);
                    };
                    if !current.matches(&delta.config_hash, &delta.prev_tree_stamp) {
                        return Ok(None);
                    }
                    if current != pending.base {
                        // Same revision, different physical layout after a concurrent migration.
                        let base = cache.load(
                            tx,
                            &metrics,
                            delta.worktree_id.clone(),
                            delta.lang.clone(),
                            current,
                        )?;
                        pending = PendingDelta::build(base, &delta)?;
                    }
                    let migrated = pending.base.segments.is_none();
                    // Always drop any legacy shadow row so it never goes stale after a delta.
                    db_remove_legacy_snapshot(tx, &pending.next)?;
                    let now = pending.next.header.updated_at_ms;
                    db_semantic_upsert_manifest(tx, &pending.next, now)?;
                    let plan = &pending.plan;
                    let mut written = db_semantic_apply_segment_plan(
                        tx,
                        &pending.next,
                        plan.deletes.iter(),
                        plan.upserts.iter(),
                        now,
                    )?;
                    pending.callers.save(tx, &pending.next)?;
                    written.migrated = u64::from(migrated);
                    if !migrated {
                        written.reused = plan.reused_segments as u64;
                    }
                    Ok(Some(written))
                })?;
                if let Some(written) = written {
                    let exports = pending.previous;
                    let encode_us = pending.encode_us;
                    cache_for_publish.put(pending.next);
                    Ok(Some((exports, written, encode_us)))
                } else {
                    Ok(None)
                }
            })
            .await?;
        let Some((exports, written, encode_us)) = committed else {
            return Ok(None);
        };
        self.metrics.record_csr_write(written, encode_us);
        Ok(Some(exports))
    }

    /// Select all language revisions in one SQLite read snapshot.
    pub async fn semantic_snapshot_headers(
        &self,
        worktree_id: impl Into<String>,
    ) -> Result<HashMap<String, (String, String, usize)>> {
        let id = worktree_id.into();
        self.with_reader(move |conn| {
            let mut stmt = db_semantic_headers(conn)?;
            let rows = stmt.query_map(params![id, rusqlite::types::Null], |row| {
                let edges: usize = row.get(2)?;
                Ok((
                    row.get(7)?,
                    (row.get(0)?, row.get(1)?, edges.saturating_add(row.get(3)?)),
                ))
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    /// Best-effort hints for verification only. Never open SQLite, decode a graph
    /// or change the eviction order. These graphs can predate the current edit.
    pub fn cached_call_graphs(&self, worktree: &str) -> Vec<CachedCallGraph> {
        self.csr_cache
            .entries
            .lock()
            .iter()
            .filter(|entry| entry.worktree_id == worktree && entry.header.edge_count > 0)
            .map(|entry| CachedCallGraph {
                graph: Arc::clone(&entry.graph),
                updated_at_ms: entry.header.updated_at_ms,
            })
            .collect()
    }

    /// Pin exactly the revision selected by the host for the whole traversal.
    pub async fn load_call_graph(
        &self,
        worktree: &str,
        lang: &str,
        config: &str,
        tree: &str,
    ) -> Result<Option<Arc<SegmentedSemanticGraph>>> {
        self.read_semantic(
            worktree.into(),
            lang.into(),
            Some((config.into(), tree.into())),
            |entry| entry.graph,
        )
        .await
    }

    /// Keep the exact segmented graph for any cross-language second hop.
    pub async fn query_semantic_impact_subgraph(
        &self,
        worktree: &str,
        lang: &str,
        (config, tree): (&str, &str),
        symbols: Vec<String>,
        paths: Vec<String>,
        extra_export_files: Vec<String>,
    ) -> Result<Option<(SemanticIndexSnapshot, Arc<SegmentedSemanticGraph>)>> {
        self.read_semantic(
            worktree.into(),
            lang.into(),
            Some((config.into(), tree.into())),
            move |entry| {
                let sub = entry.graph.query_impact_subgraph(
                    &entry.worktree_id,
                    &entry.lang,
                    &entry.header.config_hash,
                    &entry.header.tree_stamp,
                    &symbols,
                    &paths,
                    &extra_export_files,
                );
                (sub, entry.graph)
            },
        )
        .await
    }

    pub async fn load_semantic_index(
        &self,
        worktree_id: impl Into<String>,
        lang: impl Into<String>,
        config_hash: impl Into<String>,
        tree_stamp: impl Into<String>,
    ) -> Result<Option<SemanticIndexSnapshot>> {
        self.read_semantic(
            worktree_id.into(),
            lang.into(),
            Some((config_hash.into(), tree_stamp.into())),
            |entry| {
                entry.graph.to_snapshot(
                    entry.worktree_id,
                    entry.lang,
                    entry.header.config_hash,
                    entry.header.tree_stamp,
                )
            },
        )
        .await
    }

    pub async fn load_latest_semantic_exports(
        &self,
        worktree_id: impl Into<String>,
        lang: impl Into<String>,
    ) -> Result<Vec<ExportedSymbolSig>> {
        Ok(self
            .read_semantic(worktree_id.into(), lang.into(), None, |entry| {
                entry.graph.all_exports()
            })
            .await?
            .unwrap_or_default())
    }

    pub async fn record_pending_failure(
        &self,
        worktree_id: impl Into<String>,
        symbol: impl Into<String>,
        file_path: impl Into<String>,
        error_sig: impl Into<String>,
    ) -> Result<()> {
        let (w, s, f, e) = (
            worktree_id.into(),
            symbol.into(),
            file_path.into(),
            error_sig.into(),
        );
        self.submit_coalesced(w.len() + s.len() + f.len() + e.len(), move |tx| {
            import_v7_failures(tx, &w, Some(&s))?;
            db_pending_failure_record(tx, &w, &s, &f, &e, now_unix_ms())?;
            update_v7_failure(tx, &w, &s)
        })
        .await
    }

    pub async fn resolve_pending_failures(
        &self,
        worktree_id: impl Into<String>,
        fix_files: Vec<String>,
        verified_targets: Vec<String>,
        coverage: VerifiedCoverage,
        started_ms: u64,
    ) -> Result<Vec<HistoricalFixHint>> {
        let all_files = match coverage {
            VerifiedCoverage::FullSuite => true,
            VerifiedCoverage::AffectedTargets if !fix_files.is_empty() => false,
            _ => return Ok(Vec::new()),
        };
        if verified_targets.is_empty() {
            return Ok(Vec::new());
        }
        let w = worktree_id.into();
        let est = w.len()
            + fix_files.iter().map(String::len).sum::<usize>()
            + verified_targets.iter().map(String::len).sum::<usize>();
        self.submit_tx(est, move |tx| {
            import_v7_failures(tx, &w, None)?;
            db_pending_failure_resolve(tx, &w, &fix_files, &verified_targets, all_files, started_ms)
        })
        .await
    }

    pub async fn query_fix_clues(
        &self,
        worktree_id: Option<String>,
        symbols: Vec<String>,
        files: Vec<String>,
        error_hint: Option<String>,
        limit: usize,
    ) -> Result<Vec<HistoricalFixHint>> {
        self.with_reader(move |c| {
            db_fix_clues_query(
                c,
                worktree_id.as_deref(),
                &symbols,
                &files,
                error_hint.as_deref(),
                limit,
            )
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn record_telemetry(
        &self,
        worktree_id: impl Into<String>,
        tool: impl Into<String>,
        saved: u64,
        raw: u64,
        folded: u64,
        redactions: u64,
        detail: impl Into<String>,
    ) -> Result<()> {
        let (w, t, d) = (worktree_id.into(), tool.into(), detail.into());
        self.submit_coalesced(w.len() + t.len() + d.len() + 48, move |tx| {
            db_telemetry_record(tx, &w, &t, saved, raw, folded, redactions, &d)
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_telemetry_nowait(
        &self,
        worktree_id: impl Into<String>,
        tool: impl Into<String>,
        saved: u64,
        raw: u64,
        folded: u64,
        redactions: u64,
        detail: impl Into<String>,
    ) {
        let (w, t, d) = (worktree_id.into(), tool.into(), detail.into());
        let est = (w.len() + t.len() + d.len() + 48).min(self.write_byte_capacity);
        if let Ok(permit) = Arc::clone(&self.write_byte_budget).try_acquire_many_owned(est as u32)
            && self
                .tx
                .try_send(WriteJob {
                    permit: Some(permit),
                    enqueued_at: Instant::now(),
                    kind: WriteJobKind::Coalesced {
                        op: Box::new(move |c| {
                            db_telemetry_record(c, &w, &t, saved, raw, folded, redactions, &d)
                        }),
                        done: None,
                    },
                })
                .is_ok()
        {
            return;
        }
        self.metrics
            .telemetry_dropped
            .fetch_add(1, Ordering::Relaxed);
    }

    pub async fn load_telemetry_events(
        &self,
        worktree_id: Option<String>,
        limit: usize,
    ) -> Result<Vec<TelemetryEvent>> {
        self.with_reader(move |c| {
            let mut events = Vec::new();
            read_telemetry(c, worktree_id, limit, |event| {
                events.push(event);
                Ok(())
            })?;
            Ok(events)
        })
        .await
    }

    pub async fn load_telemetry_totals(
        &self,
        worktree_id: Option<String>,
        limit: usize,
    ) -> Result<BTreeMap<String, ToolTelemetryTotals>> {
        self.with_reader(move |c| telemetry_totals(c, worktree_id, limit))
            .await
    }

    pub async fn save_log_watermark(&self, watermark: LogWatermark) -> Result<()> {
        let est = watermark.source_path.len() + watermark.state_json.len() + 32;
        self.submit_coalesced(est, move |tx| db_log_watermark_save(tx, &watermark))
            .await
    }

    pub async fn load_log_watermark(
        &self,
        source_path: impl Into<String>,
    ) -> Result<Option<LogWatermark>> {
        let s = source_path.into();
        self.with_reader(move |c| db_log_watermark_load(c, &s))
            .await
    }

    pub async fn shutdown(&self) {
        self.readers.close_all().await;
        self.csr_cache.clear();
        let (tx, rx) = oneshot::channel::<()>();
        if self
            .tx
            .send(WriteJob {
                permit: None,
                enqueued_at: Instant::now(),
                kind: WriteJobKind::Shutdown(tx),
            })
            .await
            .is_ok()
        {
            let _ = rx.await;
        }
    }
}

#[cfg(unix)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct RoFileIdentity {
    dev: u64,
    ino: u64,
}

#[cfg(unix)]
fn ro_file_identity(path: &Path) -> Option<RoFileIdentity> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(path).ok()?;
    Some(RoFileIdentity {
        dev: meta.dev(),
        ino: meta.ino(),
    })
}

fn open_readonly_connection(db_path: &Path, flags: OpenFlags) -> Result<Connection> {
    let conn = Connection::open_with_flags(
        db_path,
        flags | OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .with_context(|| format!("failed to open read-only SQLite {}", db_path.display()))?;
    conn.execute_batch(
        "PRAGMA query_only = ON; PRAGMA busy_timeout = 2000; PRAGMA temp_store = MEMORY; PRAGMA cache_size = -8192; PRAGMA mmap_size = 33554432;",
    )?;
    conn.set_prepared_statement_cache_capacity(STMT_CACHE_CAPACITY);
    Ok(conn)
}

#[cfg(unix)]
thread_local! {
    static RO_SPILL_CONN_CACHE: RefCell<Vec<(PathBuf, RoFileIdentity, Connection)>> =
        const { RefCell::new(Vec::new()) };
}

fn reusable_reader<T>(result: &Result<T>) -> bool {
    !matches!(result, Err(error) if error.is::<rusqlite::Error>())
}

pub fn query_spill_readonly(
    db_path: &Path,
    spill_id: &str,
    query: Option<&str>,
    offset: usize,
    limit: usize,
) -> Result<SpillPage> {
    let query_page = |conn: &Connection| db_spill_query(conn, spill_id, query, offset, limit);
    // Retaining a read handle would prevent Windows from replacing the database.
    #[cfg(unix)]
    if let Some(fid) = ro_file_identity(db_path) {
        return RO_SPILL_CONN_CACHE.with_borrow_mut(|cache| {
            let conn = match cache.iter().position(|(path, _, _)| path == db_path) {
                Some(i) => {
                    let (_, previous, conn) = cache.remove(i);
                    if previous == fid {
                        conn
                    } else {
                        open_readonly_connection(db_path, OpenFlags::empty())?
                    }
                }
                None => open_readonly_connection(db_path, OpenFlags::empty())?,
            };
            let result = query_page(&conn);
            if reusable_reader(&result) {
                if cache.len() >= RO_SPILL_CONN_CACHE_CAP {
                    cache.remove(0);
                }
                cache.push((db_path.to_owned(), fid, conn));
            }
            result
        });
    }
    query_page(&open_readonly_connection(db_path, OpenFlags::empty())?)
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn is_rusqlite_busy(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(e, _)
            if matches!(
                e.code,
                rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
            )
    )
}

/// SQLite's numeric cause is safe for diagnostics even when a trigger's
/// message contains user-supplied data.
pub fn sqlite_extended_code(err: &anyhow::Error) -> Option<i32> {
    Some(
        err.downcast_ref::<rusqlite::Error>()?
            .sqlite_error()?
            .extended_code,
    )
}

fn is_anyhow_sqlite_busy(err: &anyhow::Error) -> bool {
    err.downcast_ref::<rusqlite::Error>()
        .is_some_and(is_rusqlite_busy)
}

fn with_immediate_tx<T>(
    conn: &mut Connection,
    f: impl FnMut(&Connection) -> Result<T>,
) -> Result<T> {
    with_immediate_tx_metrics(conn, None, f)
}

fn with_immediate_tx_metrics<T>(
    conn: &mut Connection,
    metrics: Option<&StoreMetrics>,
    mut f: impl FnMut(&Connection) -> Result<T>,
) -> Result<T> {
    retry_busy(metrics, || {
        let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
        let value = f(conn)?;
        tx.commit()?;
        Ok(value)
    })
}

fn open_and_init_connection(target: &DbTarget) -> Result<Connection> {
    let mut conn = match target {
        DbTarget::File(path) => Connection::open(path)
            .with_context(|| format!("failed to open SQLite database {}", path.display()))?,
        DbTarget::SharedMemory(uri) => Connection::open_with_flags(
            uri,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_URI
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .with_context(|| format!("failed to open shared-memory SQLite {uri}"))?,
    };
    conn.busy_timeout(Duration::from_millis(OPEN_BUSY_TIMEOUT_MS))
        .context("failed to set open busy_timeout")?;
    let init_sql = "PRAGMA journal_mode=WAL; PRAGMA journal_size_limit=67108864; PRAGMA synchronous=NORMAL;
         PRAGMA temp_store=MEMORY; PRAGMA cache_size=-32768; PRAGMA mmap_size=33554432; PRAGMA foreign_keys=ON;
         CREATE TABLE IF NOT EXISTS kv_store (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS ast_blobs (blake3_hash TEXT NOT NULL, grammar_id TEXT NOT NULL, payload BLOB NOT NULL, updated_at INTEGER NOT NULL, PRIMARY KEY (blake3_hash, grammar_id));
         CREATE INDEX IF NOT EXISTS idx_ast_blobs_updated_at ON ast_blobs(updated_at DESC);
         CREATE TABLE IF NOT EXISTS branch_snapshots (worktree_id TEXT PRIMARY KEY, base_commit TEXT, snapshot_json TEXT NOT NULL, updated_at INTEGER NOT NULL, worktree_root TEXT);
         CREATE TABLE IF NOT EXISTS spills (spill_id TEXT PRIMARY KEY, source TEXT NOT NULL, total_bytes INTEGER NOT NULL, total_chunks INTEGER NOT NULL, created_at INTEGER NOT NULL, content_hash TEXT);
         CREATE INDEX IF NOT EXISTS idx_spills_created_at ON spills(created_at DESC);
         CREATE TABLE IF NOT EXISTS spill_chunks (spill_id TEXT NOT NULL, chunk_index INTEGER NOT NULL, content TEXT NOT NULL, PRIMARY KEY (spill_id, chunk_index), FOREIGN KEY (spill_id) REFERENCES spills(spill_id) ON DELETE CASCADE);
         CREATE TABLE IF NOT EXISTS semantic_csr_snapshots (worktree_id TEXT NOT NULL, lang TEXT NOT NULL, config_hash TEXT NOT NULL, tree_stamp TEXT NOT NULL, edge_count INTEGER NOT NULL DEFAULT 0, export_count INTEGER NOT NULL DEFAULT 0, csr_blob BLOB NOT NULL, updated_at INTEGER NOT NULL, PRIMARY KEY (worktree_id, lang));
         CREATE TABLE IF NOT EXISTS semantic_csr_manifests (
             worktree_id TEXT NOT NULL,
             lang TEXT NOT NULL,
             config_hash TEXT NOT NULL,
             tree_stamp TEXT NOT NULL,
             edge_count INTEGER NOT NULL DEFAULT 0,
             export_count INTEGER NOT NULL DEFAULT 0,
             segment_count INTEGER NOT NULL DEFAULT 0,
             next_seq INTEGER NOT NULL DEFAULT 0,
             storage_mode TEXT NOT NULL DEFAULT 'segmented',
             migration_state TEXT NOT NULL DEFAULT 'ready',
             updated_at INTEGER NOT NULL,
             PRIMARY KEY (worktree_id, lang)
         );
         CREATE TABLE IF NOT EXISTS semantic_csr_segments (
             worktree_id TEXT NOT NULL,
             lang TEXT NOT NULL,
             file_path TEXT NOT NULL,
             segment_seq INTEGER NOT NULL,
             segment_hash TEXT NOT NULL,
             edge_count INTEGER NOT NULL DEFAULT 0,
             export_count INTEGER NOT NULL DEFAULT 0,
             segment_blob BLOB NOT NULL,
             updated_at INTEGER NOT NULL,
             PRIMARY KEY (worktree_id, lang, file_path),
             FOREIGN KEY (worktree_id, lang) REFERENCES semantic_csr_manifests(worktree_id, lang) ON DELETE CASCADE
         );
         CREATE INDEX IF NOT EXISTS idx_semantic_csr_segments_seq
             ON semantic_csr_segments(worktree_id, lang, segment_seq ASC);
         CREATE TABLE IF NOT EXISTS semantic_file_callers (
             worktree_id TEXT NOT NULL,
             file_path TEXT NOT NULL,
             lang TEXT NOT NULL,
             callers_json TEXT NOT NULL,
             PRIMARY KEY (worktree_id, file_path, lang),
             FOREIGN KEY (worktree_id, lang) REFERENCES semantic_csr_manifests(worktree_id, lang) ON DELETE CASCADE
         ) WITHOUT ROWID;
         CREATE TABLE IF NOT EXISTS historical_fix_clues (id INTEGER PRIMARY KEY AUTOINCREMENT, worktree_id TEXT NOT NULL, symbol TEXT NOT NULL, file_path TEXT NOT NULL, error_sig TEXT NOT NULL, hint TEXT NOT NULL, match_basis TEXT NOT NULL, created_at INTEGER NOT NULL);
         CREATE INDEX IF NOT EXISTS idx_fix_clues_sym ON historical_fix_clues(symbol, file_path, created_at DESC);
         CREATE INDEX IF NOT EXISTS idx_fix_clues_created_id ON historical_fix_clues(created_at DESC, id DESC);
         CREATE TABLE IF NOT EXISTS pending_test_failures (worktree_id TEXT NOT NULL, symbol TEXT NOT NULL, file_path TEXT NOT NULL, error_sig TEXT NOT NULL, failed_at INTEGER NOT NULL, PRIMARY KEY (worktree_id, symbol));
         CREATE TABLE IF NOT EXISTS pending_file_failures (
             worktree_id TEXT NOT NULL, symbol TEXT NOT NULL, file_path TEXT NOT NULL,
             error_sig TEXT NOT NULL, failed_at INTEGER NOT NULL,
             PRIMARY KEY (worktree_id, symbol, file_path),
             FOREIGN KEY (worktree_id, symbol) REFERENCES pending_test_failures(worktree_id, symbol)
                 ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED
         ) WITHOUT ROWID;
         CREATE TABLE IF NOT EXISTS telemetry_events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts_ms INTEGER NOT NULL, worktree_id TEXT NOT NULL, tool TEXT NOT NULL, saved_read_bytes INTEGER NOT NULL DEFAULT 0, raw_bytes INTEGER NOT NULL DEFAULT 0, folded_bytes INTEGER NOT NULL DEFAULT 0, redaction_count INTEGER NOT NULL DEFAULT 0, detail TEXT NOT NULL DEFAULT '');
         CREATE INDEX IF NOT EXISTS idx_telemetry_events_wt_ts ON telemetry_events(worktree_id, ts_ms DESC);
         CREATE INDEX IF NOT EXISTS idx_telemetry_events_wt_ts_id ON telemetry_events(worktree_id, ts_ms DESC, id DESC);
         CREATE INDEX IF NOT EXISTS idx_telemetry_events_ts_id ON telemetry_events(ts_ms DESC, id DESC);
         CREATE TABLE IF NOT EXISTS log_watermarks (source_path TEXT PRIMARY KEY, byte_offset INTEGER NOT NULL, file_size INTEGER NOT NULL, mtime_ms INTEGER NOT NULL, state_json TEXT NOT NULL, updated_at INTEGER NOT NULL);";
    let mut initialize = || -> Result<()> {
        conn.execute_batch(init_sql)?;
        migrate_schema_if_needed(&mut conn)?;
        // Pre-v5 spills did not always have content_hash.
        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_spills_content_hash ON spills(content_hash);",
        )?;
        Ok(())
    };
    let (deadline, mut backoff_ms) = (
        Instant::now() + Duration::from_millis(OPEN_INIT_MAX_WAIT_MS),
        20u64,
    );
    loop {
        match initialize() {
            Ok(()) => break,
            Err(e) if is_anyhow_sqlite_busy(&e) && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(backoff_ms));
                backoff_ms = (backoff_ms * 2).min(200);
            }
            Err(e) if is_anyhow_sqlite_busy(&e) => {
                return Err(e).with_context(|| {
                    format!(
                        "failed to initialize Olem SQLite WAL schema at {}: another olem process holds the database lock (run `olem status --diagnose`)",
                        target.display_name()
                    )
                });
            }
            Err(e) => {
                return Err(e).context("failed to initialize Olem SQLite WAL schema");
            }
        }
    }
    conn.busy_timeout(Duration::from_millis(WRITER_STEP_BUSY_TIMEOUT_MS))
        .context("failed to set writer step busy_timeout")?;
    conn.set_prepared_statement_cache_capacity(STMT_CACHE_CAPACITY);
    if maintenance_value(&conn, RETENTION_MAINTENANCE_KEY)?.is_none()
        && let Err(err) =
            db_maintain_retention(&mut conn, &RetentionPolicy::default(), false, None, || {})
    {
        olem_proto::log_daemon_event(
            "warn",
            "store_retention_failed",
            &format!("db={} error={err:#}", target.display_name()),
        );
    }
    Ok(conn)
}

fn migrate_schema_if_needed(conn: &mut Connection) -> Result<()> {
    let has_hash = |db: &Connection| -> rusqlite::Result<bool> {
        db.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('spills') WHERE name = 'content_hash')",
            [],
            |row| row.get(0),
        )
    };
    let current_ver: i32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if current_ver >= CURRENT_SCHEMA_VERSION && has_hash(conn)? {
        return Ok(());
    }
    // Another process may have migrated between the fast check and BEGIN IMMEDIATE.
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let user_ver: i32 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if !has_hash(&tx)? {
        tx.execute_batch("ALTER TABLE spills ADD COLUMN content_hash TEXT;")?;
    }
    if user_ver < 5 {
        tx.execute_batch(
            "DROP TRIGGER IF EXISTS trg_spill_chunks_ai; DROP TRIGGER IF EXISTS trg_spill_chunks_au; DROP TRIGGER IF EXISTS trg_spill_chunks_ad;
             DROP TABLE IF EXISTS spill_fts_porter; DROP TABLE IF EXISTS spill_fts_trigram;
             DROP TABLE IF EXISTS semantic_edges; DROP TABLE IF EXISTS semantic_exports;
             DROP TABLE IF EXISTS semantic_file_stamps; DROP TABLE IF EXISTS semantic_snapshots; DROP TABLE IF EXISTS dev_graph_hints;
             CREATE VIRTUAL TABLE spill_fts_trigram USING fts5(content, content='spill_chunks', content_rowid='rowid', tokenize='trigram');
             CREATE TRIGGER trg_spill_chunks_ai AFTER INSERT ON spill_chunks BEGIN INSERT INTO spill_fts_trigram(rowid, content) VALUES (new.rowid, new.content); END;
             CREATE TRIGGER trg_spill_chunks_ad AFTER DELETE ON spill_chunks BEGIN INSERT INTO spill_fts_trigram(spill_fts_trigram, rowid, content) VALUES ('delete', old.rowid, old.content); END;
             INSERT INTO spill_fts_trigram(spill_fts_trigram) VALUES ('rebuild');",
        )
        .context("failed to migrate SQLite schema to v5 CSR + trigram FTS")?;
    }
    if user_ver < 7 {
        daily::install(&tx).context("failed to migrate daily telemetry to v7")?;
    }
    if user_ver < CURRENT_SCHEMA_VERSION {
        tx.pragma_update(None, "user_version", CURRENT_SCHEMA_VERSION)?;
    }
    tx.commit()?;
    Ok(())
}

fn maintenance_value(conn: &Connection, key: &str) -> Result<Option<String>> {
    let now = now_unix_ms();
    let mut stmt = conn.prepare_cached(
        "SELECT value FROM kv_store WHERE key = ?1 AND updated_at > ?2 AND updated_at <= ?3",
    )?;
    Ok(stmt
        .query_row(
            params![key, now.saturating_sub(MAINTENANCE_INTERVAL_MS), now],
            |r| r.get(0),
        )
        .optional()?)
}

fn db_maintain_retention(
    conn: &mut Connection,
    policy: &RetentionPolicy,
    vacuum: bool,
    metrics: Option<&StoreMetrics>,
    on_commit: impl FnOnce(),
) -> Result<StoreRetentionStats> {
    let now = now_unix_ms();
    let vanished = vanished_worktrees(conn, now)?;
    let (spill_cut, tel_cut, op_cut) = (
        now.saturating_sub(policy.max_spill_age_ms),
        now.saturating_sub(policy.max_telemetry_age_ms),
        now.saturating_sub(policy.max_op_receipt_age_ms),
    );
    let stats = with_immediate_tx(conn, |tx| {
        let mut stats = StoreRetentionStats {
            schema_version: tx.query_row("PRAGMA user_version", [], |row| row.get(0))?,
            ..Default::default()
        };
        // Apply age, count and byte limits to the same newest-first prefix.
        stats.spills_deleted = tx.execute(
            "DELETE FROM spills WHERE created_at < ?1 OR rowid IN (
                 SELECT id FROM (
                     SELECT rowid AS id, ROW_NUMBER() OVER recent AS position,
                            SUM(total_bytes) OVER recent AS used
                     FROM spills WHERE created_at >= ?1
                     WINDOW recent AS (ORDER BY created_at DESC, rowid ASC ROWS UNBOUNDED PRECEDING)
                 ) WHERE position > ?2 OR used > ?3
             )",
            params![
                spill_cut,
                policy.max_spills.min(i64::MAX as usize) as i64,
                policy.max_spill_total_bytes.min(i64::MAX as u64) as i64
            ],
        )?;
        stats.telemetry_deleted += tx.execute(
            "DELETE FROM telemetry_events WHERE ts_ms < ?1",
            params![tel_cut],
        )?;
        stats.telemetry_deleted += tx.execute(
            "DELETE FROM telemetry_events WHERE id NOT IN (SELECT id FROM telemetry_events ORDER BY ts_ms DESC, id DESC LIMIT ?1)",
            params![policy.max_telemetry_rows as i64],
        )?;
        stats.op_receipts_deleted += tx.execute(
            "DELETE FROM kv_store WHERE key GLOB 'op:*' AND updated_at < ?1",
            params![op_cut],
        )?;
        stats.op_receipts_deleted += tx.execute(
            "DELETE FROM kv_store WHERE key GLOB 'op:*' AND key NOT IN (SELECT key FROM kv_store WHERE key GLOB 'op:*' ORDER BY updated_at DESC, key DESC LIMIT ?1)",
            params![policy.max_op_receipts as i64],
        )?;
        tx.execute(
            "DELETE FROM kv_store AS fp WHERE key GLOB 'op_fp:*' AND NOT EXISTS (SELECT 1 FROM kv_store AS r WHERE r.key = 'op:' || fp.value)",
            [],
        )?;
        stats.fix_clues_deleted += tx.execute(
            "DELETE FROM historical_fix_clues WHERE id NOT IN (SELECT id FROM historical_fix_clues ORDER BY created_at DESC, id DESC LIMIT ?1)",
            params![policy.max_fix_clues as i64],
        )?;
        tx.execute(
            "DELETE FROM pending_test_failures WHERE failed_at < ?1",
            params![spill_cut],
        )?;
        tx.execute(
            "DELETE FROM pending_file_failures WHERE failed_at < ?1",
            params![spill_cut],
        )?;
        for (wt, updated_at) in &vanished {
            // The filesystem probe ran before the write lock. Keep refreshed worktrees.
            if tx.execute(
                "DELETE FROM branch_snapshots WHERE worktree_id = ?1 AND updated_at = ?2",
                params![wt, updated_at],
            )? == 0
            {
                continue;
            }
            tx.execute(
                "DELETE FROM semantic_csr_snapshots WHERE worktree_id = ?1",
                [wt],
            )?;
            // Deleting the manifest also removes its segments through ON DELETE CASCADE.
            tx.execute(
                "DELETE FROM semantic_csr_manifests WHERE worktree_id = ?1",
                [wt],
            )?;
            tx.execute(
                "DELETE FROM kv_store WHERE key = ?1",
                [format!("{WORKTREE_ROOT_KV_PREFIX}{wt}")],
            )?;
        }
        stats.ast_blobs_evicted = db_ast_maintain(
            tx,
            policy.max_unreferenced_ast_rows,
            policy.max_unreferenced_ast_bytes,
            true,
        )?
        .evicted_rows;
        db_kv_put(tx, RETENTION_MAINTENANCE_KEY, "1")?;
        Ok(stats)
    })?;
    on_commit();
    let batch = if vacuum {
        "PRAGMA optimize; PRAGMA wal_checkpoint(TRUNCATE); VACUUM;"
    } else {
        "PRAGMA optimize; PRAGMA wal_checkpoint(PASSIVE);"
    };
    retry_busy(metrics, || conn.execute_batch(batch).map_err(Into::into))?;
    Ok(stats)
}

const KV_UPSERT: &str = "INSERT INTO kv_store(key, value, updated_at) VALUES (?1, ?2, ?3) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at";

fn db_kv_put(conn: &Connection, key: &str, value: &str) -> Result<()> {
    conn.prepare_cached(KV_UPSERT)?
        .execute(params![key, value, now_unix_ms()])?;
    Ok(())
}

fn db_kv_mutate_immediate(
    conn: &mut Connection,
    key: &str,
    mutate: KvMutateFn,
) -> Result<KvMutateStep> {
    let tx = match Transaction::new_unchecked(conn, TransactionBehavior::Immediate) {
        Ok(tx) => tx,
        Err(e) if is_rusqlite_busy(&e) => return Ok(KvMutateStep::Busy(mutate)),
        Err(e) => return Err(e.into()),
    };
    let current = db_kv_get(conn, key)?;
    let Some((new_value, extra_kv)) = mutate(current)? else {
        return Ok(KvMutateStep::Done(None));
    };
    let now = now_unix_ms();
    {
        let mut stmt = conn.prepare_cached(KV_UPSERT)?;
        stmt.execute(params![key, &new_value, now])?;
        for (ek, ev) in &extra_kv {
            stmt.execute(params![ek, ev, now])?;
        }
    }
    tx.commit()?;
    Ok(KvMutateStep::Done(Some(new_value)))
}

fn db_kv_get(conn: &Connection, key: &str) -> Result<Option<String>> {
    Ok(conn
        .prepare_cached("SELECT value FROM kv_store WHERE key = ?1")?
        .query_row(params![key], |r| r.get(0))
        .optional()?)
}

fn db_import_legacy_op_kv(
    dst_conn: &mut Connection,
    legacy_db_path: &Path,
    mark_complete: bool,
) -> Result<usize> {
    let marker_key = format!(
        "meta:migrated_op_kv:{}",
        blake3_hex(legacy_db_path.to_string_lossy().as_bytes())
    );
    // v0.1.12 marked a failed schema probe as complete. Recheck that marker
    // once, filling holes without overwriting records in the active database.
    let marker = db_kv_get(dst_conn, &marker_key)?;
    if marker.as_deref() == Some("2") {
        return Ok(0);
    }
    let repair = marker.as_deref() == Some("1");
    let src_conn = Connection::open_with_flags(
        legacy_db_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .or_else(|_| {
        Connection::open_with_flags(
            legacy_db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
    })
    .with_context(|| {
        format!(
            "failed to open legacy SQLite database {}",
            legacy_db_path.display()
        )
    })?;
    src_conn.busy_timeout(Duration::from_millis(250))?;
    let has_kv: bool = src_conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'kv_store')",
        [],
        |row| row.get(0),
    )?;
    let tx = Transaction::new_unchecked(dst_conn, TransactionBehavior::Immediate)?;
    let mut count = 0;
    if has_kv {
        let mut source = src_conn.prepare(
            "SELECT key, value, updated_at FROM kv_store WHERE key GLOB 'op:*' OR key GLOB 'op_fp:*'",
        )?;
        let mut rows = source.query([])?;
        let mut upsert = dst_conn.prepare_cached(
            "INSERT INTO kv_store(key, value, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
             WHERE NOT ?4 AND excluded.updated_at > kv_store.updated_at",
        )?;
        while let Some(row) = rows.next()? {
            let key: String = row.get(0)?;
            let value: String = row.get(1)?;
            let time: i64 = row.get(2)?;
            upsert.execute(params![key, value, time, repair])?;
            count += 1;
        }
    }
    if mark_complete {
        db_kv_put(dst_conn, &marker_key, "2")?;
    }
    tx.commit()?;
    Ok(count)
}

fn read_ast_rows(
    conn: &Connection,
    keys: &[(String, String)],
    columns: &str,
    mut visit: impl FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<()>,
) -> Result<()> {
    const BATCH: usize = 128;
    for chunk in keys.chunks(BATCH) {
        let more = ",(?,?)".repeat(chunk.len() - 1);
        let sql = format!(
            "SELECT {columns} FROM ast_blobs WHERE (blake3_hash, grammar_id) IN (VALUES (?,?){more})"
        );
        let mut read = |stmt: &mut Statement<'_>| -> rusqlite::Result<()> {
            let values = chunk.iter().flat_map(|(hash, grammar)| [hash, grammar]);
            let mut rows = stmt.query(rusqlite::params_from_iter(values))?;
            while let Some(row) = rows.next()? {
                visit(row)?;
            }
            Ok(())
        };
        if chunk.len() == BATCH || chunk.len() <= 8 {
            let mut stmt = conn.prepare_cached(&sql)?;
            read(&mut stmt)?;
        } else {
            read(&mut conn.prepare(&sql)?)?;
        }
    }
    Ok(())
}

fn db_ast_get_batch(conn: &Connection, keys: &[(String, String)]) -> Result<AstBlobMap> {
    let mut out = HashMap::with_capacity(keys.len());
    read_ast_rows(conn, keys, "blake3_hash, grammar_id, payload", |row| {
        out.insert((row.get(0)?, row.get(1)?), row.get(2)?);
        Ok(())
    })?;
    Ok(out)
}

fn db_ast_exists_batch(
    conn: &Connection,
    keys: &[(String, String)],
) -> Result<HashSet<(String, String)>> {
    let mut out = HashSet::with_capacity(keys.len());
    read_ast_rows(conn, keys, "blake3_hash, grammar_id", |row| {
        out.insert((row.get(0)?, row.get(1)?));
        Ok(())
    })?;
    Ok(out)
}

fn db_ast_put_batch(conn: &Connection, items: &[(String, String, Vec<u8>)]) -> Result<()> {
    let now = now_unix_ms();
    let mut stmt = conn.prepare_cached(
        "INSERT INTO ast_blobs(blake3_hash, grammar_id, payload, updated_at) VALUES (?1, ?2, ?3, ?4) ON CONFLICT(blake3_hash, grammar_id) DO UPDATE SET payload = excluded.payload, updated_at = excluded.updated_at",
    )?;
    for (h, g, p) in items {
        stmt.execute(params![h, g, p, now])?;
    }
    Ok(())
}

fn db_ast_maintain(
    conn: &Connection,
    max_rows: usize,
    max_bytes: u64,
    force: bool,
) -> Result<AstCacheMaintenanceStats> {
    if !force
        && let Some(raw) = maintenance_value(conn, AST_MAINTENANCE_KEY)?
        && let Ok((rows, bytes, mut stats)) =
            serde_json::from_str::<(usize, u64, AstCacheMaintenanceStats)>(&raw)
        && rows == max_rows
        && bytes == max_bytes
    {
        stats.evicted_rows = 0;
        return Ok(stats);
    }

    let mut stats = conn
        .prepare_cached("SELECT COUNT(*), COALESCE(SUM(LENGTH(payload)), 0) FROM ast_blobs")?
        .query_row([], |row| {
            Ok(AstCacheMaintenanceStats {
                total_rows: row.get(0)?,
                total_bytes: row.get(1)?,
                evicted_rows: 0,
            })
        })?;
    if stats.total_rows > max_rows || stats.total_bytes as u64 > max_bytes {
        evict_unreferenced_ast(conn, max_rows, max_bytes, &mut stats)?;
    }
    db_kv_put(
        conn,
        AST_MAINTENANCE_KEY,
        &serde_json::to_string(&(max_rows, max_bytes, &stats))?,
    )?;
    Ok(stats)
}

fn evict_unreferenced_ast(
    conn: &Connection,
    max_rows: usize,
    max_bytes: u64,
    stats: &mut AstCacheMaintenanceStats,
) -> Result<()> {
    let mut live = HashSet::new();
    {
        let mut stmt =
            conn.prepare_cached("SELECT worktree_id, snapshot_json FROM branch_snapshots")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let wt: String = row.get(0)?;
            let json = row
                .get_ref(1)?
                .as_str()
                .with_context(|| format!("invalid overlay for {wt}"))?;
            let entries: Vec<OverlayFileEntry> = serde_json::from_str(json).with_context(|| {
                format!("cannot determine live AST references for worktree {wt}")
            })?;
            live.extend(
                entries
                    .into_iter()
                    .filter(|e| !e.is_deleted && !e.blake3_hash.is_empty())
                    .map(|e| (e.blake3_hash, e.grammar_id)),
            );
        }
    }
    let mut to_delete = Vec::new();
    {
        // Order solely by `updated_at DESC` so SQLite scans `idx_ast_blobs_updated_at` directly without a temp B-tree.
        let mut stmt = conn.prepare_cached(
            "SELECT blake3_hash, grammar_id, LENGTH(payload) FROM ast_blobs ORDER BY updated_at DESC",
        )?;
        let (mut kept_rows, mut kept_bytes, mut over_cap) = (0usize, 0u64, false);
        for r in stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, usize>(2)?,
            ))
        })? {
            let (h, g, b) = r?;
            let key = (h, g);
            if live.contains(&key) {
                continue;
            }
            let next_bytes = kept_bytes.saturating_add(b as u64);
            if !over_cap && kept_rows < max_rows && next_bytes <= max_bytes {
                kept_rows += 1;
                kept_bytes = next_bytes;
            } else {
                over_cap = true;
                to_delete.push((key, b));
            }
        }
    }
    if !to_delete.is_empty() {
        let mut del = conn
            .prepare_cached("DELETE FROM ast_blobs WHERE blake3_hash = ?1 AND grammar_id = ?2")?;
        for ((hash, grammar), bytes) in to_delete {
            let deleted = del.execute(params![hash, grammar])?;
            stats.evicted_rows += deleted;
            stats.total_rows -= deleted;
            stats.total_bytes -= deleted * bytes;
        }
    }
    Ok(())
}

fn vanished_worktrees(conn: &Connection, now_ms: i64) -> Result<Vec<(String, i64)>> {
    let cutoff = now_ms.saturating_sub(VANISHED_WORKTREE_GRACE_MS);
    let mut vanished = Vec::new();
    let mut stmt = conn.prepare(
        "SELECT b.worktree_id, b.updated_at, COALESCE(NULLIF(b.worktree_root, ''), kv.value)
         FROM branch_snapshots AS b LEFT JOIN kv_store AS kv ON kv.key = ?1 || b.worktree_id
         WHERE b.updated_at < ?2",
    )?;
    let mut rows = stmt.query(params![WORKTREE_ROOT_KV_PREFIX, cutoff])?;
    while let Some(row) = rows.next()? {
        if let Some(root) = row.get::<_, Option<String>>(2)? {
            let path = Path::new(root.trim());
            if path.is_absolute() && matches!(path.try_exists(), Ok(false)) {
                vanished.push((row.get(0)?, row.get(1)?));
            }
        }
    }
    Ok(vanished)
}

fn db_overlay_save(
    conn: &Connection,
    worktree_id: &str,
    base_commit: Option<&str>,
    entries: &[OverlayFileEntry],
) -> Result<()> {
    conn.prepare_cached(
        "INSERT INTO branch_snapshots(worktree_id, base_commit, snapshot_json, updated_at) VALUES (?1, ?2, ?3, ?4) ON CONFLICT(worktree_id) DO UPDATE SET base_commit = excluded.base_commit, snapshot_json = excluded.snapshot_json, updated_at = excluded.updated_at",
    )?
    .execute(params![
        worktree_id,
        base_commit,
        serde_json::to_string(entries)?,
        now_unix_ms()
    ])?;
    Ok(())
}

fn db_overlay_load(conn: &Connection, worktree_id: &str) -> Result<Option<WorktreeOverlayRecord>> {
    let Some((base_commit, json)): Option<(Option<String>, String)> = conn
        .prepare_cached(
            "SELECT base_commit, snapshot_json FROM branch_snapshots WHERE worktree_id = ?1",
        )?
        .query_row(params![worktree_id], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?
    else {
        return Ok(None);
    };
    Ok(Some(WorktreeOverlayRecord {
        worktree_id: worktree_id.into(),
        base_commit,
        entries: serde_json::from_str(&json)?,
    }))
}

fn is_diagnostic_boundary(line: &str) -> bool {
    let t = line.trim_start();
    [
        "error[",
        "error:",
        "warning[",
        "FAIL ",
        "FAILED ",
        "---- ",
        "Traceback (most recent call last):",
        "=== ",
    ]
    .iter()
    .any(|p| t.starts_with(p))
        || t.contains("panicked at")
}

pub fn chunk_spill_text(text: &str) -> Vec<String> {
    let target = SPILL_CHUNK_TARGET_BYTES;
    let mut chunks = Vec::new();
    let (mut start, mut end) = (0, 0);
    for line in text.split_inclusive('\n') {
        let len = end - start;
        if len != 0
            && (len + line.len() > target
                || (len >= target / 2 && is_diagnostic_boundary(line))
                || (len >= target * 3 / 4 && line.trim().is_empty()))
        {
            chunks.push(text[start..end].to_owned());
            start = end;
        }
        end += line.len();
        if line.len() > target * 2 {
            while start < end {
                let split = text.floor_char_boundary((start + target).min(end));
                chunks.push(text[start..split].to_owned());
                start = split;
            }
        }
    }
    if start < end || chunks.is_empty() {
        chunks.push(text[start..].to_owned());
    }
    chunks
}

/// BM25 (k1 = 1.2, b = 0.75) over substring term frequencies.
pub fn score_spill_chunks(chunks: &[&str], query: &str) -> Vec<(usize, f64)> {
    const K1: f64 = 1.2;
    const B: f64 = 0.75;
    let query = query.to_ascii_lowercase();
    let mut seen = HashSet::new();
    let terms: Vec<&str> = query
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|s| s.len() >= 2 && seen.insert(*s))
        .collect();
    if chunks.is_empty() || terms.is_empty() {
        return Vec::new();
    }
    let n = chunks.len() as f64;
    let avg_len = (chunks.iter().map(|c| c.len()).sum::<usize>() as f64 / n).max(1.0);
    // Keep one scratch buffer hot in L1 cache instead of allocating a lowered copy of every chunk
    // and sweeping the entire corpus once per term.
    let mut scratch = String::new();
    let mut postings: Vec<Vec<(usize, f64)>> = (0..terms.len()).map(|_| Vec::new()).collect();
    for (i, chunk) in chunks.iter().enumerate() {
        scratch.clear();
        scratch.push_str(chunk);
        scratch.make_ascii_lowercase();
        for (t_idx, term) in terms.iter().enumerate() {
            let count = scratch.matches(term).count();
            if count > 0 {
                postings[t_idx].push((i, count as f64));
            }
        }
    }
    let mut scores = vec![0.0f64; chunks.len()];
    for matches in postings {
        if matches.is_empty() {
            continue;
        }
        let df = matches.len() as f64;
        let idf = (1.0 + (n - df + 0.5) / (df + 0.5)).ln();
        for (i, tf) in matches {
            scores[i] += idf * (tf * (K1 + 1.0))
                / (tf + K1 * (1.0 - B + B * chunks[i].len() as f64 / avg_len));
        }
    }
    let mut ranked: Vec<_> = scores
        .into_iter()
        .enumerate()
        .filter(|(_, s)| *s > 0.0)
        .collect();
    ranked.sort_unstable_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    ranked
}

fn db_spill_put_prechunked(
    conn: &Connection,
    source: &str,
    content_hash: &str,
    total_bytes: usize,
    chunks: &[String],
) -> Result<SpillMetadata> {
    let now = now_unix_ms();
    if let Some((spill_id, tb, tc)) = conn
        .prepare_cached(
            "SELECT spill_id, total_bytes, total_chunks FROM spills WHERE content_hash = ?1 AND source = ?2 ORDER BY created_at DESC LIMIT 1",
        )?
        .query_row(params![content_hash, source], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get(1)?,
                r.get(2)?,
            ))
        })
        .optional()?
    {
        conn.prepare_cached("UPDATE spills SET created_at = ?1 WHERE spill_id = ?2")?
            .execute(params![now, &spill_id])?;
        return Ok(SpillMetadata {
            spill_id,
            total_bytes: tb,
            total_chunks: tc,
        });
    }
    let (spill_id, total_chunks) = (olem_proto::next_unique_id("spill"), chunks.len());
    conn.prepare_cached(
        "INSERT INTO spills(spill_id, source, total_bytes, total_chunks, created_at, content_hash) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )?
    .execute(params![
        &spill_id,
        source,
        total_bytes,
        total_chunks,
        now,
        content_hash
    ])?;
    let mut stmt = conn.prepare_cached(
        "INSERT INTO spill_chunks(spill_id, chunk_index, content) VALUES (?1, ?2, ?3)",
    )?;
    for (idx, chunk) in chunks.iter().enumerate() {
        stmt.execute(params![&spill_id, idx, chunk])?;
    }
    Ok(SpillMetadata {
        spill_id,
        total_bytes,
        total_chunks,
    })
}

fn build_trigram_fts_query(raw: &str) -> Option<String> {
    let terms: Vec<String> = raw
        .split_whitespace()
        .map(|s| s.replace('"', ""))
        .filter(|s| s.chars().count() >= 3)
        .map(|s| format!("\"{s}\""))
        .collect();
    (!terms.is_empty()).then(|| terms.join(" OR "))
}

fn db_spill_query(
    conn: &Connection,
    spill_id: &str,
    query: Option<&str>,
    offset: usize,
    limit: usize,
) -> Result<SpillPage> {
    let snapshot = conn.unchecked_transaction()?;
    let total_chunks: usize = conn
        .prepare_cached("SELECT total_chunks FROM spills WHERE spill_id = ?1")?
        .query_row([spill_id], |r| r.get(0))
        .optional()?
        .ok_or_else(|| anyhow::anyhow!("unknown spill_id: {spill_id}"))?;
    let read =
        |sql: &str, values: &[&dyn rusqlite::ToSql]| -> rusqlite::Result<Vec<SpillChunkView>> {
            conn.prepare_cached(sql)?
                .query_map(values, |row| {
                    Ok(SpillChunkView {
                        chunk_index: row.get(0)?,
                        score: row.get(1)?,
                        content: row.get(2)?,
                    })
                })?
                .collect()
        };
    let limit = limit.clamp(1, 50);
    let query = query.unwrap_or_default().trim();
    // A filtered page can end well before the last physical chunk.
    let fetch = limit + 1;
    let mut chunks = if offset >= total_chunks {
        Vec::new()
    } else if query.is_empty() {
        read(
            "SELECT chunk_index, 1.0, content FROM spill_chunks WHERE spill_id = ?1 ORDER BY chunk_index LIMIT ?2 OFFSET ?3",
            params![spill_id, fetch, offset],
        )?
    } else if let Some(terms) = build_trigram_fts_query(query) {
        let (lo, hi): (i64, i64) = conn
            .prepare_cached("SELECT MIN(rowid), MAX(rowid) FROM spill_chunks WHERE spill_id = ?1")?
            .query_row([spill_id], |r| Ok((r.get(0)?, r.get(1)?)))?;
        read(
            "SELECT sc.chunk_index, MAX(0.01, -bm25(spill_fts_trigram)), sc.content
             FROM spill_fts_trigram JOIN spill_chunks sc ON sc.rowid = spill_fts_trigram.rowid
             WHERE sc.spill_id = ?1 AND spill_fts_trigram MATCH ?2 AND spill_fts_trigram.rowid BETWEEN ?3 AND ?4
             ORDER BY bm25(spill_fts_trigram), sc.chunk_index LIMIT ?5 OFFSET ?6",
            params![spill_id, terms, lo, hi, fetch, offset],
        ).with_context(|| format!("stage=spill_fts spill_id={spill_id}"))?
    } else {
        read(
            "SELECT chunk_index, 1.0 / (61.0 + chunk_index), content FROM spill_chunks
             WHERE spill_id = ?1 AND INSTR(LOWER(content), ?2) > 0 ORDER BY chunk_index LIMIT ?3 OFFSET ?4",
            params![spill_id, query.to_ascii_lowercase(), fetch, offset],
        )?
    };
    snapshot.commit()?;
    let next_offset = (chunks.len() > limit).then(|| offset + limit);
    chunks.truncate(limit);
    Ok(SpillPage {
        spill_id: spill_id.into(),
        total_chunks,
        offset,
        next_offset,
        chunks,
    })
}

fn db_semantic_headers(conn: &Connection) -> rusqlite::Result<CachedStatement<'_>> {
    // A legacy shadow can coexist with a segmented index. Prefer the manifest,
    // and select both alternatives in the same SQLite snapshot.
    conn.prepare_cached(
        "SELECT config_hash, tree_stamp, edge_count, export_count, segment_count, next_seq, updated_at, lang
         FROM semantic_csr_manifests WHERE worktree_id = ?1 AND (?2 IS NULL OR lang = ?2)
         UNION ALL
         SELECT config_hash, tree_stamp, edge_count, export_count, NULL, NULL, updated_at, lang
         FROM semantic_csr_snapshots s WHERE worktree_id = ?1 AND (?2 IS NULL OR lang = ?2)
           AND NOT EXISTS (SELECT 1 FROM semantic_csr_manifests m
                           WHERE m.worktree_id = s.worktree_id AND m.lang = s.lang)",
    )
}

fn db_semantic_header_row(
    conn: &Connection,
    worktree_id: &str,
    lang: &str,
) -> Result<Option<SemanticHeader>> {
    let mut stmt = db_semantic_headers(conn)?;
    Ok(stmt
        .query_row(params![worktree_id, lang], |row| {
            let segments = row
                .get::<_, Option<usize>>(4)?
                .zip(row.get::<_, Option<u64>>(5)?)
                .map(|(count, next)| (count, next as i64));
            Ok(SemanticHeader {
                updated_at_ms: row.get(6)?,
                config_hash: row.get(0)?,
                tree_stamp: row.get(1)?,
                edge_count: row.get(2)?,
                export_count: row.get(3)?,
                segments,
            })
        })
        .optional()?)
}

fn db_remove_legacy_snapshot(conn: &Connection, entry: &StoredGraph) -> Result<bool> {
    Ok(conn
        .prepare_cached("DELETE FROM semantic_csr_snapshots WHERE worktree_id = ?1 AND lang = ?2")?
        .execute(params![entry.worktree_id, entry.lang])?
        > 0)
}

fn db_semantic_upsert_manifest(
    conn: &Connection,
    entry: &StoredGraph,
    updated_at: i64,
) -> Result<()> {
    conn.prepare_cached(
        "INSERT INTO semantic_csr_manifests(
             worktree_id, lang, config_hash, tree_stamp, edge_count, export_count,
             segment_count, next_seq, storage_mode, migration_state, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'segmented', 'ready', ?9)
         ON CONFLICT(worktree_id, lang) DO UPDATE SET
             config_hash = excluded.config_hash,
             tree_stamp = excluded.tree_stamp,
             edge_count = excluded.edge_count,
             export_count = excluded.export_count,
             segment_count = excluded.segment_count,
             next_seq = excluded.next_seq,
             storage_mode = excluded.storage_mode,
             migration_state = excluded.migration_state,
             updated_at = excluded.updated_at",
    )?
    .execute(params![
        entry.worktree_id,
        entry.lang,
        entry.header.config_hash,
        entry.header.tree_stamp,
        entry.header.edge_count,
        entry.header.export_count,
        entry.graph.segment_count(),
        entry.graph.next_db_seq(),
        updated_at,
    ])?;
    Ok(())
}

fn db_semantic_apply_segment_plan<'a>(
    conn: &Connection,
    entry: &StoredGraph,
    deletes: impl ExactSizeIterator<Item = &'a String>,
    upserts: impl ExactSizeIterator<Item = &'a (i64, EncodedSegment)>,
    updated_at: i64,
) -> Result<CsrWriteMetricDelta> {
    let (worktree_id, lang) = (&entry.worktree_id, &entry.lang);
    let mut metrics = CsrWriteMetricDelta {
        written: upserts.len() as u64,
        deleted: deletes.len() as u64,
        ..Default::default()
    };
    if metrics.deleted > 0 {
        let mut del = conn.prepare_cached(
            "DELETE FROM semantic_csr_segments WHERE worktree_id = ?1 AND lang = ?2 AND file_path = ?3",
        )?;
        for path in deletes {
            del.execute(params![worktree_id, lang, path])?;
        }
    }
    if metrics.written > 0 {
        let mut ins = conn.prepare_cached(
            "INSERT INTO semantic_csr_segments(
                 worktree_id, lang, file_path, segment_seq, segment_hash,
                 edge_count, export_count, segment_blob, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(worktree_id, lang, file_path) DO UPDATE SET
                 segment_seq = excluded.segment_seq,
                 segment_hash = excluded.segment_hash,
                 edge_count = excluded.edge_count,
                 export_count = excluded.export_count,
                 segment_blob = excluded.segment_blob,
                 updated_at = excluded.updated_at",
        )?;
        for (db_seq, seg) in upserts {
            metrics.bytes_written += seg.blob.len() as u64;
            ins.execute(params![
                worktree_id,
                lang,
                &seg.file_path,
                *db_seq,
                &seg.segment_hash,
                seg.edge_count,
                seg.export_count,
                &seg.blob,
                updated_at,
            ])?;
        }
    }
    Ok(metrics)
}

fn db_semantic_save_segments(
    conn: &Connection,
    entry: &StoredGraph,
    encoded_segments: &[(i64, EncodedSegment)],
    legacy_blob: Option<&[u8]>,
    force_overwrite: bool,
) -> Result<CsrWriteMetricDelta> {
    let now = entry.header.updated_at_ms;
    let (worktree_id, lang) = (&entry.worktree_id, &entry.lang);
    let migrated = db_remove_legacy_snapshot(conn, entry)?;

    let mut existing: HashMap<String, (i64, String, usize)> = HashMap::new();
    {
        let mut stmt = conn.prepare_cached(
            "SELECT file_path, segment_seq, segment_hash, LENGTH(segment_blob)
             FROM semantic_csr_segments WHERE worktree_id = ?1 AND lang = ?2",
        )?;
        let rows = stmt.query_map(params![worktree_id, lang], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, usize>(3)?,
            ))
        })?;
        for row in rows {
            let (fp, seq, hash, blob_len) = row?;
            existing.insert(fp, (seq, hash, blob_len));
        }
    }

    // Upsert parent manifest FIRST (ON CONFLICT DO UPDATE, never INSERT OR REPLACE) so FK holds.
    db_semantic_upsert_manifest(conn, entry, now)?;
    if let Some(blob) = legacy_blob {
        conn.prepare_cached(
            "INSERT INTO semantic_csr_snapshots(worktree_id, lang, config_hash, tree_stamp, edge_count, export_count, csr_blob, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(worktree_id, lang) DO UPDATE SET
                 config_hash = excluded.config_hash,
                 tree_stamp = excluded.tree_stamp,
                 edge_count = excluded.edge_count,
                 export_count = excluded.export_count,
                 csr_blob = excluded.csr_blob,
                 updated_at = excluded.updated_at",
        )?
        .execute(params![
            worktree_id,
            lang,
            entry.header.config_hash,
            entry.header.tree_stamp,
            entry.header.edge_count,
            entry.header.export_count,
            blob,
            now,
        ])?;
    }

    let mut seq_updates = Vec::new();
    let mut to_upsert = Vec::new();
    for pair @ (db_seq, seg) in encoded_segments {
        if let Some((old_seq, old_hash, old_len)) = existing.remove(&seg.file_path)
            && !force_overwrite
            && old_hash == seg.segment_hash
            && old_len == seg.blob.len()
        {
            if old_seq != *db_seq {
                seq_updates.push((seg.file_path.as_str(), *db_seq));
            }
            continue;
        }
        to_upsert.push(pair);
    }

    if !seq_updates.is_empty() {
        let mut upd_seq = conn.prepare_cached(
            "UPDATE semantic_csr_segments
             SET segment_seq = ?4, updated_at = ?5
             WHERE worktree_id = ?1 AND lang = ?2 AND file_path = ?3",
        )?;
        for (fp, db_seq) in seq_updates {
            upd_seq.execute(params![worktree_id, lang, fp, db_seq, now])?;
        }
    }

    let mut metrics =
        db_semantic_apply_segment_plan(conn, entry, existing.keys(), to_upsert.into_iter(), now)?;
    metrics.reused = encoded_segments.len() as u64 - metrics.written;
    metrics.migrated = u64::from(migrated);
    Ok(metrics)
}

impl CsrLruCache {
    fn load(
        &self,
        conn: &Connection,
        metrics: &StoreMetrics,
        worktree_id: String,
        lang: String,
        header: SemanticHeader,
    ) -> Result<StoredGraph> {
        metrics.csr_cache_misses.fetch_add(1, Ordering::Relaxed);
        let start = Instant::now();
        let graph = db_decode_semantic_graph(conn, metrics, &worktree_id, &lang, &header)
            .inspect_err(|_| {
                self.tainted
                    .lock()
                    .insert((worktree_id.clone(), lang.clone()));
            })?;
        metrics
            .csr_decode_us
            .fetch_add(start.elapsed().as_micros() as u64, Ordering::Relaxed);
        Ok(StoredGraph {
            worktree_id,
            lang,
            header,
            graph: Arc::new(graph),
        })
    }
}

fn db_decode_semantic_graph(
    conn: &Connection,
    metrics: &StoreMetrics,
    worktree_id: &str,
    lang: &str,
    header: &SemanticHeader,
) -> Result<SegmentedSemanticGraph> {
    // Older readers rely on a monolithic shadow for small segmented indexes.
    // If present, validate it as well so damaged data enters the rebuild path.
    let shadow = conn
        .prepare_cached(
            "SELECT csr_blob FROM semantic_csr_snapshots WHERE worktree_id = ?1 AND lang = ?2",
        )?
        .query_row(params![worktree_id, lang], |row| row.get::<_, Vec<u8>>(0))
        .optional()?
        .map(|blob| CsrSemanticGraph::decode(&blob))
        .transpose()
        .with_context(|| {
            format!("legacy semantic CSR shadow is unreadable for {worktree_id}/{lang}")
        })?;
    let Some((segment_count, next_seq)) = header.segments else {
        metrics.csr_legacy_fallbacks.fetch_add(1, Ordering::Relaxed);
        return Ok(SegmentedSemanticGraph::from_legacy_csr(
            &shadow.context("missing legacy semantic CSR blob")?,
        ));
    };
    drop(shadow);
    let (edge_count, export_count) = (header.edge_count, header.export_count);
    let mut builder = SegmentedGraphBuilder::with_expected_counts(
        segment_count,
        edge_count,
        export_count,
        next_seq,
    );
    let mut row_count = 0usize;
    let mut sum_edges = 0usize;
    let mut sum_exports = 0usize;
    {
        let mut stmt = conn.prepare_cached(
            "SELECT file_path, segment_seq, segment_hash, edge_count, export_count, segment_blob
             FROM semantic_csr_segments
             WHERE worktree_id = ?1 AND lang = ?2
             ORDER BY segment_seq ASC",
        )?;
        let mut cursor = stmt.query(params![worktree_id, lang])?;
        while let Some(row) = cursor.next()? {
            let fp = row
                .get_ref(0)?
                .as_str()
                .context("invalid file_path in semantic_csr_segments")?;
            let seq = row.get::<_, i64>(1)?;
            let hash = row
                .get_ref(2)?
                .as_str()
                .context("invalid segment_hash in semantic_csr_segments")?;
            let ec = row.get::<_, usize>(3)?;
            let exc = row.get::<_, usize>(4)?;
            let blob = row
                .get_ref(5)?
                .as_blob()
                .context("invalid segment_blob in semantic_csr_segments")?;
            row_count += 1;
            sum_edges = sum_edges.saturating_add(ec);
            sum_exports = sum_exports.saturating_add(exc);
            builder.push_segment(fp, seq, hash, blob)?;
        }
    }
    anyhow::ensure!(
        row_count == segment_count && sum_edges == edge_count && sum_exports == export_count,
        "segmented CSR manifest count mismatch for {worktree_id}/{lang}: manifest=({segment_count},{edge_count},{export_count}) actual=({row_count},{sum_edges},{sum_exports})"
    );
    let decoded = builder.finish();
    anyhow::ensure!(
        decoded.segment_count() == segment_count
            && decoded.edge_count() == edge_count
            && decoded.export_count() == export_count,
        "segmented CSR decoded count mismatch for {worktree_id}/{lang}"
    );
    Ok(decoded)
}

// v0.1.20 及更早版本按工作树和符号写入。只导入旧版新写或更新的失败记录。
fn import_v7_failures(conn: &Connection, worktree_id: &str, symbol: Option<&str>) -> Result<()> {
    let mut statement = conn.prepare_cached(
        "SELECT symbol, file_path, error_sig, failed_at FROM pending_test_failures AS p
         WHERE worktree_id = ?1 AND (?2 IS NULL OR symbol = ?2) AND NOT EXISTS (
             SELECT 1 FROM pending_file_failures AS f
             WHERE f.worktree_id=p.worktree_id AND f.symbol=p.symbol AND f.file_path=p.file_path
               AND f.failed_at=p.failed_at AND f.error_sig=p.error_sig)",
    )?;
    let mut rows = statement.query(params![worktree_id, symbol])?;
    while let Some(row) = rows.next()? {
        db_pending_failure_record(
            conn,
            worktree_id,
            row.get_ref(0)?.as_str()?,
            row.get_ref(1)?.as_str()?,
            row.get_ref(2)?.as_str()?,
            row.get(3)?,
        )?;
    }
    Ok(())
}

// 新版在同一事务内先写逐文件明细，再把最近一次失败留给旧版。
// 旧版验证通过后会删除该符号，外键同步清除明细，避免下一次验证重复归因。
fn update_v7_failure(conn: &Connection, worktree_id: &str, symbol: &str) -> Result<()> {
    let saved = conn.prepare_cached(
        "INSERT INTO pending_test_failures(worktree_id, symbol, file_path, error_sig, failed_at)
         SELECT worktree_id, symbol, file_path, error_sig, failed_at FROM pending_file_failures
         WHERE worktree_id=?1 AND symbol=?2 ORDER BY failed_at DESC, file_path LIMIT 1
         ON CONFLICT(worktree_id, symbol) DO UPDATE SET file_path=excluded.file_path,
             error_sig=excluded.error_sig, failed_at=excluded.failed_at",
    )?.execute(params![worktree_id, symbol])?;
    if saved == 0 {
        conn.prepare_cached(
            "DELETE FROM pending_test_failures WHERE worktree_id=?1 AND symbol=?2",
        )?
        .execute(params![worktree_id, symbol])?;
    }
    Ok(())
}

fn db_pending_failure_record(
    conn: &Connection,
    worktree_id: &str,
    symbol: &str,
    file_path: &str,
    error_sig: &str,
    failed_at: i64,
) -> Result<()> {
    conn.prepare_cached(
        "INSERT INTO pending_file_failures(worktree_id, symbol, file_path, error_sig, failed_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(worktree_id, symbol, file_path) DO UPDATE
             SET error_sig=excluded.error_sig, failed_at=excluded.failed_at
             WHERE excluded.failed_at >= pending_file_failures.failed_at",
    )?
    .execute(params![
        worktree_id,
        symbol,
        norm_rel_path(file_path),
        error_sig,
        failed_at
    ])?;
    Ok(())
}

fn db_pending_failure_resolve(
    conn: &Connection,
    worktree_id: &str,
    fix_files: &[String],
    verified_targets: &[String],
    all_files: bool,
    started_ms: u64,
) -> Result<Vec<HistoricalFixHint>> {
    // A passing run cannot explain a failure reported while it was in flight.
    // Keep ties because failure times are stored at millisecond resolution.
    let cutoff = i64::try_from(started_ms).unwrap_or(i64::MAX);
    let mut pending: Vec<(String, String, String)> = Vec::new();
    let mut take = |sql: &str, values: &[&dyn rusqlite::ToSql]| -> Result<()> {
        let mut stmt = conn.prepare_cached(sql)?;
        let mut rows = stmt.query(values)?;
        while let Some(row) = rows.next()? {
            pending.push((row.get(0)?, row.get(1)?, row.get(2)?));
        }
        Ok(())
    };
    if all_files {
        take(
            "DELETE FROM pending_file_failures WHERE worktree_id = ?1 AND failed_at < ?2
              RETURNING symbol, file_path, error_sig",
            params![worktree_id, cutoff],
        )?;
    } else {
        for file in fix_files {
            take("DELETE FROM pending_file_failures WHERE worktree_id = ?1 AND failed_at < ?2 AND file_path = ?3
                  RETURNING symbol, file_path, error_sig", params![worktree_id, cutoff, norm_rel_path(file)])?;
        }
    }
    if pending.is_empty() {
        return Ok(Vec::new());
    }
    let mut changed = HashSet::new();
    for (symbol, _, _) in &pending {
        if changed.insert(symbol) {
            update_v7_failure(conn, worktree_id, symbol)?;
        }
    }
    let now = now_unix_ms();
    let files_str = if fix_files.is_empty() {
        "target file".into()
    } else {
        fix_files[..fix_files.len().min(3)].join(", ")
    };
    let tests_str = verified_targets[..verified_targets.len().min(2)].join(", ");
    let mut created = Vec::with_capacity(pending.len());
    {
        let mut ins = conn.prepare_cached(
            "INSERT INTO historical_fix_clues(worktree_id, symbol, file_path, error_sig, hint, match_basis, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )?;
        for (symbol, file_path, error_sig) in pending {
            let short_err = truncate_chars(&error_sig, 45, "…");
            let hint = truncate_chars(
                &format!(
                    "{symbol} failed ({short_err}); fixed by updating {files_str} & passing {tests_str}"
                ),
                120,
                "…",
            );
            let match_basis = format!(
                "worktree={}, symbol={symbol}, error_sig={short_err}",
                truncate_chars(worktree_id, 8, "")
            );
            ins.execute(params![
                worktree_id,
                &symbol,
                &file_path,
                &error_sig,
                &hint,
                &match_basis,
                now
            ])?;
            created.push(HistoricalFixHint {
                symbol,
                error_sig,
                hint,
                match_basis,
            });
        }
    }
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
    let mut stmt = conn.prepare_cached(
        "SELECT worktree_id, symbol, file_path, error_sig, hint, match_basis FROM historical_fix_clues ORDER BY created_at DESC, id DESC LIMIT 200",
    )?;
    let err_needle = error_hint
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let lowered_syms: Vec<(String, String)> = symbols
        .iter()
        .map(|q| {
            let ql = q.to_ascii_lowercase();
            let q_suf = format!("::{ql}");
            (ql, q_suf)
        })
        .collect();
    let norm_files: Vec<String> = files.iter().map(|f| norm_rel_path(f)).collect();
    let mut scored = Vec::new();
    for r in stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
        ))
    })? {
        let (wt, sym, fp, err_sig, hint, basis) = r?;
        let sym_hit = if lowered_syms.is_empty() {
            false
        } else {
            let sl = sym.to_ascii_lowercase();
            lowered_syms.iter().any(|(ql, q_suf)| {
                sl == *ql
                    || sl.ends_with(q_suf)
                    || (ql.len() > sl.len() + 2
                        && ql.ends_with(&sl)
                        && ql.as_bytes()[ql.len() - sl.len() - 2..ql.len() - sl.len()] == *b"::")
            })
        };
        let file_hit = if norm_files.is_empty() {
            false
        } else {
            let fp_n = norm_rel_path(&fp);
            norm_files.iter().any(|fn_n| {
                fp_n == *fn_n
                    || fp_n
                        .strip_suffix(fn_n.as_str())
                        .is_some_and(|prefix| prefix.ends_with('/'))
            })
        };
        let err_hit = err_needle.as_ref().is_some_and(|n| {
            let el = err_sig.to_ascii_lowercase();
            !el.is_empty() && (el.contains(n) || n.contains(&el))
        });
        if !sym_hit && !file_hit && !err_hit {
            continue;
        }
        let score = if sym_hit { 10 } else { 0 }
            + if file_hit { 4 } else { 0 }
            + if err_hit { 6 } else { 0 }
            + if worktree_id == Some(wt.as_str()) {
                2
            } else {
                0
            };
        scored.push((
            score,
            HistoricalFixHint {
                symbol: sym,
                error_sig: err_sig,
                hint: truncate_chars(&hint, 120, "…"),
                match_basis: basis,
            },
        ));
    }
    scored.sort_by_key(|b| std::cmp::Reverse(b.0));
    let (mut seen, mut out) = (HashSet::new(), Vec::new());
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
    wt: &str,
    tool: &str,
    saved: u64,
    raw: u64,
    folded: u64,
    redactions: u64,
    detail: &str,
) -> Result<()> {
    conn.prepare_cached(
        "INSERT INTO telemetry_events(ts_ms, worktree_id, tool, saved_read_bytes, raw_bytes, folded_bytes, redaction_count, detail) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
    )?
    .execute(params![
        now_unix_ms(),
        wt,
        tool,
        saved,
        raw,
        folded,
        redactions,
        detail
    ])?;
    Ok(())
}

/// An overview may visit many repositories. Do not start writers, migrate their
/// schemas or create a store in an uninitialized project just to read totals.
pub struct TelemetryReader(Connection);

impl TelemetryReader {
    pub fn open(path: &Path) -> Result<Self> {
        open_readonly_connection(path, OpenFlags::empty()).map(Self)
    }

    pub fn totals(
        &self,
        worktree_id: &str,
        limit: usize,
    ) -> Result<BTreeMap<String, ToolTelemetryTotals>> {
        telemetry_totals(&self.0, Some(worktree_id.to_owned()), limit)
    }
}

fn telemetry_totals(
    conn: &Connection,
    worktree_id: Option<String>,
    limit: usize,
) -> Result<BTreeMap<String, ToolTelemetryTotals>> {
    let mut totals = BTreeMap::<String, ToolTelemetryTotals>::new();
    read_telemetry(conn, worktree_id, limit, |event| {
        totals
            .entry(event.tool)
            .or_default()
            .add(&ToolTelemetryTotals {
                events: 1,
                saved_read_bytes: event.saved_read_bytes,
                raw_bytes: event.raw_bytes,
                folded_bytes: event.folded_bytes,
                saved_log_bytes: event.raw_bytes.saturating_sub(event.folded_bytes),
                expanded_log_bytes: event.folded_bytes.saturating_sub(event.raw_bytes),
                expanded_log_events: usize::from(event.folded_bytes > event.raw_bytes),
                redaction_count: event.redaction_count,
            })
    })?;
    Ok(totals)
}

fn read_telemetry(
    conn: &Connection,
    worktree_id: Option<String>,
    limit: usize,
    mut visit: impl FnMut(TelemetryEvent) -> Result<()>,
) -> Result<()> {
    let limit = if limit == 0 {
        10_000
    } else {
        limit.min(i64::MAX as usize)
    };
    // Preserve index scans for both global and worktree-specific reports.
    let filter = if worktree_id.is_some() {
        "WHERE worktree_id = ?2"
    } else {
        ""
    };
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT id, ts_ms, worktree_id, tool, saved_read_bytes, raw_bytes, folded_bytes, redaction_count, detail
         FROM telemetry_events {filter} ORDER BY ts_ms DESC, id DESC LIMIT ?1"
    ))?;
    let mut rows = match &worktree_id {
        Some(id) => stmt.query(params![limit, id])?,
        None => stmt.query([limit])?,
    };
    while let Some(row) = rows.next()? {
        visit(TelemetryEvent {
            id: row.get(0)?,
            ts_ms: row.get(1)?,
            worktree_id: row.get(2)?,
            tool: row.get(3)?,
            // Older versions reported negative byte counts as zero.
            saved_read_bytes: row.get::<_, i64>(4)?.max(0) as u64,
            raw_bytes: row.get::<_, i64>(5)?.max(0) as u64,
            folded_bytes: row.get::<_, i64>(6)?.max(0) as u64,
            redaction_count: row.get::<_, i64>(7)?.max(0) as u64,
            detail: row.get(8)?,
        })?;
    }
    Ok(())
}

fn db_log_watermark_save(conn: &Connection, wm: &LogWatermark) -> Result<()> {
    let updated_at = if wm.updated_at > 0 {
        wm.updated_at
    } else {
        now_unix_ms()
    };
    conn.prepare_cached(
        "INSERT INTO log_watermarks(source_path, byte_offset, file_size, mtime_ms, state_json, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT(source_path) DO UPDATE SET byte_offset=excluded.byte_offset, file_size=excluded.file_size, mtime_ms=excluded.mtime_ms, state_json=excluded.state_json, updated_at=excluded.updated_at",
    )?
    .execute(params![
        wm.source_path,
        wm.byte_offset,
        wm.file_size,
        wm.mtime_ms,
        wm.state_json,
        updated_at
    ])?;
    Ok(())
}

fn db_log_watermark_load(conn: &Connection, source_path: &str) -> Result<Option<LogWatermark>> {
    Ok(conn
        .prepare_cached(
            "SELECT source_path, byte_offset, file_size, mtime_ms, state_json, updated_at FROM log_watermarks WHERE source_path = ?1",
        )?
        .query_row(params![source_path], |r| {
            Ok(LogWatermark {
                source_path: r.get(0)?,
                byte_offset: r.get(1)?,
                file_size: r.get(2)?,
                mtime_ms: r.get(3)?,
                state_json: r.get(4)?,
                updated_at: r.get(5)?,
            })
        })
        .optional()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use olem_proto::EdgeSource;
    use tempfile::tempdir;

    #[tokio::test]
    async fn memory_shared_pool_kv_and_ast_batch_roundtrip() {
        let store = StoreHandle::open(":memory:").unwrap();
        store.kv_put("k1", "v1").await.unwrap();
        assert_eq!(store.kv_get("k1").await.unwrap().as_deref(), Some("v1"));
        let out = store
            .kv_mutate_immediate("k1", |cur| {
                assert_eq!(cur.as_deref(), Some("v1"));
                Ok(Some(("v2".into(), vec![("k2".into(), "extra".into())])))
            })
            .await
            .unwrap();
        assert_eq!(out.as_deref(), Some("v2"));
        assert_eq!(store.kv_get("k2").await.unwrap().as_deref(), Some("extra"));
        let h = blake3_hex(b"hello");
        store
            .ast_put_batch(vec![
                (h.clone(), "typescript".into(), b"ts".to_vec()),
                (h.clone(), "tsx".into(), b"tsx".to_vec()),
            ])
            .await
            .unwrap();
        let got = store
            .ast_get_batch(vec![
                (h.clone(), "typescript".into()),
                (h.clone(), "tsx".into()),
            ])
            .await
            .unwrap();
        assert_eq!(
            got.get(&(h.clone(), "typescript".into()))
                .map(Vec::as_slice),
            Some(&b"ts"[..])
        );
        assert_eq!(
            got.get(&(h.clone(), "tsx".into())).map(Vec::as_slice),
            Some(&b"tsx"[..])
        );
        let exists = store
            .ast_exists_batch(vec![
                (h.clone(), "tsx".into()),
                ("missing".into(), "rust".into()),
            ])
            .await
            .unwrap();
        assert!(exists.contains(&(h, "tsx".into())) && exists.len() == 1);
        store.shutdown().await;
    }

    #[test]
    fn legacy_spills_are_searchable_after_adding_content_hash() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("v4.db");
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "PRAGMA user_version=4;
             CREATE TABLE spills (spill_id TEXT PRIMARY KEY, source TEXT NOT NULL,
                total_bytes INTEGER NOT NULL, total_chunks INTEGER NOT NULL, created_at INTEGER NOT NULL);
             CREATE TABLE spill_chunks (spill_id TEXT NOT NULL, chunk_index INTEGER NOT NULL,
                content TEXT NOT NULL, PRIMARY KEY (spill_id, chunk_index));
             INSERT INTO spill_chunks VALUES ('saved', 0, 'old log entry');",
        ).unwrap();
        conn.execute(
            "INSERT INTO spills VALUES ('saved', 'tool', 13, 1, ?1)",
            [now_unix_ms()],
        )
        .unwrap();
        drop(conn);
        for _ in 0..2 {
            let db = open_and_init_connection(&DbTarget::File(path.clone())).unwrap();
            let result = db_spill_query(&db, "saved", Some("entry"), 0, 5).unwrap();
            assert_eq!(result.chunks[0].content, "old log entry");
            let hash: Option<String> = db.query_row(
                "SELECT content_hash FROM spills INDEXED BY idx_spills_content_hash WHERE spill_id = 'saved'",
                [],
                |row| row.get(0),
            ).unwrap();
            assert_eq!(hash, None);
        }
    }

    #[tokio::test]
    async fn concurrent_first_open_of_fresh_database_never_reports_busy() {
        for round in 0..5 {
            let dir = tempdir().unwrap();
            let db = dir.path().join("olem.db");
            let barrier = Arc::new(std::sync::Barrier::new(16));
            let threads: Vec<_> = (0..16)
                .map(|_| {
                    let (db, barrier) = (db.clone(), Arc::clone(&barrier));
                    thread::spawn(move || {
                        barrier.wait();
                        StoreHandle::open(&db).map_err(|e| format!("{e:#}"))
                    })
                })
                .collect();
            let mut handles = Vec::new();
            for t in threads {
                match t.join().unwrap() {
                    Ok(h) => handles.push(h),
                    Err(e) => panic!("round {round}: concurrent open failed: {e}"),
                }
            }
            for (i, h) in handles.iter().enumerate() {
                h.kv_put(format!("k{i}"), "v").await.unwrap();
                assert_eq!(
                    h.kv_get(format!("k{i}")).await.unwrap().as_deref(),
                    Some("v")
                );
            }
            for h in &handles {
                h.shutdown().await;
            }
        }
    }

    #[tokio::test]
    async fn spill_index_failure_is_distinct_from_no_matches() {
        let dir = tempdir().unwrap();
        let db = dir.path().join("spill.db");
        let store = StoreHandle::open(&db).unwrap();
        let id = store.spill_put("verify", "marker").await.unwrap().spill_id;
        Connection::open(&db)
            .unwrap()
            .execute_batch("DROP TABLE spill_fts_trigram")
            .unwrap();
        let error = store
            .spill_query(&id, Some("marker".into()), 0, 5)
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("spill_fts_trigram"));
        assert!(query_spill_readonly(&db, &id, Some("marker"), 0, 5).is_err());
        assert_eq!(
            store.spill_query(&id, None, 0, 1).await.unwrap().chunks[0].content,
            "marker"
        );
        store.shutdown().await;
    }

    #[tokio::test]
    async fn spill_next_offset_tracks_matches_instead_of_physical_chunks() {
        let store = StoreHandle::open(":memory:").unwrap();
        let body = ["skip", "needle", "skip", "needle", "skip"]
            .into_iter()
            .map(|s| format!("{s} {}\n", "x".repeat(800)))
            .collect::<String>();
        let id = store.spill_put("verify", body).await.unwrap().spill_id;
        for query in ["needle", "ne"] {
            let first = store
                .spill_query(&id, Some(query.into()), 0, 1)
                .await
                .unwrap();
            assert_eq!(first.chunks.len(), 1);
            assert_eq!(first.next_offset, Some(1));
            let last = store
                .spill_query(&id, Some(query.into()), 1, 1)
                .await
                .unwrap();
            assert_ne!(first.chunks[0].chunk_index, last.chunks[0].chunk_index);
            assert_eq!(last.next_offset, None);
            assert_eq!(last.total_chunks, 5);
        }
        store.shutdown().await;
    }

    #[tokio::test]
    async fn spill_offsets_past_the_end_never_repeat_the_first_page() {
        let store = StoreHandle::open(":memory:").unwrap();
        let id = store.spill_put("verify", "marker").await.unwrap().spill_id;
        for q in [None, Some("ma".into()), Some("marker".into())] {
            let page = store.spill_query(&id, q, usize::MAX, 1).await.unwrap();
            assert!(page.chunks.is_empty(), "{page:?}");
        }
        store.shutdown().await;
    }

    #[tokio::test]
    async fn telemetry_rejected_by_sqlite_counts_as_dropped_without_poisoning_the_batch() {
        let dir = tempdir().unwrap();
        let db = dir.path().join("events.db");
        let store = StoreHandle::open(&db).unwrap();
        Connection::open(&db)
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER reject_event BEFORE INSERT ON telemetry_events
             WHEN new.tool = 'bad' BEGIN SELECT RAISE(FAIL, 'event rejected'); END;",
            )
            .unwrap();
        store.record_telemetry_nowait("wt", "bad", 1, 2, 1, 0, "private text");
        store
            .record_telemetry("wt", "good", 1, 2, 1, 0, "ok")
            .await
            .unwrap();
        assert_eq!(store.performance_snapshot().telemetry_dropped, 1);
        let rows = store.load_telemetry_events(None, 0).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].tool, "good");
        store.shutdown().await;
    }

    #[tokio::test]
    async fn counters_outside_sqlite_integer_range_cannot_turn_into_zeros() {
        let store = StoreHandle::open(":memory:").unwrap();
        let max = i64::MAX as u64;
        store
            .record_telemetry("wt", "valid", max, max, max, max, "")
            .await
            .unwrap();
        assert!(
            store
                .record_telemetry("wt", "bad", max + 1, 0, 0, 0, "")
                .await
                .is_err()
        );
        let rows = store.load_telemetry_events(None, 0).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].saved_read_bytes, max);
        let mut cursor = LogWatermark {
            source_path: "events.log".into(),
            byte_offset: max,
            file_size: max,
            mtime_ms: 1,
            state_json: "{}".into(),
            updated_at: 1,
        };
        store.save_log_watermark(cursor.clone()).await.unwrap();
        cursor.file_size += 1;
        assert!(store.save_log_watermark(cursor).await.is_err());
        assert_eq!(
            store
                .load_log_watermark("events.log")
                .await
                .unwrap()
                .unwrap()
                .file_size,
            max
        );
        store.shutdown().await;
    }

    #[tokio::test]
    async fn spill_trigram_and_short_query_roundtrip() {
        let dir = tempdir().unwrap();
        let db = dir.path().join("olem.db");
        let store = StoreHandle::open(&db).unwrap();
        let content =
            "alpha info\n\nerror[E0308]: mismatched types in apply_fee_calc\n\ntrailing xy ok\n";
        let meta = store.spill_put("verify", content).await.unwrap();
        assert_eq!(
            meta.spill_id,
            store.spill_put("verify", content).await.unwrap().spill_id
        );
        let hits = store
            .spill_query(&meta.spill_id, Some("apply_fee_calc".into()), 0, 5)
            .await
            .unwrap();
        assert!(hits.chunks.len() == 1 && hits.chunks[0].content.contains("apply_fee_calc"));
        assert_eq!(
            store
                .spill_query(&meta.spill_id, Some("xy".into()), 0, 5)
                .await
                .unwrap()
                .chunks
                .len(),
            1
        );
        assert_eq!(
            query_spill_readonly(&db, &meta.spill_id, Some("E0308"), 0, 5)
                .unwrap()
                .chunks
                .len(),
            1
        );
        store.shutdown().await;
    }

    #[tokio::test]
    async fn semantic_csr_blob_save_delta_and_subgraph() {
        let store = StoreHandle::open(":memory:").unwrap();
        let edge = |ff: &str, fs: &str, fl, tf: &str, ts: &str, tl| {
            SemanticEdge::new(
                (ff, fs, fl),
                (tf, ts, tl),
                EdgeKind::Calls,
                EdgeSource::SyntaxInferred,
                "call",
            )
        };
        store
            .save_semantic_index(SemanticIndexSnapshot {
                parse_issue: None,
                worktree_id: "wt1".into(),
                lang: "rust".into(),
                config_hash: "cfg1".into(),
                tree_stamp: "t1".into(),
                edges: vec![
                    edge("src/caller.rs", "mid", 10, "src/core.rs", "target_fn", 2),
                    edge("src/top.rs", "main", 4, "src/caller.rs", "mid", 10),
                ],
                exports: vec![ExportedSymbolSig {
                    file: "src/core.rs".into(),
                    symbol: "target_fn".into(),
                    kind: "fn".into(),
                    signature: "pub fn target_fn()".into(),
                    sig_hash: "h1".into(),
                    line: 2,
                }],
            })
            .await
            .unwrap();
        assert_eq!(
            store
                .semantic_snapshot_headers("wt1")
                .await
                .unwrap()
                .remove("rust"),
            Some(("cfg1".into(), "t1".into(), 3))
        );
        let (sub, _) = store
            .query_semantic_impact_subgraph(
                "wt1",
                "rust",
                ("cfg1", "t1"),
                vec!["target_fn".into()],
                vec!["src/core.rs".into()],
                vec![],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            sub.edges.len(),
            2,
            "must include both 1-hop and 2-hop callers"
        );
        let (directory, _) = store
            .query_semantic_impact_subgraph(
                "wt1",
                "rust",
                ("cfg1", "t1"),
                vec![],
                vec!["src/".into()],
                vec![],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(directory.edges.len(), 2);
        assert_eq!(directory.exports.len(), 1);
        let prev = store
            .apply_semantic_delta(SemanticDeltaUpdate {
                worktree_id: "wt1".into(),
                lang: "rust".into(),
                config_hash: "cfg1".into(),
                prev_tree_stamp: "t1".into(),
                tree_stamp: "t2".into(),
                dirty_files: vec!["src/caller.rs".into()],
                removed_files: vec![],
                edges: vec![],
                exports: vec![],
            })
            .await
            .unwrap()
            .unwrap();
        assert_eq!(prev.len(), 0);
        assert_eq!(
            store
                .load_latest_semantic_exports("wt1", "rust")
                .await
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            store
                .load_semantic_index("wt1", "rust", "cfg1", "t2")
                .await
                .unwrap()
                .unwrap()
                .edges
                .len(),
            1
        );
        store.shutdown().await;
    }

    #[tokio::test]
    async fn ast_maintain_keeps_live_overlay_blobs_and_evicts_unreferenced() {
        let store = StoreHandle::open(":memory:").unwrap();
        store
            .ast_put_batch(vec![
                ("live".into(), "rust".into(), vec![1u8; 64]),
                ("old1".into(), "rust".into(), vec![2u8; 64]),
                ("old2".into(), "rust".into(), vec![3u8; 64]),
            ])
            .await
            .unwrap();
        store
            .save_worktree_overlay(
                "wt1",
                None,
                vec![OverlayFileEntry {
                    rel_path: "src/a.rs".into(),
                    blake3_hash: "live".into(),
                    grammar_id: "rust".into(),
                    is_deleted: false,
                }],
            )
            .await
            .unwrap();
        assert_eq!(store.ast_maintain(1).await.unwrap().evicted_rows, 1);
        assert_eq!(
            store
                .ast_exists_batch(vec![("live".into(), "rust".into())])
                .await
                .unwrap()
                .len(),
            1
        );
        store.shutdown().await;
    }

    #[tokio::test]
    async fn changing_an_overlay_releases_previously_live_ast_blobs() {
        let store = StoreHandle::open(":memory:").unwrap();
        let entry = OverlayFileEntry {
            rel_path: "src/lib.rs".into(),
            blake3_hash: "live".into(),
            grammar_id: "rust".into(),
            is_deleted: false,
        };
        store
            .ast_put_batch(vec![("live".into(), "rust".into(), vec![1])])
            .await
            .unwrap();
        store
            .save_worktree_overlay("wt", None, vec![entry])
            .await
            .unwrap();
        assert_eq!(store.ast_maintain(0).await.unwrap().total_rows, 1);
        store
            .save_worktree_overlay("wt", None, vec![])
            .await
            .unwrap();
        assert_eq!(store.ast_maintain(0).await.unwrap().evicted_rows, 1);
        store.shutdown().await;
    }

    #[test]
    fn unreadable_overlay_does_not_authorize_eviction_or_advance_maintenance() {
        let dir = tempdir().unwrap();
        let mut db =
            open_and_init_connection(&DbTarget::File(dir.path().join("corrupt.db"))).unwrap();
        db.execute_batch(
            "DELETE FROM kv_store;
             INSERT INTO ast_blobs VALUES ('live', 'rust', x'01', 1);
             INSERT INTO branch_snapshots(worktree_id, snapshot_json, updated_at) VALUES ('wt', '[{', 1);",
        ).unwrap();
        let policy = RetentionPolicy {
            max_unreferenced_ast_rows: 0,
            ..Default::default()
        };
        let err = db_maintain_retention(&mut db, &policy, false, None, || {}).unwrap_err();
        assert!(format!("{err:#}").contains("wt"));
        assert_eq!(
            db_ast_get_batch(&db, &[("live".into(), "rust".into())])
                .unwrap()
                .len(),
            1
        );
        assert!(db_kv_get(&db, RETENTION_MAINTENANCE_KEY).unwrap().is_none());
    }

    #[tokio::test]
    async fn shutdown_drains_writes_accepted_while_an_earlier_job_is_running() {
        let dir = tempdir().unwrap();
        let db = dir.path().join("closing.db");
        let store = StoreHandle::open(&db).unwrap();
        let writer = store.clone();
        let (entered, started) = oneshot::channel();
        let (release, blocked) = std::sync::mpsc::channel();
        let running = tokio::spawn(async move {
            writer
                .submit_write(1, move |_| {
                    entered.send(()).unwrap();
                    blocked.recv()?;
                    Ok(())
                })
                .await
        });
        started.await.unwrap();
        let closing = store.clone();
        let shutdown = tokio::spawn(async move { closing.shutdown().await });
        tokio::time::timeout(Duration::from_secs(3), async {
            while store.tx.capacity() == store.tx.max_capacity() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        store.record_telemetry_nowait("wt", "final", 1, 2, 1, 0, "last write");
        release.send(()).unwrap();
        running.await.unwrap().unwrap();
        shutdown.await.unwrap();
        let reopened = StoreHandle::open(db).unwrap();
        let rows = reopened.load_telemetry_events(None, 0).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].tool, "final");
        reopened.shutdown().await;
    }

    #[tokio::test]
    async fn cancelling_a_reader_keeps_its_slot_until_sqlite_finishes() {
        let store = StoreHandle::open(":memory:").unwrap();
        let db = store.clone();
        let (entered, started) = oneshot::channel();
        let (release, blocked) = std::sync::mpsc::channel();
        let task = tokio::spawn(async move {
            db.with_reader(move |_| {
                entered.send(()).unwrap();
                blocked.recv()?;
                Ok(())
            })
            .await
        });
        started.await.unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        let free = store.readers.permits.available_permits();
        release.send(()).unwrap();
        store.shutdown().await;
        assert_eq!(free, READ_POOL_SIZE - 1);
    }

    #[tokio::test]
    async fn reader_pool_survives_logical_errors_and_readonly_cache_detects_recreated_db() {
        let dir = tempdir().unwrap();
        let db = dir.path().join("olem.db");
        let store = StoreHandle::open(&db).unwrap();
        let s1 = store
            .spill_put("verify", "error: first_db_marker_alpha")
            .await
            .unwrap();

        // Trigger logical errors across all 4 reader pool slots; connections must NOT be dropped.
        for _ in 0..8 {
            let err = store
                .spill_query("spill-does-not-exist", None, 0, 5)
                .await
                .unwrap_err();
            assert!(err.to_string().contains("unknown spill_id"));
        }
        let populated_slots = store.readers.slots.lock().iter().flatten().count();
        assert!(
            populated_slots >= 1,
            "reader pool slot must survive non-rusqlite logical errors"
        );

        // Warm thread-local readonly cache on `db`, then replace the file at the same path.
        assert_eq!(
            query_spill_readonly(&db, &s1.spill_id, Some("first_db_marker"), 0, 5)
                .unwrap()
                .chunks
                .len(),
            1
        );
        store.shutdown().await;
        std::fs::remove_file(&db).unwrap();
        let _ = std::fs::remove_file(dir.path().join("olem.db-wal"));
        let _ = std::fs::remove_file(dir.path().join("olem.db-shm"));

        let store2 = StoreHandle::open(&db).unwrap();
        let s2 = store2
            .spill_put("verify", "error: second_db_marker_beta")
            .await
            .unwrap();
        assert!(
            query_spill_readonly(&db, &s1.spill_id, None, 0, 5).is_err(),
            "recreated DB at same path must invalidate cached readonly connection by inode"
        );
        assert_eq!(
            query_spill_readonly(&db, &s2.spill_id, Some("second_db_marker"), 0, 5)
                .unwrap()
                .chunks
                .len(),
            1
        );
        store2.shutdown().await;
    }

    #[test]
    fn automatic_sqlite_rollback_cannot_commit_the_rest_of_a_batch() {
        let dir = tempdir().unwrap();
        let mut db =
            open_and_init_connection(&DbTarget::File(dir.path().join("abort.db"))).unwrap();
        db.execute_batch(
            "CREATE TRIGGER abort_batch BEFORE INSERT ON kv_store WHEN new.key = 'stop'
             BEGIN SELECT RAISE(ROLLBACK, 'transaction cancelled'); END;",
        )
        .unwrap();
        let results = Arc::new(std::sync::Mutex::new(Vec::new()));
        let batch = ["first", "stop", "last"]
            .into_iter()
            .map(|key| {
                let results = results.clone();
                let op: CoalescedOp = Box::new(move |db| db_kv_put(db, key, "value"));
                let done: CoalescedDone =
                    Box::new(move |result| results.lock().unwrap().push(result.is_ok()));
                (op, Some(done), None)
            })
            .collect();
        run_coalesced_batch(&mut db, batch, &StoreMetrics::default());
        assert_eq!(*results.lock().unwrap(), [false; 3]);
        for key in ["first", "stop", "last"] {
            assert_eq!(db_kv_get(&db, key).unwrap(), None, "{key}");
        }
        db_kv_put(&db, "after", "ok").unwrap();
    }

    #[test]
    fn coalesced_batch_isolates_failing_savepoint_and_query_plans_use_indexes() {
        let dir = tempdir().unwrap();
        let db = dir.path().join("plan.db");
        let mut conn = open_and_init_connection(&DbTarget::File(db)).unwrap();

        let results = Arc::new(std::sync::Mutex::new(Vec::new()));
        let r1 = Arc::clone(&results);
        let r2 = Arc::clone(&results);
        let r3 = Arc::clone(&results);
        let batch: Vec<BatchWrite> = vec![
            (
                Box::new(|c| db_kv_put(c, "good_1", "v1")),
                Some(Box::new(move |res| {
                    r1.lock().unwrap().push(("good_1", res.is_ok()))
                })),
                None,
            ),
            (
                Box::new(|c| {
                    db_kv_put(c, "rolled_back", "bad")?;
                    anyhow::bail!("synthetic failure inside savepoint")
                }),
                Some(Box::new(move |res| {
                    r2.lock().unwrap().push(("bad", res.is_ok()))
                })),
                None,
            ),
            (
                Box::new(|c| db_kv_put(c, "good_2", "v2")),
                Some(Box::new(move |res| {
                    r3.lock().unwrap().push(("good_2", res.is_ok()))
                })),
                None,
            ),
        ];
        run_coalesced_batch(&mut conn, batch, &StoreMetrics::default());
        let got = results.lock().unwrap().clone();
        assert_eq!(
            got,
            vec![("good_1", true), ("bad", false), ("good_2", true)]
        );
        assert_eq!(db_kv_get(&conn, "good_1").unwrap().as_deref(), Some("v1"));
        assert_eq!(db_kv_get(&conn, "rolled_back").unwrap(), None);
        assert_eq!(db_kv_get(&conn, "good_2").unwrap().as_deref(), Some("v2"));

        // Verify EXPLAIN QUERY PLAN uses indexes without full table scan or temp B-tree sort.
        for sql in [
            "EXPLAIN QUERY PLAN SELECT id, ts_ms, worktree_id, tool, saved_read_bytes, raw_bytes, folded_bytes, redaction_count, detail FROM telemetry_events ORDER BY ts_ms DESC, id DESC LIMIT 50",
            "EXPLAIN QUERY PLAN SELECT id, ts_ms, worktree_id, tool, saved_read_bytes, raw_bytes, folded_bytes, redaction_count, detail FROM telemetry_events WHERE worktree_id = 'wt' ORDER BY ts_ms DESC, id DESC LIMIT 50",
            "EXPLAIN QUERY PLAN SELECT worktree_id, symbol, file_path, error_sig, hint, match_basis FROM historical_fix_clues ORDER BY created_at DESC, id DESC LIMIT 200",
            "EXPLAIN QUERY PLAN SELECT blake3_hash, grammar_id, LENGTH(payload) FROM ast_blobs ORDER BY updated_at DESC",
            "EXPLAIN QUERY PLAN SELECT spill_id, total_bytes FROM spills ORDER BY created_at ASC",
            "EXPLAIN QUERY PLAN SELECT file_path, segment_seq, segment_hash, edge_count, export_count, segment_blob FROM semantic_csr_segments WHERE worktree_id = 'wt' AND lang = 'rust' ORDER BY segment_seq ASC",
        ] {
            let mut stmt = conn.prepare(sql).unwrap();
            let details: Vec<String> = stmt
                .query_map([], |r| r.get::<_, String>(3))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            let joined = details.join(" | ");
            assert!(
                joined.contains("USING INDEX") || joined.contains("USING COVERING INDEX"),
                "expected index scan for `{sql}`, got: {joined}"
            );
            assert!(
                !joined.contains("USE TEMP B-TREE"),
                "unexpected temp B-tree sort for `{sql}`, got: {joined}"
            );
        }
    }

    #[tokio::test]
    async fn spill_busy_retry_respects_configured_wall_time_bound() {
        let dir = tempdir().unwrap();
        let db = dir.path().join("busy.db");
        let store = StoreHandle::open(&db).unwrap();

        // Hold an external IMMEDIATE transaction lock so the writer must time out cleanly within bound.
        let blocker = Connection::open(&db).unwrap();
        blocker.execute_batch("BEGIN IMMEDIATE;").unwrap();

        let t0 = Instant::now();
        let err = store
            .spill_put("verify", "locked payload")
            .await
            .unwrap_err();
        let elapsed = t0.elapsed();
        assert!(
            is_anyhow_sqlite_busy(&err),
            "expected SQLite busy error, got {err:#}"
        );
        assert!(
            elapsed < Duration::from_millis(IMMEDIATE_TX_MAX_WAIT_MS + 1_200),
            "spill_put busy retry exceeded single-layer bound: {elapsed:?}"
        );

        let _ = blocker.execute_batch("ROLLBACK;");
        drop(blocker);
        store.shutdown().await;
    }

    #[tokio::test]
    async fn performance_snapshot_tracks_spill_csr_cache_and_telemetry_drop() {
        let dir = tempdir().unwrap();
        let db = dir.path().join("perf.db");
        let store = StoreHandle::open(&db).unwrap();

        let meta = store
            .spill_put("verify", "error: missing_symbol_alpha in engine")
            .await
            .unwrap();
        let page = store
            .spill_query(&meta.spill_id, Some("missing_symbol_alpha".into()), 0, 5)
            .await
            .unwrap();
        assert_eq!(page.chunks.len(), 1);

        let snap = SemanticIndexSnapshot {
            parse_issue: None,
            worktree_id: "wt".into(),
            lang: "rust".into(),
            config_hash: "cfg".into(),
            tree_stamp: "t1".into(),
            edges: vec![
                SemanticEdge::new(
                    ("src/a.rs", "fa", 1),
                    ("src/b.rs", "fb", 1),
                    EdgeKind::Calls,
                    olem_proto::EdgeSource::SyntaxInferred,
                    "",
                ),
                SemanticEdge::new(
                    ("src/b.rs", "fb", 1),
                    ("src/c.rs", "fc", 1),
                    EdgeKind::Calls,
                    olem_proto::EdgeSource::SyntaxInferred,
                    "",
                ),
            ],
            exports: vec![ExportedSymbolSig {
                file: "src/b.rs".into(),
                symbol: "fb".into(),
                kind: "fn".into(),
                signature: "pub fn fb()".into(),
                sig_hash: "h_fb".into(),
                line: 1,
            }],
        };
        store.save_semantic_index(snap.clone()).await.unwrap();
        // Re-saving identical snapshot should reuse both unchanged segments (0 rewritten).
        store.reset_performance_snapshot();
        store.save_semantic_index(snap).await.unwrap();
        let after_resave = store.performance_snapshot();
        assert_eq!(after_resave.csr_segments_rewritten, 0);
        assert_eq!(after_resave.csr_segments_reused, 2);
        assert_eq!(after_resave.csr_bytes_written, 0);

        // Warm cache hit vs cold cache miss after clearing cache via reopen.
        let _ = store
            .query_semantic_impact_subgraph(
                "wt",
                "rust",
                ("cfg", "t1"),
                vec!["fb".into()],
                vec![],
                vec![],
            )
            .await
            .unwrap();
        let warm = store.performance_snapshot();
        assert_eq!(warm.csr_cache_hits, 1);
        assert_eq!(warm.csr_cache_misses, 0);

        // Verify spill query counters on a fresh snapshot window.
        store.reset_performance_snapshot();
        let _ = store
            .spill_query(&meta.spill_id, Some("missing_symbol_alpha".into()), 0, 5)
            .await
            .unwrap();
        let sp = store.performance_snapshot();
        assert_eq!(sp.spill_queries, 1);
        assert!(sp.reader_queries >= 1);

        // Saturate write_byte_budget temporarily so record_telemetry_nowait drops deterministically.
        let held = Arc::clone(&store.write_byte_budget)
            .acquire_many_owned(store.write_byte_capacity as u32)
            .await
            .unwrap();
        store.record_telemetry_nowait("wt", "explore", 10, 20, 10, 0, "dropped_event");
        drop(held);
        assert_eq!(store.performance_snapshot().telemetry_dropped, 1);

        store.shutdown().await;

        let reopened = StoreHandle::open(&db).unwrap();
        let _ = reopened
            .query_semantic_impact_subgraph(
                "wt",
                "rust",
                ("cfg", "t1"),
                vec!["fb".into()],
                vec![],
                vec![],
            )
            .await
            .unwrap();
        let cold = reopened.performance_snapshot();
        assert_eq!(cold.csr_cache_misses, 1);
        assert_eq!(cold.csr_cache_hits, 0);
        reopened.shutdown().await;
    }

    #[tokio::test]
    async fn fifty_thousand_symbol_single_file_delta_writes_single_segment_bytes() {
        let dir = tempdir().unwrap();
        let db = dir.path().join("scale50k.db");
        let store = StoreHandle::open(&db).unwrap();

        let num_files = 1_000usize;
        let syms_per_file = 50usize;
        let total_syms = num_files * syms_per_file;
        let mut edges = Vec::with_capacity(total_syms);
        let mut exports = Vec::with_capacity(total_syms);
        for f in 0..num_files {
            let file = format!("src/pkg_{:02}/mod_{:04}.rs", f / 100, f);
            let next_file = format!(
                "src/pkg_{:02}/mod_{:04}.rs",
                ((f + 1) % num_files) / 100,
                (f + 1) % num_files
            );
            for s in 0..syms_per_file {
                let id = f * syms_per_file + s;
                let sym = format!("sym_{id}");
                exports.push(ExportedSymbolSig {
                    file: file.clone(),
                    symbol: sym.clone(),
                    kind: "fn".into(),
                    signature: format!("pub fn {sym}()"),
                    sig_hash: format!("h_{id}"),
                    line: s + 1,
                });
                edges.push(SemanticEdge::new(
                    (file.clone(), sym, s + 1),
                    (
                        next_file.clone(),
                        format!("sym_{}", (id + 1) % total_syms),
                        1,
                    ),
                    EdgeKind::Calls,
                    olem_proto::EdgeSource::SyntaxInferred,
                    "",
                ));
            }
        }
        store
            .save_semantic_index(SemanticIndexSnapshot {
                parse_issue: None,
                worktree_id: "wt50k".into(),
                lang: "rust".into(),
                config_hash: "cfg".into(),
                tree_stamp: "t0".into(),
                edges,
                exports,
            })
            .await
            .unwrap();
        let initial_snap = store.performance_snapshot();
        assert_eq!(initial_snap.csr_segments_rewritten, num_files as u64);
        assert!(
            initial_snap.csr_bytes_written > 1_000_000,
            "expected >1 MB full segmented graph, got {}",
            initial_snap.csr_bytes_written
        );

        store.reset_performance_snapshot();
        let dirty_file = "src/pkg_00/mod_0000.rs".to_string();
        let new_edges: Vec<SemanticEdge> = (0..syms_per_file)
            .map(|s| {
                SemanticEdge::new(
                    (dirty_file.clone(), format!("sym_{s}"), s + 100),
                    ("src/pkg_00/mod_0001.rs", format!("sym_{}", 50 + s), 1),
                    EdgeKind::Calls,
                    olem_proto::EdgeSource::SyntaxInferred,
                    "",
                )
            })
            .collect();
        let new_exports: Vec<ExportedSymbolSig> = (0..syms_per_file)
            .map(|s| ExportedSymbolSig {
                file: dirty_file.clone(),
                symbol: format!("sym_{s}"),
                kind: "fn".into(),
                signature: format!("pub fn sym_{s}(v: usize)"),
                sig_hash: format!("h_v2_{s}"),
                line: s + 100,
            })
            .collect();

        let prev = store
            .apply_semantic_delta(SemanticDeltaUpdate {
                worktree_id: "wt50k".into(),
                lang: "rust".into(),
                config_hash: "cfg".into(),
                prev_tree_stamp: "t0".into(),
                tree_stamp: "t1".into(),
                dirty_files: vec![dirty_file],
                removed_files: vec![],
                edges: new_edges,
                exports: new_exports,
            })
            .await
            .unwrap()
            .unwrap();
        assert_eq!(prev.len(), syms_per_file);

        let delta_snap = store.performance_snapshot();
        assert_eq!(delta_snap.csr_segments_rewritten, 1);
        assert_eq!(delta_snap.csr_segments_deleted, 0);
        assert!(
            delta_snap.csr_bytes_written < 8 * 1024,
            "single-file delta on 50k-symbol graph should write single-segment bytes (<8 KiB), got {}",
            delta_snap.csr_bytes_written
        );
        store.shutdown().await;
    }

    #[tokio::test]
    async fn v7_pending_failures_migrate_once_and_rollback_on_history_write_error() {
        let dir = tempdir().unwrap();
        let db = dir.path().join("v7.db");
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch(
            "PRAGMA user_version=7;
             CREATE TABLE pending_test_failures (
                 worktree_id TEXT NOT NULL, symbol TEXT NOT NULL, file_path TEXT NOT NULL,
                 error_sig TEXT NOT NULL, failed_at INTEGER NOT NULL, PRIMARY KEY (worktree_id, symbol));
             INSERT INTO pending_test_failures VALUES ('w','parse','./a/lib.rs','legacy',unixepoch()*1000);",
        ).unwrap();
        drop(conn);
        let store = StoreHandle::open(&db).unwrap();
        store
            .record_pending_failure("w", "parse", "b/lib.rs", "current")
            .await
            .unwrap();
        store.shutdown().await;
        let store = StoreHandle::open(&db).unwrap();
        let conn = Connection::open(&db).unwrap();
        let pending = || {
            conn.query_row("SELECT COUNT(*) FROM pending_file_failures", [], |row| {
                row.get::<_, usize>(0)
            })
            .unwrap()
        };
        assert_eq!(pending(), 2);
        let resolve = |scope, cutoff| {
            store.resolve_pending_failures(
                "w",
                vec!["a/lib.rs".into()],
                vec!["test".into()],
                scope,
                cutoff,
            )
        };
        assert!(
            resolve(VerifiedCoverage::ExplicitCommands, u64::MAX)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            resolve(VerifiedCoverage::Uncovered, u64::MAX)
                .await
                .unwrap()
                .is_empty()
        );
        let first = conn
            .query_row(
                "SELECT MIN(failed_at) FROM pending_file_failures",
                [],
                |row| row.get::<_, u64>(0),
            )
            .unwrap();
        assert!(
            resolve(VerifiedCoverage::FullSuite, first)
                .await
                .unwrap()
                .is_empty()
        );
        conn.execute_batch("CREATE TRIGGER reject_history BEFORE INSERT ON historical_fix_clues BEGIN SELECT RAISE(ABORT, 'fixture'); END;").unwrap();
        assert!(
            resolve(VerifiedCoverage::FullSuite, u64::MAX)
                .await
                .is_err()
        );
        assert_eq!(pending(), 2);
        conn.execute_batch("DROP TRIGGER reject_history;").unwrap();
        let partial = resolve(VerifiedCoverage::AffectedTargets, u64::MAX)
            .await
            .unwrap();
        assert_eq!(partial.len(), 1);
        assert_eq!(partial[0].error_sig, "legacy");
        let full = resolve(VerifiedCoverage::FullSuite, u64::MAX)
            .await
            .unwrap();
        assert_eq!(full.len(), 1);
        assert_eq!(full[0].error_sig, "current");
        assert_eq!(pending(), 0);
        store.shutdown().await;
    }

    #[tokio::test]
    async fn v7_writes_after_downgrade_are_imported_atomically_by_worktree() {
        let dir = tempdir().unwrap();
        let db = dir.path().join("versions.db");
        let store = StoreHandle::open(&db).unwrap();
        store
            .record_pending_failure("w", "run", "a.rs", "current")
            .await
            .unwrap();
        let old = Connection::open(&db).unwrap();
        // 与发布版的冲突目标一致。直接更改旧表主键会导致这条语句无法准备。
        let downgrade = |wt, path, sig| {
            old.execute(
                "INSERT INTO pending_test_failures VALUES (?1, 'run', ?2, ?3, 1)
                 ON CONFLICT(worktree_id, symbol) DO UPDATE SET file_path=excluded.file_path,
                     error_sig=excluded.error_sig, failed_at=excluded.failed_at",
                params![wt, path, sig],
            )
            .unwrap();
        };
        downgrade("another", "b.rs", "separate");
        downgrade("w", "./b.rs", "rollback");
        let resolve = || {
            store.resolve_pending_failures(
                "w",
                vec!["b.rs".into()],
                vec!["cargo test".into()],
                VerifiedCoverage::AffectedTargets,
                u64::MAX,
            )
        };
        old.execute_batch("CREATE TRIGGER reject_import BEFORE INSERT ON pending_file_failures BEGIN SELECT RAISE(ABORT, 'fixture'); END;").unwrap();
        assert!(resolve().await.is_err());
        let remaining = || {
            old.query_row("SELECT COUNT(*) FROM pending_test_failures", [], |row| {
                row.get::<_, usize>(0)
            })
            .unwrap()
        };
        assert_eq!(remaining(), 2);
        old.execute_batch("DROP TRIGGER reject_import;").unwrap();
        let partial = resolve().await.unwrap();
        assert_eq!(partial.len(), 1);
        assert_eq!(partial[0].error_sig, "rollback");
        assert_eq!(remaining(), 2);
        let visible: (String, String) = old
            .query_row(
                "SELECT file_path, error_sig FROM pending_test_failures WHERE worktree_id='w'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(visible, ("a.rs".into(), "current".into()));
        downgrade("w", "./a.rs", "older");
        let full = store
            .resolve_pending_failures(
                "w",
                vec![],
                vec!["cargo test".into()],
                VerifiedCoverage::FullSuite,
                u64::MAX,
            )
            .await
            .unwrap();
        assert_eq!(full.len(), 1);
        assert_eq!(full[0].error_sig, "current");
        assert_eq!(remaining(), 1);
        store.shutdown().await;
    }

    #[tokio::test]
    async fn old_cli_resolving_a_failure_leaves_no_credit_for_unrelated_later_changes() {
        let dir = tempdir().unwrap();
        let db = dir.path().join("downgrade.db");
        let store = StoreHandle::open(&db).unwrap();
        store
            .record_pending_failure("w", "read", "a.rs", "error")
            .await
            .unwrap();
        store
            .record_pending_failure("other", "read", "b.rs", "separate")
            .await
            .unwrap();
        let old = Connection::open(&db).unwrap();
        old.execute_batch("PRAGMA foreign_keys=ON;").unwrap();
        assert_eq!(
            old.execute(
                "DELETE FROM pending_test_failures WHERE worktree_id=?1",
                ["w"],
            )
            .unwrap(),
            1
        );
        let resolve = |wt: &'static str| {
            store.resolve_pending_failures(
                wt,
                vec!["later.rs".into()],
                vec!["cargo test".into()],
                VerifiedCoverage::FullSuite,
                u64::MAX,
            )
        };
        assert!(resolve("w").await.unwrap().is_empty());
        let remaining = resolve("other").await.unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].error_sig, "separate");
        store.shutdown().await;
    }

    #[tokio::test]
    async fn pending_failures_survive_partial_verification_and_same_named_symbols() {
        let dir = tempdir().unwrap();
        let store = StoreHandle::open(dir.path().join("clues.db")).unwrap();
        for (wt, path, error) in [
            ("one", "a/lib.rs", "first"),
            ("one", "b/lib.rs", "second"),
            ("two", "a/lib.rs", "third"),
        ] {
            store
                .record_pending_failure(wt, "parse", path, error)
                .await
                .unwrap();
        }
        let resolve = |wt: &str, paths: &[&str]| {
            store.resolve_pending_failures(
                wt.to_owned(),
                paths.iter().map(|p| p.to_string()).collect(),
                vec!["cargo test".into()],
                VerifiedCoverage::AffectedTargets,
                u64::MAX,
            )
        };
        assert!(resolve("one", &["lib.rs"]).await.unwrap().is_empty());
        assert!(resolve("one", &[]).await.unwrap().is_empty());
        let first = resolve("one", &["./a/lib.rs", "a/lib.rs"]).await.unwrap();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].error_sig, "first");
        assert!(resolve("one", &["a/lib.rs"]).await.unwrap().is_empty());
        let second = resolve("one", &["b/lib.rs"]).await.unwrap();
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].error_sig, "second");
        let third = resolve("two", &["a/lib.rs"]).await.unwrap();
        assert_eq!(third.len(), 1);
        assert_eq!(third[0].error_sig, "third");
        store.shutdown().await;
    }

    #[tokio::test]
    async fn non_ascii_worktree_id_does_not_panic_writer_thread() {
        let dir = tempdir().unwrap();
        let store = StoreHandle::open(dir.path().join("utf8.db")).unwrap();
        let wt = "测试项目工作区-abc";
        store
            .record_pending_failure(wt, "sym_a", "src/lib.rs", "boom")
            .await
            .unwrap();
        let hints = store
            .resolve_pending_failures(
                wt,
                vec!["src/lib.rs".into()],
                vec!["cargo test".into()],
                VerifiedCoverage::FullSuite,
                u64::MAX,
            )
            .await
            .unwrap();
        assert_eq!(hints.len(), 1);
        store.kv_put("alive", "yes").await.unwrap();
        assert_eq!(store.kv_get("alive").await.unwrap().as_deref(), Some("yes"));
        store.shutdown().await;
    }

    #[tokio::test]
    async fn fix_clues_rejects_empty_error_sig_and_unbounded_filename_suffix() {
        let dir = tempdir().unwrap();
        let store = StoreHandle::open(dir.path().join("clues.db")).unwrap();
        store
            .record_pending_failure("wt1", "sym_empty", "src/mylib.rs", "")
            .await
            .unwrap();
        store
            .resolve_pending_failures(
                "wt1",
                vec!["src/mylib.rs".into()],
                vec!["t".into()],
                VerifiedCoverage::AffectedTargets,
                u64::MAX,
            )
            .await
            .unwrap();
        let clues = store
            .query_fix_clues(
                Some("wt1".into()),
                vec![],
                vec!["lib.rs".into()],
                Some("timeout".into()),
                10,
            )
            .await
            .unwrap();
        assert!(
            clues.is_empty(),
            "empty error_sig and 'mylib.rs' must not match 'timeout'/'lib.rs': {clues:?}"
        );
        assert_eq!(build_trigram_fts_query("a\"b"), None);
        assert_eq!(
            build_trigram_fts_query("\"abc\""),
            Some("\"abc\"".to_string())
        );
        store.shutdown().await;
    }

    #[test]
    fn score_spill_chunks_matches_reference_across_ascii_and_unicode() {
        fn ref_score(chunks: &[&str], query: &str) -> Vec<(usize, f64)> {
            let query = query.to_ascii_lowercase();
            let mut seen = HashSet::new();
            let mut terms = query
                .split(|c: char| !c.is_alphanumeric() && c != '_')
                .filter(|s| s.len() >= 2 && seen.insert(*s))
                .peekable();
            if chunks.is_empty() || terms.peek().is_none() {
                return Vec::new();
            }
            let lowered: Vec<_> = chunks.iter().map(|c| c.to_ascii_lowercase()).collect();
            let n = chunks.len() as f64;
            let avg_len = (lowered.iter().map(String::len).sum::<usize>() as f64 / n).max(1.0);
            let mut scores = vec![0.0f64; chunks.len()];
            for term in terms {
                let mut matches = Vec::new();
                for (i, chunk) in lowered.iter().enumerate() {
                    let count = chunk.matches(term).count();
                    if count > 0 {
                        matches.push((i, count as f64));
                    }
                }
                let df = matches.len() as f64;
                let idf = (1.0 + (n - df + 0.5) / (df + 0.5)).ln();
                for (i, tf) in matches {
                    scores[i] += idf * (tf * 2.2)
                        / (tf + 1.2 * (0.25 + 0.75 * lowered[i].len() as f64 / avg_len));
                }
            }
            let mut ranked: Vec<_> = scores
                .into_iter()
                .enumerate()
                .filter(|(_, s)| *s > 0.0)
                .collect();
            ranked.sort_unstable_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            ranked
        }

        let chunks = [
            "INFO normal payload without hits",
            "ERROR Missing_Symbol_42 in Engine_Core; TIMEOUT",
            "测试 中文 mixed_CASE aaAaAAA engine_core",
            "missing_symbol_42 missing_symbol_42",
        ];
        for q in [
            "missing_symbol_42 engine_core timeout",
            "aaaa 测试",
            "中文",
            "x",
        ] {
            assert_eq!(score_spill_chunks(&chunks, q), ref_score(&chunks, q), "{q}");
        }
    }
}
