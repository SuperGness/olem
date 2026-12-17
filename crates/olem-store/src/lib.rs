use anyhow::{Context, Result};
use olem_proto::{
    CsrSemanticGraph, EncodedSegment, ExportedSymbolSig, HistoricalFixHint, SegmentedGraphBuilder,
    SegmentedSemanticGraph, SemanticDeltaUpdate, SemanticIndexSnapshot, SpillChunkView, SpillPage,
    norm_rel_path,
};
#[cfg(test)]
use olem_proto::{EdgeKind, SemanticEdge};
use rusqlite::{Connection, OpenFlags, OptionalExtension, PrepFlags, Statement, params};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};

pub const CURRENT_SCHEMA_VERSION: i32 = 6;

const SPILL_CHUNK_TARGET_BYTES: usize = 1200;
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
type CoalescedOp = Box<dyn FnOnce(&CachedConn) -> Result<()> + Send + 'static>;
type CoalescedDone = Box<dyn FnOnce(Result<()>) + Send + 'static>;

struct SendStmt(Statement<'static>);

// SAFETY: `SendStmt` is exclusively owned inside `CachedConn` alongside the heap-pinned
// `Box<Connection>` from which it was prepared (`SQLITE_OPEN_NO_MUTEX` multi-thread mode).
// `CachedConn` is `Send` and `!Sync`, so a connection and its cached prepared statements
// move between threads only as an exclusive unit and are never accessed concurrently.
unsafe impl Send for SendStmt {}

struct CachedConn {
    cache: RefCell<VecDeque<(Box<str>, SendStmt)>>,
    conn: Box<Connection>,
}

impl CachedConn {
    fn new(conn: Connection) -> Self {
        Self {
            cache: RefCell::new(VecDeque::with_capacity(STMT_CACHE_CAPACITY)),
            conn: Box::new(conn),
        }
    }

    fn prepare_cached<'a>(&'a self, sql: &str) -> rusqlite::Result<CachedStmt<'a>> {
        let key = sql.trim();
        let hit_pos = self.cache.borrow().iter().rposition(|(k, _)| &**k == key);
        if let Some(pos) = hit_pos
            && let Some((saved_key, SendStmt(static_stmt))) = self.cache.borrow_mut().remove(pos)
        {
            // SAFETY: `static_stmt` was prepared from `&*self.conn` and `'a` is bounded by `&'a self`.
            let stmt: Statement<'a> =
                unsafe { std::mem::transmute::<Statement<'static>, Statement<'a>>(static_stmt) };
            return Ok(CachedStmt {
                owner: self,
                key: Some(saved_key),
                stmt: Some(stmt),
            });
        }
        let stmt = self
            .conn
            .prepare_with_flags(key, PrepFlags::SQLITE_PREPARE_PERSISTENT)?;
        Ok(CachedStmt {
            owner: self,
            key: Some(key.into()),
            stmt: Some(stmt),
        })
    }
}

impl Deref for CachedConn {
    type Target = Connection;
    #[inline]
    fn deref(&self) -> &Connection {
        &self.conn
    }
}

impl DerefMut for CachedConn {
    #[inline]
    fn deref_mut(&mut self) -> &mut Connection {
        &mut self.conn
    }
}

impl Drop for CachedConn {
    fn drop(&mut self) {
        // Finalize every cached `sqlite3_stmt` BEFORE `self.conn` closes `sqlite3*`.
        self.cache.get_mut().clear();
    }
}

struct CachedStmt<'a> {
    owner: &'a CachedConn,
    key: Option<Box<str>>,
    stmt: Option<Statement<'a>>,
}

impl<'a> Deref for CachedStmt<'a> {
    type Target = Statement<'a>;
    #[inline]
    fn deref(&self) -> &Statement<'a> {
        self.stmt.as_ref().expect("CachedStmt active")
    }
}

impl<'a> DerefMut for CachedStmt<'a> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Statement<'a> {
        self.stmt.as_mut().expect("CachedStmt active")
    }
}

impl<'a> Drop for CachedStmt<'a> {
    fn drop(&mut self) {
        if let (Some(key), Some(mut stmt)) = (self.key.take(), self.stmt.take()) {
            stmt.clear_bindings();
            // SAFETY: `stmt` was prepared from `&*self.owner.conn`, which lives at a fixed heap
            // address inside `Box<Connection>` and outlives `self.owner.cache` (`CachedConn::drop`
            // clears `cache` before dropping `conn`).
            let static_stmt: Statement<'static> =
                unsafe { std::mem::transmute::<Statement<'a>, Statement<'static>>(stmt) };
            let mut cache = self.owner.cache.borrow_mut();
            if cache.len() >= STMT_CACHE_CAPACITY {
                cache.pop_front();
            }
            cache.push_back((key, SendStmt(static_stmt)));
        }
    }
}

struct ImmediateTxGuard<'a> {
    db: &'a CachedConn,
    committed: bool,
}

impl<'a> ImmediateTxGuard<'a> {
    fn begin(db: &'a CachedConn) -> rusqlite::Result<Self> {
        db.conn.execute_batch("BEGIN IMMEDIATE;")?;
        Ok(Self {
            db,
            committed: false,
        })
    }

    fn commit(mut self) -> rusqlite::Result<()> {
        self.db.conn.execute_batch("COMMIT;")?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for ImmediateTxGuard<'_> {
    fn drop(&mut self) {
        if !self.committed && !self.db.conn.is_autocommit() {
            let _ = self.db.conn.execute_batch("ROLLBACK;");
        }
    }
}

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
    Exclusive(Box<dyn FnOnce(&mut CachedConn) -> bool + Send + 'static>),
    Coalesced {
        op: CoalescedOp,
        done: Option<CoalescedDone>,
    },
    Shutdown(oneshot::Sender<()>),
}

struct WriteJob {
    _permit: Option<OwnedSemaphorePermit>,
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
    fn snapshot(&self) -> StorePerformanceSnapshot {
        StorePerformanceSnapshot {
            writer_jobs: self.writer_jobs.load(Ordering::Relaxed),
            writer_queue_wait_us: self.writer_queue_wait_us.load(Ordering::Relaxed),
            writer_exec_us: self.writer_exec_us.load(Ordering::Relaxed),
            sqlite_busy_retries: self.sqlite_busy_retries.load(Ordering::Relaxed),
            sqlite_busy_wait_us: self.sqlite_busy_wait_us.load(Ordering::Relaxed),
            reader_queries: self.reader_queries.load(Ordering::Relaxed),
            reader_pool_wait_us: self.reader_pool_wait_us.load(Ordering::Relaxed),
            spill_queries: self.spill_queries.load(Ordering::Relaxed),
            spill_query_us: self.spill_query_us.load(Ordering::Relaxed),
            csr_cache_hits: self.csr_cache_hits.load(Ordering::Relaxed),
            csr_cache_misses: self.csr_cache_misses.load(Ordering::Relaxed),
            csr_legacy_fallbacks: self.csr_legacy_fallbacks.load(Ordering::Relaxed),
            csr_lazy_migrations: self.csr_lazy_migrations.load(Ordering::Relaxed),
            csr_segments_rewritten: self.csr_segments_rewritten.load(Ordering::Relaxed),
            csr_segments_deleted: self.csr_segments_deleted.load(Ordering::Relaxed),
            csr_segments_reused: self.csr_segments_reused.load(Ordering::Relaxed),
            csr_bytes_written: self.csr_bytes_written.load(Ordering::Relaxed),
            csr_encode_us: self.csr_encode_us.load(Ordering::Relaxed),
            csr_decode_us: self.csr_decode_us.load(Ordering::Relaxed),
            telemetry_dropped: self.telemetry_dropped.load(Ordering::Relaxed),
        }
    }

    fn reset(&self) {
        self.writer_jobs.store(0, Ordering::Relaxed);
        self.writer_queue_wait_us.store(0, Ordering::Relaxed);
        self.writer_exec_us.store(0, Ordering::Relaxed);
        self.sqlite_busy_retries.store(0, Ordering::Relaxed);
        self.sqlite_busy_wait_us.store(0, Ordering::Relaxed);
        self.reader_queries.store(0, Ordering::Relaxed);
        self.reader_pool_wait_us.store(0, Ordering::Relaxed);
        self.spill_queries.store(0, Ordering::Relaxed);
        self.spill_query_us.store(0, Ordering::Relaxed);
        self.csr_cache_hits.store(0, Ordering::Relaxed);
        self.csr_cache_misses.store(0, Ordering::Relaxed);
        self.csr_legacy_fallbacks.store(0, Ordering::Relaxed);
        self.csr_lazy_migrations.store(0, Ordering::Relaxed);
        self.csr_segments_rewritten.store(0, Ordering::Relaxed);
        self.csr_segments_deleted.store(0, Ordering::Relaxed);
        self.csr_segments_reused.store(0, Ordering::Relaxed);
        self.csr_bytes_written.store(0, Ordering::Relaxed);
        self.csr_encode_us.store(0, Ordering::Relaxed);
        self.csr_decode_us.store(0, Ordering::Relaxed);
        self.telemetry_dropped.store(0, Ordering::Relaxed);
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

struct CachedCsrEntry {
    worktree_id: String,
    lang: String,
    config_hash: String,
    tree_stamp: String,
    csr: Arc<SegmentedSemanticGraph>,
}

#[derive(Default)]
struct CsrLruCache {
    entries: std::sync::Mutex<Vec<CachedCsrEntry>>,
}

impl CsrLruCache {
    fn get(
        &self,
        worktree_id: &str,
        lang: &str,
        config_hash: &str,
        tree_stamp: &str,
    ) -> Option<Arc<SegmentedSemanticGraph>> {
        let mut guard = self.entries.lock().ok()?;
        let pos = guard.iter().position(|e| {
            e.worktree_id == worktree_id
                && e.lang == lang
                && e.config_hash == config_hash
                && e.tree_stamp == tree_stamp
        })?;
        let entry = guard.remove(pos);
        let csr = Arc::clone(&entry.csr);
        guard.push(entry);
        Some(csr)
    }

    fn put(
        &self,
        worktree_id: String,
        lang: String,
        config_hash: String,
        tree_stamp: String,
        csr: Arc<SegmentedSemanticGraph>,
    ) {
        let Ok(mut guard) = self.entries.lock() else {
            return;
        };
        guard.retain(|e| !(e.worktree_id == worktree_id && e.lang == lang));
        if guard.len() >= CSR_CACHE_CAP {
            guard.remove(0);
        }
        guard.push(CachedCsrEntry {
            worktree_id,
            lang,
            config_hash,
            tree_stamp,
            csr,
        });
    }

    fn clear(&self) {
        if let Ok(mut guard) = self.entries.lock() {
            guard.clear();
        }
    }
}

struct CachedAstMaint {
    checked_at_ms: i64,
    max_rows: usize,
    max_bytes: u64,
    stats: AstCacheMaintenanceStats,
}

struct ReaderPool {
    target: DbTarget,
    slots: [std::sync::Mutex<Option<CachedConn>>; READ_POOL_SIZE],
    next_idx: AtomicUsize,
    closed: AtomicBool,
    permits: Arc<Semaphore>,
}

impl ReaderPool {
    fn new(target: DbTarget) -> Self {
        Self {
            target,
            slots: std::array::from_fn(|_| std::sync::Mutex::new(None)),
            next_idx: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
            permits: Arc::new(Semaphore::new(READ_POOL_SIZE)),
        }
    }

    fn open_conn(&self) -> Result<CachedConn> {
        match &self.target {
            DbTarget::File(path) => open_readonly_connection(path),
            DbTarget::SharedMemory(uri) => {
                let conn = Connection::open_with_flags(
                    uri,
                    OpenFlags::SQLITE_OPEN_READ_ONLY
                        | OpenFlags::SQLITE_OPEN_URI
                        | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                )
                .with_context(|| format!("failed to open shared-memory reader {uri}"))?;
                conn.execute_batch(
                    "PRAGMA query_only = ON; PRAGMA busy_timeout = 2000; PRAGMA temp_store = MEMORY; PRAGMA cache_size = -8192;",
                )?;
                Ok(CachedConn::new(conn))
            }
        }
    }

    fn close_all(&self) {
        self.closed.store(true, Ordering::Release);
        for slot in &self.slots {
            if let Ok(mut g) = slot.lock() {
                let _ = g.take();
            }
        }
    }
}

fn begin_immediate_with_retry<'a>(
    conn: &'a CachedConn,
    metrics: Option<&StoreMetrics>,
) -> Result<ImmediateTxGuard<'a>> {
    let (deadline, mut backoff_ms) = (
        Instant::now() + Duration::from_millis(IMMEDIATE_TX_MAX_WAIT_MS),
        5u64,
    );
    loop {
        match ImmediateTxGuard::begin(conn) {
            Ok(tx) => return Ok(tx),
            Err(e) if is_rusqlite_busy(&e) && Instant::now() < deadline => {
                let sleep_t0 = Instant::now();
                thread::sleep(Duration::from_millis(backoff_ms));
                if let Some(m) = metrics {
                    m.sqlite_busy_retries.fetch_add(1, Ordering::Relaxed);
                    m.sqlite_busy_wait_us
                        .fetch_add(sleep_t0.elapsed().as_micros() as u64, Ordering::Relaxed);
                }
                backoff_ms = (backoff_ms * 2).min(160);
            }
            Err(e) => return Err(e.into()),
        }
    }
}

#[cfg(test)]
fn run_coalesced_batch(
    conn: &mut CachedConn,
    batch: Vec<(
        CoalescedOp,
        Option<CoalescedDone>,
        Option<OwnedSemaphorePermit>,
    )>,
) {
    run_coalesced_batch_with_metrics(conn, batch, None);
}

fn run_coalesced_batch_with_metrics(
    conn: &mut CachedConn,
    batch: Vec<(
        CoalescedOp,
        Option<CoalescedDone>,
        Option<OwnedSemaphorePermit>,
    )>,
    metrics: Option<&StoreMetrics>,
) {
    let tx = match begin_immediate_with_retry(conn, metrics) {
        Ok(tx) => tx,
        Err(err) => {
            let msg = err.to_string();
            for (_, done, permit) in batch {
                drop(permit);
                if let Some(cb) = done {
                    cb(Err(anyhow::anyhow!("{msg}")));
                }
            }
            return;
        }
    };

    let use_savepoints = batch.len() > 1;
    let mut outcomes: Vec<(
        Option<CoalescedDone>,
        Result<()>,
        Option<OwnedSemaphorePermit>,
    )> = Vec::with_capacity(batch.len());
    let mut any_ok = false;

    for (op, done, permit) in batch {
        let res = if use_savepoints {
            match tx.db.conn.execute_batch("SAVEPOINT olem_job;") {
                Ok(()) => match op(tx.db) {
                    Ok(()) => tx
                        .db
                        .conn
                        .execute_batch("RELEASE SAVEPOINT olem_job;")
                        .map_err(anyhow::Error::from),
                    Err(e) => {
                        let _ = tx.db.conn.execute_batch(
                            "ROLLBACK TO SAVEPOINT olem_job; RELEASE SAVEPOINT olem_job;",
                        );
                        Err(e)
                    }
                },
                Err(e) => Err(e.into()),
            }
        } else {
            op(tx.db)
        };
        if res.is_ok() {
            any_ok = true;
        }
        outcomes.push((done, res, permit));
    }

    let commit_err: Option<String> = if any_ok {
        tx.commit().err().map(|e| e.to_string())
    } else {
        drop(tx);
        None
    };

    for (done, res, permit) in outcomes {
        drop(permit);
        if let Some(cb) = done {
            match (res, &commit_err) {
                (Err(e), _) => cb(Err(e)),
                (Ok(()), Some(ce)) => cb(Err(anyhow::anyhow!("SQLite commit failed: {ce}"))),
                (Ok(()), None) => cb(Ok(())),
            }
        }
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
    tainted_semantic: Arc<std::sync::Mutex<HashSet<(String, String)>>>,
    ast_maint_cache: Arc<std::sync::Mutex<Option<CachedAstMaint>>>,
    ast_stats_dirty: Arc<AtomicBool>,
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
        if let Some((legacy_path, mark_complete)) = legacy_op_db
            && let Err(err) = db_import_legacy_op_kv(&mut conn, legacy_path, mark_complete)
        {
            olem_proto::log_daemon_event(
                "warn",
                "legacy_db_op_migration_failed",
                &format!("path={} error={err:#}", legacy_path.display()),
            );
        }
        let metrics = Arc::new(StoreMetrics::default());
        let writer_metrics = Arc::clone(&metrics);
        let (tx, mut rx) = mpsc::channel::<WriteJob>(256);
        thread::Builder::new()
            .name("olem-store-writer".into())
            .spawn(move || {
                let mut pending: Option<WriteJob> = None;
                let mut shutdown_ack: Option<oneshot::Sender<()>> = None;
                loop {
                    let Some(job) = pending.take().or_else(|| rx.blocking_recv()) else {
                        break;
                    };
                    let now = Instant::now();
                    writer_metrics.writer_queue_wait_us.fetch_add(
                        now.saturating_duration_since(job.enqueued_at).as_micros() as u64,
                        Ordering::Relaxed,
                    );
                    match job.kind {
                        WriteJobKind::Exclusive(run) => {
                            writer_metrics.writer_jobs.fetch_add(1, Ordering::Relaxed);
                            let exec_t0 = Instant::now();
                            let keep = run(&mut conn);
                            writer_metrics
                                .writer_exec_us
                                .fetch_add(exec_t0.elapsed().as_micros() as u64, Ordering::Relaxed);
                            drop(job._permit);
                            if !keep {
                                break;
                            }
                        }
                        WriteJobKind::Shutdown(ack) => {
                            drop(job._permit);
                            shutdown_ack = Some(ack);
                            break;
                        }
                        WriteJobKind::Coalesced { op, done } => {
                            let mut batch = Vec::with_capacity(16);
                            batch.push((op, done, job._permit));
                            while batch.len() < MAX_COALESCED_BATCH {
                                match rx.try_recv() {
                                    Ok(next) => match next.kind {
                                        WriteJobKind::Coalesced { op, done } => {
                                            writer_metrics.writer_queue_wait_us.fetch_add(
                                                Instant::now()
                                                    .saturating_duration_since(next.enqueued_at)
                                                    .as_micros()
                                                    as u64,
                                                Ordering::Relaxed,
                                            );
                                            batch.push((op, done, next._permit));
                                        }
                                        exclusive_kind => {
                                            pending = Some(WriteJob {
                                                _permit: next._permit,
                                                enqueued_at: next.enqueued_at,
                                                kind: exclusive_kind,
                                            });
                                            break;
                                        }
                                    },
                                    Err(_) => break,
                                }
                            }
                            writer_metrics
                                .writer_jobs
                                .fetch_add(batch.len() as u64, Ordering::Relaxed);
                            let exec_t0 = Instant::now();
                            run_coalesced_batch_with_metrics(
                                &mut conn,
                                batch,
                                Some(&writer_metrics),
                            );
                            writer_metrics
                                .writer_exec_us
                                .fetch_add(exec_t0.elapsed().as_micros() as u64, Ordering::Relaxed);
                        }
                    }
                }
                let _ = conn.execute_batch("PRAGMA optimize; PRAGMA wal_checkpoint(PASSIVE);");
                drop(conn);
                if let Some(ack) = shutdown_ack {
                    let _ = ack.send(());
                }
            })
            .context("failed to spawn olem-store writer thread")?;
        Ok(Self {
            tx,
            db_path,
            readers: Arc::new(ReaderPool::new(target)),
            write_byte_budget: Arc::new(Semaphore::new(WRITER_QUEUE_MAX_BYTES)),
            write_byte_capacity: WRITER_QUEUE_MAX_BYTES,
            csr_cache: Arc::new(CsrLruCache::default()),
            tainted_semantic: Arc::new(std::sync::Mutex::new(HashSet::new())),
            ast_maint_cache: Arc::new(std::sync::Mutex::new(None)),
            ast_stats_dirty: Arc::new(AtomicBool::new(false)),
            metrics,
        })
    }

    fn is_semantic_tainted(&self, worktree_id: &str, lang: &str) -> bool {
        self.tainted_semantic
            .lock()
            .is_ok_and(|g| g.contains(&(worktree_id.to_string(), lang.to_string())))
    }

    fn clear_semantic_tainted(&self, worktree_id: &str, lang: &str) {
        if let Ok(mut g) = self.tainted_semantic.lock() {
            g.remove(&(worktree_id.to_string(), lang.to_string()));
        }
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn performance_snapshot(&self) -> StorePerformanceSnapshot {
        self.metrics.snapshot()
    }

    pub fn reset_performance_snapshot(&self) {
        self.metrics.reset();
    }

    async fn acquire_write_permit(&self, est_bytes: usize) -> Result<Option<OwnedSemaphorePermit>> {
        let permits = est_bytes.min(self.write_byte_capacity) as u32;
        if permits == 0 {
            return Ok(None);
        }
        Ok(Some(
            Arc::clone(&self.write_byte_budget)
                .acquire_many_owned(permits)
                .await
                .map_err(|_| anyhow::anyhow!("olem-store write budget closed"))?,
        ))
    }

    async fn submit_write<
        T: Send + 'static,
        F: FnOnce(&mut CachedConn) -> Result<T> + Send + 'static,
    >(
        &self,
        est_bytes: usize,
        f: F,
    ) -> Result<T> {
        let permit = self.acquire_write_permit(est_bytes).await?;
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(WriteJob {
                _permit: permit,
                enqueued_at: Instant::now(),
                kind: WriteJobKind::Exclusive(Box::new(move |conn| {
                    let _ = reply_tx.send(f(conn));
                    true
                })),
            })
            .await
            .map_err(|_| anyhow::anyhow!("olem-store writer actor stopped"))?;
        reply_rx
            .await
            .map_err(|_| anyhow::anyhow!("olem-store writer dropped reply"))?
    }

    async fn submit_coalesced<F: FnOnce(&CachedConn) -> Result<()> + Send + 'static>(
        &self,
        est_bytes: usize,
        f: F,
    ) -> Result<()> {
        let permit = self.acquire_write_permit(est_bytes).await?;
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(WriteJob {
                _permit: permit,
                enqueued_at: Instant::now(),
                kind: WriteJobKind::Coalesced {
                    op: Box::new(f),
                    done: Some(Box::new(move |res| {
                        let _ = reply_tx.send(res);
                    })),
                },
            })
            .await
            .map_err(|_| anyhow::anyhow!("olem-store writer actor stopped"))?;
        reply_rx
            .await
            .map_err(|_| anyhow::anyhow!("olem-store writer dropped reply"))?
    }

    async fn with_reader<
        T: Send + 'static,
        F: FnOnce(&mut CachedConn) -> Result<T> + Send + 'static,
    >(
        &self,
        f: F,
    ) -> Result<T> {
        let wait_t0 = Instant::now();
        let _permit = Arc::clone(&self.readers.permits)
            .acquire_owned()
            .await
            .map_err(|_| anyhow::anyhow!("olem-store reader pool closed"))?;
        self.metrics
            .reader_pool_wait_us
            .fetch_add(wait_t0.elapsed().as_micros() as u64, Ordering::Relaxed);
        self.metrics.reader_queries.fetch_add(1, Ordering::Relaxed);
        let readers = Arc::clone(&self.readers);
        tokio::task::spawn_blocking(move || {
            anyhow::ensure!(
                !readers.closed.load(Ordering::Acquire),
                "olem-store reader pool shut down"
            );
            let start = readers.next_idx.fetch_add(1, Ordering::Relaxed) % READ_POOL_SIZE;
            for step in 0..READ_POOL_SIZE {
                if let Ok(mut guard) = readers.slots[(start + step) % READ_POOL_SIZE].try_lock() {
                    if guard.is_none() {
                        *guard = Some(readers.open_conn()?);
                    }
                    let res = f(guard.as_mut().expect("reader slot initialized"));
                    if let Err(ref err) = res
                        && err.downcast_ref::<rusqlite::Error>().is_some()
                    {
                        *guard = None;
                    }
                    return res;
                }
            }
            let mut conn = readers.open_conn()?;
            f(&mut conn)
        })
        .await
        .map_err(|e| anyhow::anyhow!("olem-store reader task failed: {e}"))?
    }

    async fn submit_tx<T: Send + 'static, F: FnMut(&CachedConn) -> Result<T> + Send + 'static>(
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
        let tainted = Arc::clone(&self.tainted_semantic);
        let ast_cache = Arc::clone(&self.ast_maint_cache);
        let ast_dirty = Arc::clone(&self.ast_stats_dirty);
        let res = self
            .submit_write(0, move |conn| db_maintain_retention(conn, &policy, vacuum))
            .await?;
        csr_cache.clear();
        if let Ok(mut g) = tainted.lock() {
            g.clear();
        }
        if let Ok(mut g) = ast_cache.lock() {
            *g = None;
        }
        ast_dirty.store(false, Ordering::Release);
        Ok(res)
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
        let res = self
            .submit_tx(est, move |tx| db_ast_put_batch(tx, &items))
            .await;
        if res.is_ok() {
            self.ast_stats_dirty.store(true, Ordering::Release);
            if let Ok(mut g) = self.ast_maint_cache.lock() {
                *g = None;
            }
        }
        res
    }

    pub async fn ast_maintain(
        &self,
        max_unreferenced_rows: usize,
    ) -> Result<AstCacheMaintenanceStats> {
        let now = now_unix_ms();
        if !self.ast_stats_dirty.load(Ordering::Acquire)
            && let Ok(guard) = self.ast_maint_cache.lock()
            && let Some(ref cached) = *guard
            && cached.max_rows == max_unreferenced_rows
            && cached.max_bytes == DEFAULT_MAX_UNREFERENCED_AST_BYTES
            && now > cached.checked_at_ms.saturating_sub(1)
            && now.saturating_sub(cached.checked_at_ms) < MAINTENANCE_INTERVAL_MS
        {
            return Ok(AstCacheMaintenanceStats {
                evicted_rows: 0,
                ..cached.stats.clone()
            });
        }

        let dirty_flag = Arc::clone(&self.ast_stats_dirty);
        let mem_cache = Arc::clone(&self.ast_maint_cache);
        self.submit_write(0, move |c| {
            let was_dirty = dirty_flag.swap(false, Ordering::AcqRel);
            let st = db_ast_maintain_with_state(
                c,
                max_unreferenced_rows,
                DEFAULT_MAX_UNREFERENCED_AST_BYTES,
                false,
                was_dirty,
            )?;
            if let Ok(mut g) = mem_cache.lock() {
                *g = Some(CachedAstMaint {
                    checked_at_ms: now_unix_ms(),
                    max_rows: max_unreferenced_rows,
                    max_bytes: DEFAULT_MAX_UNREFERENCED_AST_BYTES,
                    stats: AstCacheMaintenanceStats {
                        evicted_rows: 0,
                        ..st.clone()
                    },
                });
            }
            Ok(st)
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
        self.submit_tx(est, move |tx| {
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
        self.spill_put_prechunked(
            source,
            hash,
            len,
            chunk_text(&content, SPILL_CHUNK_TARGET_BYTES).into(),
        )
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
        let est = source.len() + content_hash.len() + total_bytes;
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
        let snap = Arc::clone(&snapshot);
        let (graph_arc, encoded_segments, legacy_blob, encode_us) =
            tokio::task::spawn_blocking(move || {
                let t0 = Instant::now();
                let (graph, encoded) =
                    SegmentedSemanticGraph::build_and_encode_snapshot(snap.as_ref());
                // Keep a small legacy blob for existing recovery tooling and older
                // readers. Large indexes stay segmented so this compatibility copy
                // does not duplicate their storage or startup cost.
                let legacy_blob = (graph.edge_count() + graph.export_count() <= 4_096)
                    .then(|| CsrSemanticGraph::from_snapshots([snap.as_ref()]).encode());
                let encode_us = t0.elapsed().as_micros() as u64;
                (Arc::new(graph), encoded, legacy_blob, encode_us)
            })
            .await
            .map_err(|e| anyhow::anyhow!("CSR segment encode task failed: {e}"))?;

        let (w, l, cfg, ts) = (
            snapshot.worktree_id.clone(),
            snapshot.lang.clone(),
            snapshot.config_hash.clone(),
            snapshot.tree_stamp.clone(),
        );
        let (w_cache, l_cache, cfg_cache, ts_cache) =
            (w.clone(), l.clone(), cfg.clone(), ts.clone());
        let edge_count = graph_arc.edge_count();
        let export_count = graph_arc.export_count();
        let segment_count = graph_arc.segment_count();
        let next_seq = graph_arc.next_db_seq();
        let est_bytes: usize = encoded_segments
            .iter()
            .map(|(_, seg)| seg.blob.len() + 64)
            .sum::<usize>()
            + 256;
        let metrics_for_tx = Arc::clone(&self.metrics);
        let force_overwrite = self.is_semantic_tainted(&w, &l);

        let res = self
            .submit_write(est_bytes, move |conn| {
                let write_metrics = with_immediate_tx_metrics(conn, Some(&metrics_for_tx), |tx| {
                    db_semantic_save_segments(
                        tx,
                        &w,
                        &l,
                        &cfg,
                        &ts,
                        edge_count,
                        export_count,
                        segment_count,
                        next_seq,
                        &encoded_segments,
                        legacy_blob.as_deref(),
                        force_overwrite,
                    )
                })?;
                if write_metrics.bytes_written > 4 * 1024 * 1024 {
                    let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
                }
                Ok(write_metrics)
            })
            .await;

        match res {
            Ok(write_metrics) => {
                self.clear_semantic_tainted(&w_cache, &l_cache);
                self.metrics.record_csr_write(write_metrics, encode_us);
                self.csr_cache
                    .put(w_cache, l_cache, cfg_cache, ts_cache, graph_arc);
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    /// Applies an incremental file delta against the persisted semantic graph.
    /// On success, returns `Ok(Some(prior_touched_exports))` containing the prior exports of
    /// `delta.dirty_files ∪ delta.removed_files`, or `Ok(None)` if the CAS stamp check lost.
    pub async fn apply_semantic_delta(
        &self,
        delta: SemanticDeltaUpdate,
    ) -> Result<Option<Vec<ExportedSymbolSig>>> {
        // 1. Verify live stamps and load base graph outside the writer lock.
        let csr_cache = Arc::clone(&self.csr_cache);
        let tainted_rd = Arc::clone(&self.tainted_semantic);
        let metrics_rd = Arc::clone(&self.metrics);
        let (w_rd, l_rd, exp_cfg, exp_prev) = (
            delta.worktree_id.clone(),
            delta.lang.clone(),
            delta.config_hash.clone(),
            delta.prev_tree_stamp.clone(),
        );
        let base_opt: Option<(SemanticHeaderRow, Arc<SegmentedSemanticGraph>)> = self
            .with_reader(move |conn| {
                let Some(header) = db_semantic_header_row(conn, &w_rd, &l_rd)? else {
                    return Ok(None);
                };
                if header.stamps() != (exp_cfg.as_str(), exp_prev.as_str()) {
                    return Ok(None);
                }
                let Some((loaded_header, graph)) = db_load_or_get_semantic_graph(
                    conn,
                    Some(&csr_cache),
                    Some(&tainted_rd),
                    Some(&metrics_rd),
                    &w_rd,
                    &l_rd,
                )?
                else {
                    return Ok(None);
                };
                if loaded_header.stamps() != (exp_cfg.as_str(), exp_prev.as_str()) {
                    return Ok(None);
                }
                Ok(Some((loaded_header, graph)))
            })
            .await?;

        let Some((base_header, prev_graph)) = base_opt else {
            return Ok(None);
        };

        // 2. Apply incremental segment update and encode only dirty segments on the blocking pool.
        let is_legacy = matches!(base_header, SemanticHeaderRow::Legacy { .. });
        let delta_arc = Arc::new(delta);
        let delta_for_build = Arc::clone(&delta_arc);
        let (prev_exports, next_graph, plan, encode_us) = tokio::task::spawn_blocking(move || {
            let t0 = Instant::now();
            let (prev_exports, next_graph, plan) =
                prev_graph.apply_delta(&delta_for_build, is_legacy);
            let encode_us = t0.elapsed().as_micros() as u64;
            (prev_exports, Arc::new(next_graph), plan, encode_us)
        })
        .await
        .map_err(|e| anyhow::anyhow!("CSR delta encode task failed: {e}"))?;

        // 3. Commit via CAS on manifest (or atomic lazy migration from legacy snapshot).
        let plan_bytes: usize = plan.upserts.iter().map(|(_, s)| s.blob.len()).sum();
        let est = plan_bytes + plan.deletes.len() * 64 + 256;
        let delta_for_tx = Arc::clone(&delta_arc);
        let next_graph_for_tx = Arc::clone(&next_graph);
        let tainted_for_tx = Arc::clone(&self.tainted_semantic);
        let metrics_for_tx = Arc::clone(&self.metrics);
        let cache_worktree_id = delta_arc.worktree_id.clone();
        let cache_lang = delta_arc.lang.clone();
        let cache_config_hash = delta_arc.config_hash.clone();
        let cache_tree_stamp = delta_arc.tree_stamp.clone();

        let committed = self
            .submit_tx(est, move |tx| match &base_header {
                SemanticHeaderRow::Segmented {
                    next_seq: expected_next_seq,
                    ..
                } => {
                    let now = now_unix_ms();
                    let updated = tx
                        .prepare_cached(
                            "UPDATE semantic_csr_manifests
                             SET config_hash = ?3, tree_stamp = ?4, edge_count = ?5, export_count = ?6,
                                 segment_count = ?7, next_seq = ?8, updated_at = ?9
                             WHERE worktree_id = ?1 AND lang = ?2 AND config_hash = ?10 AND tree_stamp = ?11 AND next_seq = ?12",
                        )?
                        .execute(params![
                            &delta_for_tx.worktree_id,
                            &delta_for_tx.lang,
                            &delta_for_tx.config_hash,
                            &delta_for_tx.tree_stamp,
                            next_graph_for_tx.edge_count() as i64,
                            next_graph_for_tx.export_count() as i64,
                            next_graph_for_tx.segment_count() as i64,
                            plan.next_db_seq,
                            now,
                            &delta_for_tx.config_hash,
                            &delta_for_tx.prev_tree_stamp,
                            *expected_next_seq,
                        ])?;
                    if updated == 1 {
                        db_semantic_apply_segment_plan(
                            tx,
                            &delta_for_tx.worktree_id,
                            &delta_for_tx.lang,
                            &plan.deletes,
                            &plan.upserts,
                            now,
                        )?;
                        let write_metrics = CsrWriteMetricDelta {
                            written: plan.upserts.len() as u64,
                            deleted: plan.deletes.len() as u64,
                            reused: plan.reused_segments as u64,
                            bytes_written: plan_bytes as u64,
                            migrated: 0,
                        };
                        return Ok(Some((
                            prev_exports.clone(),
                            Arc::clone(&next_graph_for_tx),
                            write_metrics,
                            0u64,
                        )));
                    }
                    db_semantic_apply_delta_in_tx(
                        tx,
                        Some(&tainted_for_tx),
                        Some(&metrics_for_tx),
                        &delta_for_tx,
                    )
                }
                SemanticHeaderRow::Legacy { .. } => {
                    let manifest_exists = tx
                        .prepare_cached(
                            "SELECT 1 FROM semantic_csr_manifests WHERE worktree_id = ?1 AND lang = ?2",
                        )?
                        .query_row(params![&delta_for_tx.worktree_id, &delta_for_tx.lang], |_| {
                            Ok(())
                        })
                        .optional()?
                        .is_some();
                    if !manifest_exists {
                        let deleted_legacy = tx
                            .prepare_cached(
                                "DELETE FROM semantic_csr_snapshots
                                 WHERE worktree_id = ?1 AND lang = ?2 AND config_hash = ?3 AND tree_stamp = ?4",
                            )?
                            .execute(params![
                                &delta_for_tx.worktree_id,
                                &delta_for_tx.lang,
                                &delta_for_tx.config_hash,
                                &delta_for_tx.prev_tree_stamp,
                            ])?;
                        if deleted_legacy == 1 {
                            let now = now_unix_ms();
                            db_semantic_upsert_manifest(
                                tx,
                                &delta_for_tx.worktree_id,
                                &delta_for_tx.lang,
                                &delta_for_tx.config_hash,
                                &delta_for_tx.tree_stamp,
                                next_graph_for_tx.edge_count(),
                                next_graph_for_tx.export_count(),
                                next_graph_for_tx.segment_count(),
                                plan.next_db_seq,
                                now,
                            )?;
                            db_semantic_apply_segment_plan(
                                tx,
                                &delta_for_tx.worktree_id,
                                &delta_for_tx.lang,
                                &[],
                                &plan.upserts,
                                now,
                            )?;
                            let write_metrics = CsrWriteMetricDelta {
                                written: plan.upserts.len() as u64,
                                deleted: 0,
                                reused: 0,
                                bytes_written: plan_bytes as u64,
                                migrated: 1,
                            };
                            return Ok(Some((
                                prev_exports.clone(),
                                Arc::clone(&next_graph_for_tx),
                                write_metrics,
                                0u64,
                            )));
                        }
                    }
                    db_semantic_apply_delta_in_tx(
                        tx,
                        Some(&tainted_for_tx),
                        Some(&metrics_for_tx),
                        &delta_for_tx,
                    )
                }
            })
            .await?;

        if let Some((prev_exports, committed_graph, write_metrics, extra_encode_us)) = committed {
            self.metrics
                .record_csr_write(write_metrics, encode_us.saturating_add(extra_encode_us));
            self.csr_cache.put(
                cache_worktree_id,
                cache_lang,
                cache_config_hash,
                cache_tree_stamp,
                committed_graph,
            );
            Ok(Some(prev_exports))
        } else {
            Ok(None)
        }
    }

    pub async fn semantic_snapshot_header(
        &self,
        worktree_id: impl Into<String>,
        lang: impl Into<String>,
    ) -> Result<Option<(String, String, usize)>> {
        let (w, l) = (worktree_id.into(), lang.into());
        self.with_reader(move |c| db_semantic_header(c, &w, &l))
            .await
    }

    pub async fn query_semantic_impact_subgraph(
        &self,
        worktree_id: impl Into<String>,
        lang: impl Into<String>,
        symbols: Vec<String>,
        paths: Vec<String>,
        extra_export_files: Vec<String>,
    ) -> Result<Option<SemanticIndexSnapshot>> {
        let (w, l) = (worktree_id.into(), lang.into());
        let csr_cache = Arc::clone(&self.csr_cache);
        let tainted = Arc::clone(&self.tainted_semantic);
        let metrics = Arc::clone(&self.metrics);
        self.with_reader(move |c| {
            let Some((header, graph)) = db_load_or_get_semantic_graph(
                c,
                Some(&csr_cache),
                Some(&tainted),
                Some(&metrics),
                &w,
                &l,
            )?
            else {
                return Ok(None);
            };
            let (cfg, ts) = header.stamps();
            Ok(Some(graph.query_impact_subgraph(
                &w,
                &l,
                cfg,
                ts,
                &symbols,
                &paths,
                &extra_export_files,
            )))
        })
        .await
    }

    pub async fn query_semantic_impact_subgraph_batch(
        &self,
        worktree_id: impl Into<String>,
        lang: impl Into<String>,
        callers: Vec<(String, String)>,
    ) -> Result<Option<SemanticIndexSnapshot>> {
        let (w, l) = (worktree_id.into(), lang.into());
        let csr_cache = Arc::clone(&self.csr_cache);
        let tainted = Arc::clone(&self.tainted_semantic);
        let metrics = Arc::clone(&self.metrics);
        self.with_reader(move |c| {
            if callers.is_empty() {
                return Ok(None);
            }
            let Some((header, graph)) = db_load_or_get_semantic_graph(
                c,
                Some(&csr_cache),
                Some(&tainted),
                Some(&metrics),
                &w,
                &l,
            )?
            else {
                return Ok(None);
            };
            let (cfg, ts) = header.stamps();
            Ok(graph.query_second_hop_batch(&w, &l, cfg, ts, &callers))
        })
        .await
    }

    pub async fn load_semantic_index(
        &self,
        worktree_id: impl Into<String>,
        lang: impl Into<String>,
        config_hash: impl Into<String>,
        tree_stamp: impl Into<String>,
    ) -> Result<Option<SemanticIndexSnapshot>> {
        let (w, l, c, t) = (
            worktree_id.into(),
            lang.into(),
            config_hash.into(),
            tree_stamp.into(),
        );
        let csr_cache = Arc::clone(&self.csr_cache);
        let tainted = Arc::clone(&self.tainted_semantic);
        let metrics = Arc::clone(&self.metrics);
        self.with_reader(move |conn| {
            db_semantic_load(
                conn,
                Some(&csr_cache),
                Some(&tainted),
                Some(&metrics),
                &w,
                &l,
                &c,
                &t,
            )
        })
        .await
    }

    pub async fn load_latest_semantic_exports(
        &self,
        worktree_id: impl Into<String>,
        lang: impl Into<String>,
    ) -> Result<Vec<ExportedSymbolSig>> {
        let (w, l) = (worktree_id.into(), lang.into());
        let csr_cache = Arc::clone(&self.csr_cache);
        let tainted = Arc::clone(&self.tainted_semantic);
        let metrics = Arc::clone(&self.metrics);
        self.with_reader(move |c| {
            db_semantic_load_latest_exports(
                c,
                Some(&csr_cache),
                Some(&tainted),
                Some(&metrics),
                &w,
                &l,
            )
        })
        .await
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
            db_pending_failure_record(tx, &w, &s, &f, &e)
        })
        .await
    }

    pub async fn resolve_pending_failures(
        &self,
        worktree_id: impl Into<String>,
        fix_files: Vec<String>,
        verified_targets: Vec<String>,
    ) -> Result<Vec<HistoricalFixHint>> {
        let w = worktree_id.into();
        let est = w.len()
            + fix_files.iter().map(String::len).sum::<usize>()
            + verified_targets.iter().map(String::len).sum::<usize>();
        self.submit_tx(est, move |tx| {
            db_pending_failure_resolve(tx, &w, &fix_files, &verified_targets)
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
        let permit = (est > 0)
            .then(|| {
                Arc::clone(&self.write_byte_budget)
                    .try_acquire_many_owned(est as u32)
                    .ok()
            })
            .flatten();
        if est > 0 && permit.is_none() {
            self.metrics
                .telemetry_dropped
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        if self
            .tx
            .try_send(WriteJob {
                _permit: permit,
                enqueued_at: Instant::now(),
                kind: WriteJobKind::Coalesced {
                    op: Box::new(move |c| {
                        db_telemetry_record(c, &w, &t, saved, raw, folded, redactions, &d)
                    }),
                    done: None,
                },
            })
            .is_err()
        {
            self.metrics
                .telemetry_dropped
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    pub async fn load_telemetry_events(
        &self,
        worktree_id: Option<String>,
        limit: usize,
    ) -> Result<Vec<TelemetryEvent>> {
        self.with_reader(move |c| db_telemetry_load(c, worktree_id.as_deref(), limit))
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
        let readers = Arc::clone(&self.readers);
        let _ = tokio::task::spawn_blocking(move || readers.close_all()).await;
        self.csr_cache.clear();
        if let Ok(mut g) = self.tainted_semantic.lock() {
            g.clear();
        }
        let (tx, rx) = oneshot::channel::<()>();
        if self
            .tx
            .send(WriteJob {
                _permit: None,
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

fn open_readonly_connection(db_path: &Path) -> Result<CachedConn> {
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .with_context(|| format!("failed to open read-only SQLite {}", db_path.display()))?;
    conn.execute_batch(
        "PRAGMA query_only = ON; PRAGMA busy_timeout = 2000; PRAGMA temp_store = MEMORY; PRAGMA cache_size = -8192; PRAGMA mmap_size = 33554432;",
    )?;
    Ok(CachedConn::new(conn))
}

#[cfg(unix)]
thread_local! {
    static RO_SPILL_CONN_CACHE: RefCell<Vec<(PathBuf, RoFileIdentity, CachedConn)>> =
        const { RefCell::new(Vec::new()) };
}

pub fn query_spill_readonly(
    db_path: &Path,
    spill_id: &str,
    query: Option<&str>,
    offset: usize,
    limit: usize,
) -> Result<SpillPage> {
    // On Windows SQLite opens files without FILE_SHARE_DELETE, so retaining thread-local
    // read-only handles would block file removal/recreation; only cache handles on Unix.
    #[cfg(unix)]
    if let Some(fid) = ro_file_identity(db_path) {
        let tls_out = RO_SPILL_CONN_CACHE.with(|cell| {
            let Ok(mut cache) = cell.try_borrow_mut() else {
                return None;
            };
            if let Some(pos) = cache
                .iter()
                .position(|(p, saved_id, _)| p == db_path && *saved_id == fid)
            {
                let entry = cache.remove(pos);
                let res = db_spill_query(&entry.2, spill_id, query, offset, limit);
                if res
                    .as_ref()
                    .err()
                    .is_none_or(|e| e.downcast_ref::<rusqlite::Error>().is_none())
                {
                    cache.push(entry);
                }
                return Some(res);
            }
            let conn = match open_readonly_connection(db_path) {
                Ok(c) => c,
                Err(e) => return Some(Err(e)),
            };
            let res = db_spill_query(&conn, spill_id, query, offset, limit);
            if res
                .as_ref()
                .err()
                .is_none_or(|e| e.downcast_ref::<rusqlite::Error>().is_none())
            {
                cache.retain(|(p, _, _)| p != db_path);
                if cache.len() >= RO_SPILL_CONN_CACHE_CAP {
                    cache.remove(0);
                }
                cache.push((db_path.to_path_buf(), fid, conn));
            }
            Some(res)
        });
        if let Some(res) = tls_out {
            return res;
        }
    }
    db_spill_query(
        &open_readonly_connection(db_path)?,
        spill_id,
        query,
        offset,
        limit,
    )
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

fn is_anyhow_sqlite_busy(err: &anyhow::Error) -> bool {
    err.downcast_ref::<rusqlite::Error>()
        .is_some_and(is_rusqlite_busy)
}

fn with_immediate_tx<T>(
    conn: &mut CachedConn,
    f: impl FnMut(&CachedConn) -> Result<T>,
) -> Result<T> {
    with_immediate_tx_metrics(conn, None, f)
}

fn with_immediate_tx_metrics<T>(
    conn: &mut CachedConn,
    metrics: Option<&StoreMetrics>,
    mut f: impl FnMut(&CachedConn) -> Result<T>,
) -> Result<T> {
    let (deadline, mut backoff_ms) = (
        Instant::now() + Duration::from_millis(IMMEDIATE_TX_MAX_WAIT_MS),
        5u64,
    );
    loop {
        let retry = match ImmediateTxGuard::begin(conn) {
            Ok(tx) => match f(tx.db) {
                Ok(val) => match tx.commit() {
                    Ok(()) => return Ok(val),
                    Err(e) if is_rusqlite_busy(&e) && Instant::now() < deadline => true,
                    Err(e) => return Err(e.into()),
                },
                Err(err) if is_anyhow_sqlite_busy(&err) && Instant::now() < deadline => {
                    drop(tx);
                    true
                }
                Err(err) => return Err(err),
            },
            Err(e) if is_rusqlite_busy(&e) && Instant::now() < deadline => true,
            Err(e) => return Err(e.into()),
        };
        if retry {
            let sleep_t0 = Instant::now();
            thread::sleep(Duration::from_millis(backoff_ms));
            if let Some(m) = metrics {
                m.sqlite_busy_retries.fetch_add(1, Ordering::Relaxed);
                m.sqlite_busy_wait_us
                    .fetch_add(sleep_t0.elapsed().as_micros() as u64, Ordering::Relaxed);
            }
            backoff_ms = (backoff_ms * 2).min(160);
        }
    }
}

fn open_and_init_connection(target: &DbTarget) -> Result<CachedConn> {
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
         CREATE INDEX IF NOT EXISTS idx_spills_content_hash ON spills(content_hash);
         CREATE INDEX IF NOT EXISTS idx_spills_created_at ON spills(created_at DESC);
         CREATE TABLE IF NOT EXISTS spill_chunks (spill_id TEXT NOT NULL, chunk_index INTEGER NOT NULL, content TEXT NOT NULL, PRIMARY KEY (spill_id, chunk_index), FOREIGN KEY (spill_id) REFERENCES spills(spill_id) ON DELETE CASCADE);
         CREATE TABLE IF NOT EXISTS semantic_csr_snapshots (worktree_id TEXT NOT NULL, lang TEXT NOT NULL, config_hash TEXT NOT NULL, tree_stamp TEXT NOT NULL, edge_count INTEGER NOT NULL DEFAULT 0, export_count INTEGER NOT NULL DEFAULT 0, csr_blob BLOB NOT NULL, updated_at INTEGER NOT NULL, PRIMARY KEY (worktree_id, lang));
         CREATE TABLE IF NOT EXISTS semantic_csr_manifests (worktree_id TEXT NOT NULL, lang TEXT NOT NULL, config_hash TEXT NOT NULL, tree_stamp TEXT NOT NULL, edge_count INTEGER NOT NULL DEFAULT 0, export_count INTEGER NOT NULL DEFAULT 0, segment_count INTEGER NOT NULL DEFAULT 0, next_seq INTEGER NOT NULL DEFAULT 0, storage_mode TEXT NOT NULL DEFAULT 'segmented', migration_state TEXT NOT NULL DEFAULT 'ready', updated_at INTEGER NOT NULL, PRIMARY KEY (worktree_id, lang));
         CREATE TABLE IF NOT EXISTS semantic_csr_segments (worktree_id TEXT NOT NULL, lang TEXT NOT NULL, file_path TEXT NOT NULL, segment_seq INTEGER NOT NULL, segment_hash TEXT NOT NULL, edge_count INTEGER NOT NULL DEFAULT 0, export_count INTEGER NOT NULL DEFAULT 0, segment_blob BLOB NOT NULL, updated_at INTEGER NOT NULL, PRIMARY KEY (worktree_id, lang, file_path), FOREIGN KEY (worktree_id, lang) REFERENCES semantic_csr_manifests(worktree_id, lang) ON DELETE CASCADE);
         CREATE INDEX IF NOT EXISTS idx_semantic_csr_segments_seq ON semantic_csr_segments(worktree_id, lang, segment_seq ASC);
         CREATE TABLE IF NOT EXISTS pending_test_failures (worktree_id TEXT NOT NULL, symbol TEXT NOT NULL, file_path TEXT NOT NULL, error_sig TEXT NOT NULL, failed_at INTEGER NOT NULL, PRIMARY KEY (worktree_id, symbol));
         CREATE TABLE IF NOT EXISTS historical_fix_clues (id INTEGER PRIMARY KEY AUTOINCREMENT, worktree_id TEXT NOT NULL, symbol TEXT NOT NULL, file_path TEXT NOT NULL, error_sig TEXT NOT NULL, hint TEXT NOT NULL, match_basis TEXT NOT NULL, created_at INTEGER NOT NULL);
         CREATE INDEX IF NOT EXISTS idx_fix_clues_sym ON historical_fix_clues(symbol, file_path, created_at DESC);
         CREATE INDEX IF NOT EXISTS idx_fix_clues_created_id ON historical_fix_clues(created_at DESC, id DESC);
         CREATE TABLE IF NOT EXISTS telemetry_events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts_ms INTEGER NOT NULL, worktree_id TEXT NOT NULL, tool TEXT NOT NULL, saved_read_bytes INTEGER NOT NULL DEFAULT 0, raw_bytes INTEGER NOT NULL DEFAULT 0, folded_bytes INTEGER NOT NULL DEFAULT 0, redaction_count INTEGER NOT NULL DEFAULT 0, detail TEXT NOT NULL DEFAULT '');
         CREATE INDEX IF NOT EXISTS idx_telemetry_events_wt_ts ON telemetry_events(worktree_id, ts_ms DESC);
         CREATE INDEX IF NOT EXISTS idx_telemetry_events_wt_ts_id ON telemetry_events(worktree_id, ts_ms DESC, id DESC);
         CREATE INDEX IF NOT EXISTS idx_telemetry_events_ts_id ON telemetry_events(ts_ms DESC, id DESC);
         CREATE TABLE IF NOT EXISTS log_watermarks (source_path TEXT PRIMARY KEY, byte_offset INTEGER NOT NULL, file_size INTEGER NOT NULL, mtime_ms INTEGER NOT NULL, state_json TEXT NOT NULL, updated_at INTEGER NOT NULL);";
    let (deadline, mut backoff_ms) = (
        Instant::now() + Duration::from_millis(OPEN_INIT_MAX_WAIT_MS),
        20u64,
    );
    loop {
        match conn.execute_batch(init_sql) {
            Ok(()) => break,
            Err(e) if is_rusqlite_busy(&e) && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(backoff_ms));
                backoff_ms = (backoff_ms * 2).min(200);
            }
            Err(e) if is_rusqlite_busy(&e) => {
                return Err(anyhow::Error::from(e)).with_context(|| {
                    format!(
                        "failed to initialize Olem SQLite WAL schema at {}: another olem process holds the database lock (run `olem status --diagnose`)",
                        target.display_name()
                    )
                });
            }
            Err(e) => {
                return Err(anyhow::Error::from(e))
                    .context("failed to initialize Olem SQLite WAL schema");
            }
        }
    }
    migrate_schema_if_needed(&mut conn)?;
    conn.busy_timeout(Duration::from_millis(WRITER_STEP_BUSY_TIMEOUT_MS))
        .context("failed to set writer step busy_timeout")?;
    let mut cached = CachedConn::new(conn);
    if maintenance_value(&cached, RETENTION_MAINTENANCE_KEY)?.is_none() {
        let _ = db_maintain_retention(&mut cached, &RetentionPolicy::default(), false);
    }
    Ok(cached)
}

fn table_has_column(conn: &Connection, table: &str, column: &str) -> Result<bool> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    Ok(stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .filter_map(Result::ok)
        .any(|c| c == column))
}

fn table_exists(conn: &Connection, table: &str) -> Result<bool> {
    Ok(conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1 LIMIT 1",
            params![table],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

fn migrate_schema_if_needed(conn: &mut Connection) -> Result<()> {
    let current_ver: i32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if current_ver >= CURRENT_SCHEMA_VERSION
        && table_has_column(conn, "spills", "content_hash")?
        && table_exists(conn, "semantic_csr_manifests")?
        && table_exists(conn, "semantic_csr_segments")?
    {
        return Ok(());
    }
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let user_ver: i32 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if !table_has_column(&tx, "spills", "content_hash")? {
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
    if user_ver < CURRENT_SCHEMA_VERSION
        || !table_exists(&tx, "semantic_csr_manifests")?
        || !table_exists(&tx, "semantic_csr_segments")?
    {
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS semantic_csr_manifests (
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
                 ON semantic_csr_segments(worktree_id, lang, segment_seq ASC);",
        )
        .context("failed to migrate SQLite schema to v6 segmented CSR")?;
        tx.pragma_update(None, "user_version", CURRENT_SCHEMA_VERSION)?;
    }
    tx.commit()?;
    Ok(())
}

fn maintenance_value(conn: &CachedConn, key: &str) -> Result<Option<String>> {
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
    conn: &mut CachedConn,
    policy: &RetentionPolicy,
    vacuum: bool,
) -> Result<StoreRetentionStats> {
    let now = now_unix_ms();
    let mut stats = StoreRetentionStats {
        schema_version: conn.query_row("PRAGMA user_version", [], |r| r.get(0))?,
        ..Default::default()
    };
    let (spill_cut, tel_cut, op_cut) = (
        now.saturating_sub(policy.max_spill_age_ms),
        now.saturating_sub(policy.max_telemetry_age_ms),
        now.saturating_sub(policy.max_op_receipt_age_ms),
    );
    with_immediate_tx(conn, |tx| {
        stats.spills_deleted += tx.execute(
            "DELETE FROM spills WHERE created_at < ?1",
            params![spill_cut],
        )?;
        stats.spills_deleted += tx.execute(
            "DELETE FROM spills WHERE spill_id NOT IN (SELECT spill_id FROM spills ORDER BY created_at DESC LIMIT ?1)",
            params![policy.max_spills as i64],
        )?;
        let total_spill_bytes = tx
            .query_row(
                "SELECT COALESCE(SUM(total_bytes), 0) FROM spills",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0)
            .max(0) as u64;
        if total_spill_bytes > policy.max_spill_total_bytes {
            let mut excess = total_spill_bytes - policy.max_spill_total_bytes;
            let mut victims: Vec<String> = Vec::new();
            {
                let mut q =
                    tx.prepare("SELECT spill_id, total_bytes FROM spills ORDER BY created_at ASC")?;
                for row in q.query_map([], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?.max(0) as u64))
                })? {
                    let (sid, sz) = row?;
                    victims.push(sid);
                    if sz >= excess {
                        break;
                    }
                    excess -= sz;
                }
            }
            if !victims.is_empty() {
                let mut del = tx.prepare_cached("DELETE FROM spills WHERE spill_id = ?1")?;
                for sid in &victims {
                    stats.spills_deleted += del.execute(params![sid])?;
                }
            }
        }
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
        let _ = tx.execute(
            "DELETE FROM pending_test_failures WHERE failed_at < ?1",
            params![spill_cut],
        );
        Ok(())
    })?;
    let pruned = prune_vanished_worktrees(conn, now).unwrap_or(0);
    if let Ok(ast) = db_ast_maintain_with_state(
        conn,
        policy.max_unreferenced_ast_rows,
        policy.max_unreferenced_ast_bytes,
        vacuum || pruned > 0,
        true,
    ) {
        stats.ast_blobs_evicted = ast.evicted_rows;
    }
    let _ = with_immediate_tx(conn, |tx| db_kv_put(tx, RETENTION_MAINTENANCE_KEY, "1"));
    let _ = conn.execute_batch(if vacuum {
        "PRAGMA optimize; PRAGMA wal_checkpoint(TRUNCATE); VACUUM;"
    } else {
        "PRAGMA optimize; PRAGMA wal_checkpoint(PASSIVE);"
    });
    Ok(stats)
}

fn db_kv_put(conn: &CachedConn, key: &str, value: &str) -> Result<()> {
    conn.prepare_cached(
        "INSERT INTO kv_store(key, value, updated_at) VALUES (?1, ?2, ?3) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )?
    .execute(params![key, value, now_unix_ms()])?;
    Ok(())
}

fn db_kv_mutate_immediate(
    conn: &mut CachedConn,
    key: &str,
    mutate: KvMutateFn,
) -> Result<KvMutateStep> {
    let tx = match ImmediateTxGuard::begin(conn) {
        Ok(tx) => tx,
        Err(e) if is_rusqlite_busy(&e) => return Ok(KvMutateStep::Busy(mutate)),
        Err(e) => return Err(e.into()),
    };
    let current = tx
        .db
        .prepare_cached("SELECT value FROM kv_store WHERE key = ?1")?
        .query_row(params![key], |r| r.get(0))
        .optional()?;
    let Some((new_value, extra_kv)) = mutate(current)? else {
        return Ok(KvMutateStep::Done(None));
    };
    let now = now_unix_ms();
    {
        let mut stmt = tx.db.prepare_cached(
            "INSERT INTO kv_store(key, value, updated_at) VALUES (?1, ?2, ?3) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        )?;
        stmt.execute(params![key, &new_value, now])?;
        for (ek, ev) in &extra_kv {
            stmt.execute(params![ek, ev, now])?;
        }
    }
    tx.commit()?;
    Ok(KvMutateStep::Done(Some(new_value)))
}

fn db_kv_get(conn: &CachedConn, key: &str) -> Result<Option<String>> {
    Ok(conn
        .prepare_cached("SELECT value FROM kv_store WHERE key = ?1")?
        .query_row(params![key], |r| r.get(0))
        .optional()?)
}

fn db_import_legacy_op_kv(
    dst_conn: &mut CachedConn,
    legacy_db_path: &Path,
    mark_complete: bool,
) -> Result<usize> {
    let marker_key = format!(
        "meta:migrated_op_kv:{}",
        blake3_hex(legacy_db_path.to_string_lossy().as_bytes())
    );
    if db_kv_get(dst_conn, &marker_key)?.as_deref() == Some("1") {
        return Ok(0);
    }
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
    let _ = src_conn.busy_timeout(Duration::from_millis(250));
    let has_kv: bool = src_conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'kv_store')",
            [],
            |r| r.get(0),
        )
        .unwrap_or(false);
    let rows: Vec<(String, String, i64)> = if has_kv {
        let mut stmt = src_conn.prepare(
            "SELECT key, value, updated_at FROM kv_store WHERE key GLOB 'op:*' OR key GLOB 'op_fp:*' ORDER BY updated_at ASC, key ASC",
        )?;
        let mapped = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        mapped.collect::<rusqlite::Result<Vec<_>>>()?
    } else {
        Vec::new()
    };
    drop(src_conn);

    let tx = ImmediateTxGuard::begin(dst_conn)?;
    {
        let mut upsert = tx.db.prepare_cached(
            "INSERT INTO kv_store(key, value, updated_at) VALUES (?1, ?2, ?3) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at WHERE excluded.updated_at > kv_store.updated_at",
        )?;
        for (k, v, ts) in &rows {
            upsert.execute(params![k, v, ts])?;
        }
        if mark_complete {
            let now = now_unix_ms();
            tx.db
                .prepare_cached(
                    "INSERT INTO kv_store(key, value, updated_at) VALUES (?1, '1', ?2) ON CONFLICT(key) DO UPDATE SET value = '1', updated_at = excluded.updated_at",
                )?
                .execute(params![&marker_key, now])?;
        }
    }
    tx.commit()?;
    Ok(rows.len())
}

fn ast_batch_in_sql<'a>(
    cols: &str,
    chunk: &'a [(String, String)],
) -> (String, Vec<&'a dyn rusqlite::ToSql>) {
    let mut sql =
        format!("SELECT {cols} FROM ast_blobs WHERE (blake3_hash, grammar_id) IN (VALUES ");
    let mut values: Vec<&'a dyn rusqlite::ToSql> = Vec::with_capacity(chunk.len() * 2);
    for (idx, (h, g)) in chunk.iter().enumerate() {
        if idx > 0 {
            sql.push(',');
        }
        sql.push_str("(?,?)");
        values.push(h);
        values.push(g);
    }
    sql.push(')');
    (sql, values)
}

fn should_cache_batch_len(len: usize) -> bool {
    len == 128 || len <= 8
}

fn db_ast_get_batch(conn: &CachedConn, keys: &[(String, String)]) -> Result<AstBlobMap> {
    let mut out = HashMap::with_capacity(keys.len());
    for chunk in keys.chunks(128) {
        let (sql, vals) = ast_batch_in_sql("blake3_hash, grammar_id, payload", chunk);
        let map_row = |r: &rusqlite::Row<'_>| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Vec<u8>>(2)?,
            ))
        };
        if should_cache_batch_len(chunk.len()) {
            let mut stmt = conn.prepare_cached(&sql)?;
            for r in stmt.query_map(rusqlite::params_from_iter(vals), map_row)? {
                let (h, g, p) = r?;
                out.insert((h, g), p);
            }
        } else {
            let mut stmt = conn.prepare(&sql)?;
            for r in stmt.query_map(rusqlite::params_from_iter(vals), map_row)? {
                let (h, g, p) = r?;
                out.insert((h, g), p);
            }
        }
    }
    Ok(out)
}

fn db_ast_exists_batch(
    conn: &CachedConn,
    keys: &[(String, String)],
) -> Result<HashSet<(String, String)>> {
    let mut out = HashSet::with_capacity(keys.len());
    for chunk in keys.chunks(128) {
        let (sql, vals) = ast_batch_in_sql("blake3_hash, grammar_id", chunk);
        let map_row = |r: &rusqlite::Row<'_>| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?));
        if should_cache_batch_len(chunk.len()) {
            let mut stmt = conn.prepare_cached(&sql)?;
            for r in stmt.query_map(rusqlite::params_from_iter(vals), map_row)? {
                out.insert(r?);
            }
        } else {
            let mut stmt = conn.prepare(&sql)?;
            for r in stmt.query_map(rusqlite::params_from_iter(vals), map_row)? {
                out.insert(r?);
            }
        }
    }
    Ok(out)
}

fn db_ast_put_batch(conn: &CachedConn, items: &[(String, String, Vec<u8>)]) -> Result<()> {
    let now = now_unix_ms();
    let mut stmt = conn.prepare_cached(
        "INSERT INTO ast_blobs(blake3_hash, grammar_id, payload, updated_at) VALUES (?1, ?2, ?3, ?4) ON CONFLICT(blake3_hash, grammar_id) DO UPDATE SET payload = excluded.payload, updated_at = excluded.updated_at",
    )?;
    for (h, g, p) in items {
        stmt.execute(params![h, g, p, now])?;
    }
    Ok(())
}

fn db_ast_maintain_with_state(
    conn: &mut CachedConn,
    max_rows: usize,
    max_bytes: u64,
    force: bool,
    stats_dirty: bool,
) -> Result<AstCacheMaintenanceStats> {
    with_immediate_tx(conn, |tx| {
        if !force
            && let Some(raw) = maintenance_value(tx, AST_MAINTENANCE_KEY)?
            && let Ok((cr, cb, mut st)) =
                serde_json::from_str::<(usize, u64, AstCacheMaintenanceStats)>(&raw)
            && cr == max_rows
            && cb == max_bytes
        {
            if !stats_dirty {
                st.evicted_rows = 0;
                return Ok(st);
            }
            let (rows, bytes): (i64, i64) = tx
                .prepare_cached(
                    "SELECT COUNT(*), COALESCE(SUM(LENGTH(payload)), 0) FROM ast_blobs",
                )?
                .query_row([], |r| Ok((r.get(0)?, r.get(1)?)))?;
            let (rows_u, bytes_u) = (rows.max(0) as usize, bytes.max(0) as u64);
            if rows_u <= max_rows && bytes_u <= max_bytes {
                st.total_rows = rows_u;
                st.total_bytes = bytes_u as usize;
                st.evicted_rows = 0;
                db_kv_put(
                    tx,
                    AST_MAINTENANCE_KEY,
                    &serde_json::to_string(&(max_rows, max_bytes, &st))?,
                )?;
                return Ok(st);
            }
        }
        let stats = db_ast_maintain_uncached(tx, max_rows, max_bytes)?;
        db_kv_put(
            tx,
            AST_MAINTENANCE_KEY,
            &serde_json::to_string(&(max_rows, max_bytes, &stats))?,
        )?;
        Ok(stats)
    })
}

fn db_ast_maintain_uncached(
    conn: &CachedConn,
    max_rows: usize,
    max_bytes: u64,
) -> Result<AstCacheMaintenanceStats> {
    let mut live = HashSet::new();
    {
        let mut stmt = conn.prepare_cached("SELECT snapshot_json FROM branch_snapshots")?;
        for json in stmt.query_map([], |r| r.get::<_, String>(0))?.flatten() {
            if let Ok(entries) = serde_json::from_str::<Vec<OverlayFileEntry>>(&json) {
                live.extend(
                    entries
                        .into_iter()
                        .filter(|e| !e.is_deleted && !e.blake3_hash.is_empty())
                        .map(|e| (e.blake3_hash, e.grammar_id)),
                );
            }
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
                r.get::<_, i64>(2)?.max(0) as u64,
            ))
        })? {
            let (h, g, b) = r?;
            let key = (h, g);
            if live.contains(&key) {
                continue;
            }
            if !over_cap && kept_rows < max_rows && kept_bytes.saturating_add(b) <= max_bytes {
                kept_rows += 1;
                kept_bytes = kept_bytes.saturating_add(b);
            } else {
                over_cap = true;
                to_delete.push(key);
            }
        }
    }
    let mut evicted_rows = 0usize;
    if !to_delete.is_empty() {
        let mut del = conn
            .prepare_cached("DELETE FROM ast_blobs WHERE blake3_hash = ?1 AND grammar_id = ?2")?;
        for (h, g) in &to_delete {
            evicted_rows += del.execute(params![h, g])?;
        }
    }
    let (rows, bytes): (i64, i64) = conn
        .prepare_cached("SELECT COUNT(*), COALESCE(SUM(LENGTH(payload)), 0) FROM ast_blobs")?
        .query_row([], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(AstCacheMaintenanceStats {
        total_rows: rows.max(0) as usize,
        total_bytes: bytes.max(0) as usize,
        evicted_rows,
    })
}

fn prune_vanished_worktrees(conn: &mut CachedConn, now_ms: i64) -> Result<usize> {
    let cutoff = now_ms.saturating_sub(VANISHED_WORKTREE_GRACE_MS);
    let mut vanished = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT b.worktree_id, COALESCE(NULLIF(b.worktree_root, ''), kv.value) FROM branch_snapshots AS b LEFT JOIN kv_store AS kv ON kv.key = ?1 || b.worktree_id WHERE b.updated_at < ?2",
        )?;
        for r in stmt.query_map(params![WORKTREE_ROOT_KV_PREFIX, cutoff], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
        })? {
            let (wt, root_opt) = r?;
            if root_opt.as_deref().is_some_and(|s| {
                let p = Path::new(s.trim());
                !s.trim().is_empty() && p.is_absolute() && matches!(p.try_exists(), Ok(false))
            }) {
                vanished.push(wt);
            }
        }
    }
    if vanished.is_empty() {
        return Ok(0);
    }
    with_immediate_tx(conn, |tx| {
        for wt in &vanished {
            tx.execute(
                "DELETE FROM branch_snapshots WHERE worktree_id = ?1",
                params![wt],
            )?;
            tx.execute(
                "DELETE FROM semantic_csr_snapshots WHERE worktree_id = ?1",
                params![wt],
            )?;
            tx.execute(
                "DELETE FROM semantic_csr_segments WHERE worktree_id = ?1",
                params![wt],
            )?;
            tx.execute(
                "DELETE FROM semantic_csr_manifests WHERE worktree_id = ?1",
                params![wt],
            )?;
            tx.execute(
                "DELETE FROM kv_store WHERE key = ?1",
                params![format!("{WORKTREE_ROOT_KV_PREFIX}{wt}")],
            )?;
        }
        Ok(())
    })?;
    Ok(vanished.len())
}

fn db_overlay_save(
    conn: &CachedConn,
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

fn db_overlay_load(conn: &CachedConn, worktree_id: &str) -> Result<Option<WorktreeOverlayRecord>> {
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

fn chunk_text(text: &str, target_bytes: usize) -> Vec<String> {
    if text.is_empty() {
        return vec![String::new()];
    }
    let (half, soft) = ((target_bytes / 2).max(1), (target_bytes * 3 / 4).max(1));
    let (mut chunks, mut cur) = (Vec::new(), String::new());
    for line in text.split_inclusive('\n') {
        if !cur.is_empty()
            && ((cur.len() >= half && is_diagnostic_boundary(line))
                || (cur.len() >= soft && line.trim().is_empty())
                || cur.len() + line.len() > target_bytes)
        {
            chunks.push(std::mem::take(&mut cur));
        }
        if line.len() > target_bytes * 2 {
            let mut start = 0;
            while start < line.len() {
                let mut end = (start + target_bytes).min(line.len());
                while end < line.len() && !line.is_char_boundary(end) {
                    end -= 1;
                }
                if end == start {
                    end = line.len();
                }
                chunks.push(line[start..end].into());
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

pub fn chunk_spill_text(content: &str) -> Vec<String> {
    chunk_text(content, SPILL_CHUNK_TARGET_BYTES)
}

/// BM25 (k1 = 1.2, b = 0.75) over substring term frequencies.
pub fn score_spill_chunks(chunks: &[&str], query: &str) -> Vec<(usize, f64)> {
    const K1: f64 = 1.2;
    const B: f64 = 0.75;
    let mut terms = Vec::new();
    for t in query
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .map(str::to_ascii_lowercase)
    {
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
        for (i, &tf) in tfs.iter().enumerate().filter(|(_, tf)| **tf > 0) {
            let tf = tf as f64;
            scores[i] += idf * (tf * (K1 + 1.0))
                / (tf + K1 * (1.0 - B + B * lowered[i].len() as f64 / avg_len));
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

fn db_spill_put_prechunked(
    conn: &CachedConn,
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
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })
        .optional()?
    {
        conn.prepare_cached("UPDATE spills SET created_at = ?1 WHERE spill_id = ?2")?
            .execute(params![now, &spill_id])?;
        return Ok(SpillMetadata {
            spill_id,
            total_bytes: tb as usize,
            total_chunks: tc as usize,
        });
    }
    let (spill_id, total_chunks) = (olem_proto::next_unique_id("spill"), chunks.len());
    conn.prepare_cached(
        "INSERT INTO spills(spill_id, source, total_bytes, total_chunks, created_at, content_hash) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )?
    .execute(params![
        &spill_id,
        source,
        total_bytes as i64,
        total_chunks as i64,
        now,
        content_hash
    ])?;
    let mut stmt = conn.prepare_cached(
        "INSERT INTO spill_chunks(spill_id, chunk_index, content) VALUES (?1, ?2, ?3)",
    )?;
    for (idx, chunk) in chunks.iter().enumerate() {
        stmt.execute(params![&spill_id, idx as i64, chunk])?;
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
        .map(|s| s.trim_matches('"'))
        .filter(|s| s.chars().count() >= 3)
        .map(|s| format!("\"{}\"", s.replace('"', "")))
        .collect();
    (!terms.is_empty()).then(|| terms.join(" OR "))
}

fn db_spill_query(
    conn: &CachedConn,
    spill_id: &str,
    query: Option<&str>,
    offset: usize,
    limit: usize,
) -> Result<SpillPage> {
    let limit = limit.clamp(1, 50);
    let total_chunks =
        conn.prepare_cached("SELECT total_chunks FROM spills WHERE spill_id = ?1")?
            .query_row(params![spill_id], |r| r.get::<_, i64>(0))
            .optional()?
            .ok_or_else(|| anyhow::anyhow!("unknown spill_id: {spill_id}"))? as usize;
    let page = |chunks| SpillPage {
        spill_id: spill_id.into(),
        total_chunks,
        offset,
        chunks,
    };
    let Some(q) = query.map(str::trim).filter(|q| !q.is_empty()) else {
        let mut stmt = conn.prepare_cached(
            "SELECT chunk_index, content FROM spill_chunks WHERE spill_id = ?1 ORDER BY chunk_index ASC LIMIT ?2 OFFSET ?3",
        )?;
        let chunks = stmt
            .query_map(params![spill_id, limit as i64, offset as i64], |r| {
                Ok(SpillChunkView {
                    chunk_index: r.get::<_, i64>(0)? as usize,
                    score: 1.0,
                    content: r.get(1)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        return Ok(page(chunks));
    };
    if let Some(trigram_q) = build_trigram_fts_query(q) {
        let bounds = conn
            .prepare_cached("SELECT MIN(rowid), MAX(rowid) FROM spill_chunks WHERE spill_id = ?1")?
            .query_row(params![spill_id], |r| {
                Ok((r.get::<_, Option<i64>>(0)?, r.get::<_, Option<i64>>(1)?))
            })
            .ok()
            .and_then(|(lo, hi)| lo.zip(hi));
        if let Some((lo, hi)) = bounds {
            let mut chunks = Vec::new();
            if let Ok(mut stmt) = conn.prepare_cached(
                "SELECT sc.chunk_index, -bm25(spill_fts_trigram), sc.content
                 FROM spill_fts_trigram JOIN spill_chunks sc ON sc.rowid = spill_fts_trigram.rowid
                 WHERE sc.spill_id = ?1 AND spill_fts_trigram MATCH ?2 AND spill_fts_trigram.rowid BETWEEN ?3 AND ?4
                 ORDER BY bm25(spill_fts_trigram), sc.chunk_index ASC LIMIT ?5 OFFSET ?6",
            ) && let Ok(rows) = stmt.query_map(
                params![spill_id, &trigram_q, lo, hi, limit as i64, offset as i64],
                |r| {
                    Ok(SpillChunkView {
                        chunk_index: r.get::<_, i64>(0)? as usize,
                        score: r.get::<_, f64>(1)?.max(0.01),
                        content: r.get(2)?,
                    })
                },
            ) {
                chunks.extend(rows.flatten());
            }
            return Ok(page(chunks));
        }
        return Ok(page(Vec::new()));
    }
    let mut stmt = conn.prepare_cached(
        "SELECT chunk_index, content FROM spill_chunks WHERE spill_id = ?1 AND INSTR(LOWER(content), ?2) > 0 ORDER BY chunk_index ASC LIMIT ?3 OFFSET ?4",
    )?;
    let chunks = stmt
        .query_map(
            params![
                spill_id,
                q.to_ascii_lowercase(),
                limit as i64,
                offset as i64
            ],
            |r| {
                let idx = r.get::<_, i64>(0)? as usize;
                Ok(SpillChunkView {
                    chunk_index: idx,
                    score: 1.0 / (60.0 + (idx + 1) as f64),
                    content: r.get(1)?,
                })
            },
        )?
        .collect::<rusqlite::Result<_>>()?;
    Ok(page(chunks))
}

#[derive(Debug, Clone)]
enum SemanticHeaderRow {
    Segmented {
        config_hash: String,
        tree_stamp: String,
        edge_count: usize,
        export_count: usize,
        segment_count: usize,
        next_seq: i64,
    },
    Legacy {
        config_hash: String,
        tree_stamp: String,
        edge_count: usize,
        export_count: usize,
    },
}

impl SemanticHeaderRow {
    fn stamps(&self) -> (&str, &str) {
        match self {
            Self::Segmented {
                config_hash,
                tree_stamp,
                ..
            }
            | Self::Legacy {
                config_hash,
                tree_stamp,
                ..
            } => (config_hash.as_str(), tree_stamp.as_str()),
        }
    }

    fn total_items(&self) -> usize {
        match self {
            Self::Segmented {
                edge_count,
                export_count,
                ..
            }
            | Self::Legacy {
                edge_count,
                export_count,
                ..
            } => edge_count.saturating_add(*export_count),
        }
    }
}

fn db_semantic_header_row(
    conn: &CachedConn,
    worktree_id: &str,
    lang: &str,
) -> Result<Option<SemanticHeaderRow>> {
    if let Some(row) = conn
        .prepare_cached(
            "SELECT config_hash, tree_stamp, edge_count, export_count, segment_count, next_seq
             FROM semantic_csr_manifests WHERE worktree_id = ?1 AND lang = ?2",
        )?
        .query_row(params![worktree_id, lang], |r| {
            Ok(SemanticHeaderRow::Segmented {
                config_hash: r.get(0)?,
                tree_stamp: r.get(1)?,
                edge_count: r.get::<_, i64>(2)?.max(0) as usize,
                export_count: r.get::<_, i64>(3)?.max(0) as usize,
                segment_count: r.get::<_, i64>(4)?.max(0) as usize,
                next_seq: r.get::<_, i64>(5)?.max(0),
            })
        })
        .optional()?
    {
        return Ok(Some(row));
    }
    Ok(conn
        .prepare_cached(
            "SELECT config_hash, tree_stamp, edge_count, export_count
             FROM semantic_csr_snapshots WHERE worktree_id = ?1 AND lang = ?2",
        )?
        .query_row(params![worktree_id, lang], |r| {
            Ok(SemanticHeaderRow::Legacy {
                config_hash: r.get(0)?,
                tree_stamp: r.get(1)?,
                edge_count: r.get::<_, i64>(2)?.max(0) as usize,
                export_count: r.get::<_, i64>(3)?.max(0) as usize,
            })
        })
        .optional()?)
}

fn db_semantic_header(
    conn: &CachedConn,
    worktree_id: &str,
    lang: &str,
) -> Result<Option<(String, String, usize)>> {
    Ok(db_semantic_header_row(conn, worktree_id, lang)?.map(|h| {
        let total = h.total_items();
        let (cfg, ts) = match h {
            SemanticHeaderRow::Segmented {
                config_hash,
                tree_stamp,
                ..
            }
            | SemanticHeaderRow::Legacy {
                config_hash,
                tree_stamp,
                ..
            } => (config_hash, tree_stamp),
        };
        (cfg, ts, total)
    }))
}

#[allow(clippy::too_many_arguments)]
fn db_semantic_upsert_manifest(
    conn: &CachedConn,
    worktree_id: &str,
    lang: &str,
    config_hash: &str,
    tree_stamp: &str,
    edge_count: usize,
    export_count: usize,
    segment_count: usize,
    next_seq: i64,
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
        worktree_id,
        lang,
        config_hash,
        tree_stamp,
        edge_count as i64,
        export_count as i64,
        segment_count as i64,
        next_seq,
        updated_at,
    ])?;
    Ok(())
}

fn db_semantic_apply_segment_plan(
    conn: &CachedConn,
    worktree_id: &str,
    lang: &str,
    deletes: &[String],
    upserts: &[(i64, EncodedSegment)],
    updated_at: i64,
) -> Result<()> {
    if !deletes.is_empty() {
        let mut del = conn.prepare_cached(
            "DELETE FROM semantic_csr_segments WHERE worktree_id = ?1 AND lang = ?2 AND file_path = ?3",
        )?;
        for path in deletes {
            del.execute(params![worktree_id, lang, path])?;
        }
    }
    if !upserts.is_empty() {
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
            ins.execute(params![
                worktree_id,
                lang,
                &seg.file_path,
                *db_seq,
                &seg.segment_hash,
                seg.edge_count as i64,
                seg.export_count as i64,
                &seg.blob,
                updated_at,
            ])?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn db_semantic_save_segments(
    conn: &CachedConn,
    worktree_id: &str,
    lang: &str,
    config_hash: &str,
    tree_stamp: &str,
    edge_count: usize,
    export_count: usize,
    segment_count: usize,
    next_seq: i64,
    encoded_segments: &[(i64, EncodedSegment)],
    legacy_blob: Option<&[u8]>,
    force_overwrite: bool,
) -> Result<CsrWriteMetricDelta> {
    let now = now_unix_ms();
    let migrated = conn
        .prepare_cached("DELETE FROM semantic_csr_snapshots WHERE worktree_id = ?1 AND lang = ?2")?
        .execute(params![worktree_id, lang])?
        > 0;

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
                r.get::<_, i64>(3)?.max(0) as usize,
            ))
        })?;
        for row in rows {
            let (fp, seq, hash, blob_len) = row?;
            existing.insert(fp, (seq, hash, blob_len));
        }
    }

    // Upsert parent manifest FIRST (ON CONFLICT DO UPDATE, never INSERT OR REPLACE) so FK holds.
    db_semantic_upsert_manifest(
        conn,
        worktree_id,
        lang,
        config_hash,
        tree_stamp,
        edge_count,
        export_count,
        segment_count,
        next_seq,
        now,
    )?;
    if let Some(blob) = legacy_blob {
        if std::env::var_os("OLEM_DEBUG_CSR_BLOB").is_some() {
            eprintln!(
                "legacy_csr_blob bytes={} decode={:?}",
                blob.len(),
                CsrSemanticGraph::decode(blob).err()
            );
        }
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
            config_hash,
            tree_stamp,
            edge_count as i64,
            export_count as i64,
            blob,
            now,
        ])?;
    }

    let mut written = 0u64;
    let mut reused = 0u64;
    let mut bytes_written = 0u64;
    let mut seq_updates: Vec<(&str, i64)> = Vec::new();
    let mut to_upsert: Vec<(i64, &EncodedSegment)> = Vec::new();

    for (db_seq, seg) in encoded_segments {
        if let Some((old_seq, old_hash, old_len)) = existing.remove(&seg.file_path)
            && !force_overwrite
            && old_hash == seg.segment_hash
            && old_len == seg.blob.len()
        {
            reused += 1;
            if old_seq != *db_seq {
                seq_updates.push((seg.file_path.as_str(), *db_seq));
            }
            continue;
        }
        written += 1;
        bytes_written += seg.blob.len() as u64;
        to_upsert.push((*db_seq, seg));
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

    if !to_upsert.is_empty() {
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
        for (db_seq, seg) in to_upsert {
            ins.execute(params![
                worktree_id,
                lang,
                &seg.file_path,
                db_seq,
                &seg.segment_hash,
                seg.edge_count as i64,
                seg.export_count as i64,
                &seg.blob,
                now,
            ])?;
        }
    }

    let deleted = existing.len() as u64;
    if !existing.is_empty() {
        let mut del = conn.prepare_cached(
            "DELETE FROM semantic_csr_segments WHERE worktree_id = ?1 AND lang = ?2 AND file_path = ?3",
        )?;
        for stale_path in existing.keys() {
            del.execute(params![worktree_id, lang, stale_path])?;
        }
    }

    Ok(CsrWriteMetricDelta {
        written,
        deleted,
        reused,
        bytes_written,
        migrated: u64::from(migrated),
    })
}

type TaintedSemanticSet = std::sync::Mutex<HashSet<(String, String)>>;

fn db_load_or_get_semantic_graph(
    conn: &CachedConn,
    csr_cache: Option<&CsrLruCache>,
    tainted: Option<&TaintedSemanticSet>,
    metrics: Option<&StoreMetrics>,
    worktree_id: &str,
    lang: &str,
) -> Result<Option<(SemanticHeaderRow, Arc<SegmentedSemanticGraph>)>> {
    let Some(header) = db_semantic_header_row(conn, worktree_id, lang)? else {
        return Ok(None);
    };
    let (cfg, ts) = header.stamps();
    if let Some(cache) = csr_cache
        && let Some(hit) = cache.get(worktree_id, lang, cfg, ts)
    {
        if let Some(m) = metrics {
            m.csr_cache_hits.fetch_add(1, Ordering::Relaxed);
        }
        return Ok(Some((header, hit)));
    }
    if let Some(m) = metrics {
        m.csr_cache_misses.fetch_add(1, Ordering::Relaxed);
    }

    let decode_t0 = Instant::now();
    let load_res: Result<Option<Arc<SegmentedSemanticGraph>>> = (|| match &header {
        SemanticHeaderRow::Segmented {
            edge_count,
            export_count,
            segment_count,
            next_seq,
            ..
        } => {
            // Small legacy shadows are retained for older recovery tooling.
            // Validate them when present so corruption still follows the
            // existing self-healing rebuild path.
            if let Some(blob) = conn
                .prepare_cached(
                    "SELECT csr_blob FROM semantic_csr_snapshots
                     WHERE worktree_id = ?1 AND lang = ?2",
                )?
                .query_row(params![worktree_id, lang], |r| r.get::<_, Vec<u8>>(0))
                .optional()?
            {
                CsrSemanticGraph::decode(&blob).with_context(|| {
                    format!("legacy semantic CSR shadow is unreadable for {worktree_id}/{lang}")
                })?;
            }
            let mut builder = SegmentedGraphBuilder::with_expected_counts(
                *segment_count,
                *edge_count,
                *export_count,
                *next_seq,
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
                    let fp = match row.get_ref(0)? {
                        rusqlite::types::ValueRef::Text(b) => std::str::from_utf8(b)
                            .context("invalid UTF-8 file_path in semantic_csr_segments")?,
                        _ => anyhow::bail!("expected TEXT file_path in semantic_csr_segments"),
                    };
                    let seq = row.get::<_, i64>(1)?;
                    let hash = match row.get_ref(2)? {
                        rusqlite::types::ValueRef::Text(b) => std::str::from_utf8(b)
                            .context("invalid UTF-8 segment_hash in semantic_csr_segments")?,
                        _ => anyhow::bail!("expected TEXT segment_hash in semantic_csr_segments"),
                    };
                    let ec = row.get::<_, i64>(3)?;
                    let exc = row.get::<_, i64>(4)?;
                    let blob = match row.get_ref(5)? {
                        rusqlite::types::ValueRef::Blob(b) => b,
                        _ => anyhow::bail!("expected BLOB segment_blob in semantic_csr_segments"),
                    };
                    anyhow::ensure!(ec >= 0 && exc >= 0, "negative segment counts for {fp}");
                    row_count += 1;
                    sum_edges = sum_edges.saturating_add(ec as usize);
                    sum_exports = sum_exports.saturating_add(exc as usize);
                    builder.push_segment(fp, seq, hash, blob)?;
                }
            }
            anyhow::ensure!(
                row_count == *segment_count
                    && sum_edges == *edge_count
                    && sum_exports == *export_count,
                "segmented CSR manifest count mismatch for {worktree_id}/{lang}: manifest=({segment_count},{edge_count},{export_count}) actual=({row_count},{sum_edges},{sum_exports})"
            );
            let decoded = Arc::new(builder.finish());
            anyhow::ensure!(
                decoded.segment_count() == *segment_count
                    && decoded.edge_count() == *edge_count
                    && decoded.export_count() == *export_count,
                "segmented CSR decoded count mismatch for {worktree_id}/{lang}"
            );
            Ok(Some(decoded))
        }
        SemanticHeaderRow::Legacy {
            config_hash,
            tree_stamp,
            ..
        } => {
            if let Some(m) = metrics {
                m.csr_legacy_fallbacks.fetch_add(1, Ordering::Relaxed);
            }
            let Some(blob): Option<Vec<u8>> = conn
                .prepare_cached(
                    "SELECT csr_blob FROM semantic_csr_snapshots
                     WHERE worktree_id = ?1 AND lang = ?2 AND config_hash = ?3 AND tree_stamp = ?4",
                )?
                .query_row(params![worktree_id, lang, config_hash, tree_stamp], |r| {
                    r.get(0)
                })
                .optional()?
            else {
                return Ok(None);
            };
            let legacy = CsrSemanticGraph::decode(&blob)?;
            Ok(Some(Arc::new(SegmentedSemanticGraph::from_legacy_csr(
                &legacy,
            ))))
        }
    })();

    let graph = match load_res {
        Ok(Some(graph)) => graph,
        Ok(None) => return Ok(None),
        Err(err) => {
            if let Some(t) = tainted
                && let Ok(mut g) = t.lock()
            {
                g.insert((worktree_id.to_string(), lang.to_string()));
            }
            return Err(err);
        }
    };

    if let Some(m) = metrics {
        m.csr_decode_us
            .fetch_add(decode_t0.elapsed().as_micros() as u64, Ordering::Relaxed);
    }
    if let Some(cache) = csr_cache {
        cache.put(
            worktree_id.into(),
            lang.into(),
            cfg.into(),
            ts.into(),
            Arc::clone(&graph),
        );
    }
    Ok(Some((header, graph)))
}

#[allow(clippy::too_many_arguments)]
fn db_semantic_load(
    conn: &CachedConn,
    csr_cache: Option<&CsrLruCache>,
    tainted: Option<&TaintedSemanticSet>,
    metrics: Option<&StoreMetrics>,
    worktree_id: &str,
    lang: &str,
    config_hash: &str,
    tree_stamp: &str,
) -> Result<Option<SemanticIndexSnapshot>> {
    let Some(header) = db_semantic_header_row(conn, worktree_id, lang)? else {
        return Ok(None);
    };
    if header.stamps() != (config_hash, tree_stamp) {
        return Ok(None);
    }
    let Some((loaded_header, graph)) =
        db_load_or_get_semantic_graph(conn, csr_cache, tainted, metrics, worktree_id, lang)?
    else {
        return Ok(None);
    };
    if loaded_header.stamps() != (config_hash, tree_stamp) {
        return Ok(None);
    }
    Ok(Some(graph.to_snapshot(
        worktree_id.into(),
        lang.into(),
        config_hash.into(),
        tree_stamp.into(),
    )))
}

fn db_semantic_load_latest_exports(
    conn: &CachedConn,
    csr_cache: Option<&CsrLruCache>,
    tainted: Option<&TaintedSemanticSet>,
    metrics: Option<&StoreMetrics>,
    worktree_id: &str,
    lang: &str,
) -> Result<Vec<ExportedSymbolSig>> {
    let Some((_, graph)) =
        db_load_or_get_semantic_graph(conn, csr_cache, tainted, metrics, worktree_id, lang)?
    else {
        return Ok(Vec::new());
    };
    Ok(graph.all_exports())
}

#[allow(clippy::type_complexity)]
fn db_semantic_apply_delta_in_tx(
    conn: &CachedConn,
    tainted: Option<&TaintedSemanticSet>,
    metrics: Option<&StoreMetrics>,
    delta: &SemanticDeltaUpdate,
) -> Result<
    Option<(
        Vec<ExportedSymbolSig>,
        Arc<SegmentedSemanticGraph>,
        CsrWriteMetricDelta,
        u64,
    )>,
> {
    let Some((header, prev_graph)) = db_load_or_get_semantic_graph(
        conn,
        None,
        tainted,
        metrics,
        &delta.worktree_id,
        &delta.lang,
    )?
    else {
        return Ok(None);
    };
    if header.stamps() != (delta.config_hash.as_str(), delta.prev_tree_stamp.as_str()) {
        return Ok(None);
    }
    let is_legacy = matches!(header, SemanticHeaderRow::Legacy { .. });
    let encode_t0 = Instant::now();
    let (prev_exports, next_graph, plan) = prev_graph.apply_delta(delta, is_legacy);
    let encode_us = encode_t0.elapsed().as_micros() as u64;
    let now = now_unix_ms();

    if is_legacy {
        conn.prepare_cached(
            "DELETE FROM semantic_csr_snapshots WHERE worktree_id = ?1 AND lang = ?2",
        )?
        .execute(params![&delta.worktree_id, &delta.lang])?;
    }
    db_semantic_upsert_manifest(
        conn,
        &delta.worktree_id,
        &delta.lang,
        &delta.config_hash,
        &delta.tree_stamp,
        next_graph.edge_count(),
        next_graph.export_count(),
        next_graph.segment_count(),
        plan.next_db_seq,
        now,
    )?;
    db_semantic_apply_segment_plan(
        conn,
        &delta.worktree_id,
        &delta.lang,
        &plan.deletes,
        &plan.upserts,
        now,
    )?;
    let bytes_written: u64 = plan.upserts.iter().map(|(_, s)| s.blob.len() as u64).sum();
    let write_metrics = CsrWriteMetricDelta {
        written: plan.upserts.len() as u64,
        deleted: plan.deletes.len() as u64,
        reused: plan.reused_segments as u64,
        bytes_written,
        migrated: u64::from(is_legacy),
    };
    Ok(Some((
        prev_exports,
        Arc::new(next_graph),
        write_metrics,
        encode_us,
    )))
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.into();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn db_pending_failure_record(
    conn: &CachedConn,
    worktree_id: &str,
    symbol: &str,
    file_path: &str,
    error_sig: &str,
) -> Result<()> {
    conn.prepare_cached(
        "INSERT INTO pending_test_failures(worktree_id, symbol, file_path, error_sig, failed_at) VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT(worktree_id, symbol) DO UPDATE SET file_path=excluded.file_path, error_sig=excluded.error_sig, failed_at=excluded.failed_at",
    )?
    .execute(params![
        worktree_id,
        symbol,
        file_path,
        error_sig,
        now_unix_ms()
    ])?;
    Ok(())
}

fn db_pending_failure_resolve(
    conn: &CachedConn,
    worktree_id: &str,
    fix_files: &[String],
    verified_targets: &[String],
) -> Result<Vec<HistoricalFixHint>> {
    let pending: Vec<(String, String, String)> = conn
        .prepare_cached(
            "SELECT symbol, file_path, error_sig FROM pending_test_failures WHERE worktree_id = ?1",
        )?
        .query_map(params![worktree_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    if pending.is_empty() {
        return Ok(Vec::new());
    }
    let now = now_unix_ms();
    let files_str = if fix_files.is_empty() {
        "target file".into()
    } else {
        fix_files
            .iter()
            .take(3)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ")
    };
    let tests_str = if verified_targets.is_empty() {
        "verify".into()
    } else {
        verified_targets
            .iter()
            .take(2)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut created = Vec::with_capacity(pending.len());
    {
        let mut ins = conn.prepare_cached(
            "INSERT INTO historical_fix_clues(worktree_id, symbol, file_path, error_sig, hint, match_basis, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )?;
        for (symbol, file_path, error_sig) in pending {
            let short_err = truncate_chars(&error_sig, 45);
            let hint = truncate_chars(
                &format!(
                    "{symbol} failed ({short_err}); fixed by updating {files_str} & passing {tests_str}"
                ),
                120,
            );
            let match_basis = format!(
                "worktree={}, symbol={symbol}, error_sig={short_err}",
                &worktree_id[..worktree_id.len().min(8)]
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
    conn.prepare_cached("DELETE FROM pending_test_failures WHERE worktree_id = ?1")?
        .execute(params![worktree_id])?;
    Ok(created)
}

fn db_fix_clues_query(
    conn: &CachedConn,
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
            norm_files
                .iter()
                .any(|fn_n| fp_n == *fn_n || fp_n.ends_with(fn_n))
        };
        let err_hit = err_needle.as_ref().is_some_and(|n| {
            let el = err_sig.to_ascii_lowercase();
            el.contains(n) || n.contains(&el)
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
                hint: truncate_chars(&hint, 120),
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
    conn: &CachedConn,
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
        saved as i64,
        raw as i64,
        folded as i64,
        redactions as i64,
        detail
    ])?;
    Ok(())
}

fn db_telemetry_load(
    conn: &CachedConn,
    worktree_id: Option<&str>,
    limit: usize,
) -> Result<Vec<TelemetryEvent>> {
    let lim = if limit == 0 { 10_000 } else { limit as i64 };
    let map_row = |r: &rusqlite::Row<'_>| {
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
    };
    if let Some(wt) = worktree_id {
        let mut stmt = conn.prepare_cached(
            "SELECT id, ts_ms, worktree_id, tool, saved_read_bytes, raw_bytes, folded_bytes, redaction_count, detail FROM telemetry_events WHERE worktree_id = ?1 ORDER BY ts_ms DESC, id DESC LIMIT ?2",
        )?;
        Ok(stmt
            .query_map(params![wt, lim], map_row)?
            .collect::<rusqlite::Result<_>>()?)
    } else {
        let mut stmt = conn.prepare_cached(
            "SELECT id, ts_ms, worktree_id, tool, saved_read_bytes, raw_bytes, folded_bytes, redaction_count, detail FROM telemetry_events ORDER BY ts_ms DESC, id DESC LIMIT ?1",
        )?;
        Ok(stmt
            .query_map(params![lim], map_row)?
            .collect::<rusqlite::Result<_>>()?)
    }
}

fn db_log_watermark_save(conn: &CachedConn, wm: &LogWatermark) -> Result<()> {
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
        wm.byte_offset as i64,
        wm.file_size as i64,
        wm.mtime_ms,
        wm.state_json,
        updated_at
    ])?;
    Ok(())
}

fn db_log_watermark_load(conn: &CachedConn, source_path: &str) -> Result<Option<LogWatermark>> {
    Ok(conn
        .prepare_cached(
            "SELECT source_path, byte_offset, file_size, mtime_ms, state_json, updated_at FROM log_watermarks WHERE source_path = ?1",
        )?
        .query_row(params![source_path], |r| {
            Ok(LogWatermark {
                source_path: r.get(0)?,
                byte_offset: r.get::<_, i64>(1)?.max(0) as u64,
                file_size: r.get::<_, i64>(2)?.max(0) as u64,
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
        let edge = |ff: &str, fs: &str, fl, tf: &str, ts: &str, tl| SemanticEdge {
            from_file: ff.into(),
            from_symbol: fs.into(),
            from_line: fl,
            to_file: tf.into(),
            to_symbol: ts.into(),
            to_line: tl,
            kind: EdgeKind::Calls,
            source: EdgeSource::SyntaxInferred,
            detail: "call".into(),
        };
        store
            .save_semantic_index(SemanticIndexSnapshot {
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
            store.semantic_snapshot_header("wt1", "rust").await.unwrap(),
            Some(("cfg1".into(), "t1".into(), 3))
        );
        let sub = store
            .query_semantic_impact_subgraph(
                "wt1",
                "rust",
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
        let directory = store
            .query_semantic_impact_subgraph("wt1", "rust", vec![], vec!["src/".into()], vec![])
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
        let populated_slots = store
            .readers
            .slots
            .iter()
            .filter(|m| m.lock().unwrap().is_some())
            .count();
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
    fn coalesced_batch_isolates_failing_savepoint_and_query_plans_use_indexes() {
        let dir = tempdir().unwrap();
        let db = dir.path().join("plan.db");
        let mut conn = open_and_init_connection(&DbTarget::File(db)).unwrap();

        let results = Arc::new(std::sync::Mutex::new(Vec::new()));
        let r1 = Arc::clone(&results);
        let r2 = Arc::clone(&results);
        let r3 = Arc::clone(&results);
        let batch: Vec<(
            CoalescedOp,
            Option<CoalescedDone>,
            Option<OwnedSemaphorePermit>,
        )> = vec![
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
        run_coalesced_batch(&mut conn, batch);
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
            worktree_id: "wt".into(),
            lang: "rust".into(),
            config_hash: "cfg".into(),
            tree_stamp: "t1".into(),
            edges: vec![
                SemanticEdge {
                    from_file: "src/a.rs".into(),
                    from_symbol: "fa".into(),
                    from_line: 1,
                    to_file: "src/b.rs".into(),
                    to_symbol: "fb".into(),
                    to_line: 1,
                    kind: EdgeKind::Calls,
                    source: olem_proto::EdgeSource::SyntaxInferred,
                    detail: String::new(),
                },
                SemanticEdge {
                    from_file: "src/b.rs".into(),
                    from_symbol: "fb".into(),
                    from_line: 1,
                    to_file: "src/c.rs".into(),
                    to_symbol: "fc".into(),
                    to_line: 1,
                    kind: EdgeKind::Calls,
                    source: olem_proto::EdgeSource::SyntaxInferred,
                    detail: String::new(),
                },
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
            .query_semantic_impact_subgraph("wt", "rust", vec!["fb".into()], vec![], vec![])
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
            .query_semantic_impact_subgraph("wt", "rust", vec!["fb".into()], vec![], vec![])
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
                edges.push(SemanticEdge {
                    from_file: file.clone(),
                    from_symbol: sym,
                    from_line: s + 1,
                    to_file: next_file.clone(),
                    to_symbol: format!("sym_{}", (id + 1) % total_syms),
                    to_line: 1,
                    kind: EdgeKind::Calls,
                    source: olem_proto::EdgeSource::SyntaxInferred,
                    detail: String::new(),
                });
            }
        }
        store
            .save_semantic_index(SemanticIndexSnapshot {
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
            .map(|s| SemanticEdge {
                from_file: dirty_file.clone(),
                from_symbol: format!("sym_{s}"),
                from_line: s + 100,
                to_file: "src/pkg_00/mod_0001.rs".into(),
                to_symbol: format!("sym_{}", 50 + s),
                to_line: 1,
                kind: EdgeKind::Calls,
                source: olem_proto::EdgeSource::SyntaxInferred,
                detail: String::new(),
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
}
