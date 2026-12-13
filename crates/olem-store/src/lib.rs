use anyhow::{Context, Result};
use olem_proto::{
    CsrSemanticGraph, EdgeKind, ExportedSymbolSig, HistoricalFixHint, SemanticDeltaUpdate,
    SemanticEdge, SemanticIndexSnapshot, SpillChunkView, SpillPage, norm_rel_path,
    symbol_tail_name,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};

pub const CURRENT_SCHEMA_VERSION: i32 = 5;

const SPILL_CHUNK_TARGET_BYTES: usize = 1200;
const DEFAULT_BUSY_TIMEOUT_MS: u64 = 5_000;
const WRITER_STEP_BUSY_TIMEOUT_MS: u64 = 15;
const WRITER_RETRY_BACKOFF_MS: u64 = 20;
const IMMEDIATE_TX_MAX_WAIT_MS: u64 = 2_000;
const OPEN_BUSY_TIMEOUT_MS: u64 = 5_000;
const OPEN_INIT_MAX_WAIT_MS: u64 = 10_000;
const READ_POOL_SIZE: usize = 4;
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

struct WriteJob {
    _permit: Option<OwnedSemaphorePermit>,
    run: Box<dyn FnOnce(&mut Connection) -> bool + Send + 'static>,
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

struct ReaderPool {
    target: DbTarget,
    slots: [std::sync::Mutex<Option<Connection>>; READ_POOL_SIZE],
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

    fn open_conn(&self) -> Result<Connection> {
        match &self.target {
            DbTarget::File(path) => open_readonly_connection(path),
            DbTarget::SharedMemory(uri) => {
                let conn = Connection::open_with_flags(
                    uri,
                    OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                ).with_context(|| format!("failed to open shared-memory reader {uri}"))?;
                conn.execute_batch("PRAGMA query_only = ON; PRAGMA busy_timeout = 2000;")?;
                Ok(conn)
            }
        }
    }

    fn close_all(&self) {
        self.closed.store(true, Ordering::Release);
        for slot in &self.slots { if let Ok(mut g) = slot.lock() { let _ = g.take(); } }
    }
}

#[derive(Clone)]
pub struct StoreHandle {
    tx: mpsc::Sender<WriteJob>,
    db_path: PathBuf,
    readers: Arc<ReaderPool>,
    write_byte_budget: Arc<Semaphore>,
    write_byte_capacity: usize,
}

impl StoreHandle {
    pub fn open(db_path: impl AsRef<Path>) -> Result<Self> {
        let db_path = db_path.as_ref().to_path_buf();
        let target = if db_path.to_str() == Some(":memory:") {
            DbTarget::SharedMemory(format!("file:olem_{}?mode=memory&cache=shared", olem_proto::next_unique_id("mem")))
        } else {
            if let Some(parent) = db_path.parent() && !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).with_context(|| format!("failed to create SQLite parent dir {}", parent.display()))?;
            }
            DbTarget::File(db_path.clone())
        };
        let mut conn = open_and_init_connection(&target)?;
        let (tx, mut rx) = mpsc::channel::<WriteJob>(256);
        thread::Builder::new().name("olem-store-writer".into()).spawn(move || {
            while let Some(job) = rx.blocking_recv() {
                let keep = (job.run)(&mut conn);
                drop(job._permit);
                if !keep { break; }
            }
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
        }).context("failed to spawn olem-store writer thread")?;
        Ok(Self {
            tx, db_path, readers: Arc::new(ReaderPool::new(target)),
            write_byte_budget: Arc::new(Semaphore::new(WRITER_QUEUE_MAX_BYTES)),
            write_byte_capacity: WRITER_QUEUE_MAX_BYTES,
        })
    }

    pub fn db_path(&self) -> &Path { &self.db_path }

    async fn acquire_write_permit(&self, est_bytes: usize) -> Result<Option<OwnedSemaphorePermit>> {
        let permits = est_bytes.min(self.write_byte_capacity) as u32;
        if permits == 0 { return Ok(None); }
        Ok(Some(Arc::clone(&self.write_byte_budget).acquire_many_owned(permits).await
            .map_err(|_| anyhow::anyhow!("olem-store write budget closed"))?))
    }

    async fn submit_write<T: Send + 'static, F: FnOnce(&mut Connection) -> Result<T> + Send + 'static>(&self, est_bytes: usize, f: F) -> Result<T> {
        let permit = self.acquire_write_permit(est_bytes).await?;
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx.send(WriteJob { _permit: permit, run: Box::new(move |conn| { let _ = reply_tx.send(f(conn)); true }) })
            .await.map_err(|_| anyhow::anyhow!("olem-store writer actor stopped"))?;
        reply_rx.await.map_err(|_| anyhow::anyhow!("olem-store writer dropped reply"))?
    }

    async fn with_reader<T: Send + 'static, F: FnOnce(&mut Connection) -> Result<T> + Send + 'static>(&self, f: F) -> Result<T> {
        let _permit = Arc::clone(&self.readers.permits).acquire_owned().await
            .map_err(|_| anyhow::anyhow!("olem-store reader pool closed"))?;
        let readers = Arc::clone(&self.readers);
        tokio::task::spawn_blocking(move || {
            anyhow::ensure!(!readers.closed.load(Ordering::Acquire), "olem-store reader pool shut down");
            let start = readers.next_idx.fetch_add(1, Ordering::Relaxed) % READ_POOL_SIZE;
            for step in 0..READ_POOL_SIZE {
                if let Ok(mut guard) = readers.slots[(start + step) % READ_POOL_SIZE].try_lock() {
                    if guard.is_none() { *guard = Some(readers.open_conn()?); }
                    let res = f(guard.as_mut().expect("reader slot initialized"));
                    if res.is_err() { *guard = None; }
                    return res;
                }
            }
            let mut conn = readers.open_conn()?;
            f(&mut conn)
        }).await.map_err(|e| anyhow::anyhow!("olem-store reader task failed: {e}"))?
    }

    async fn submit_tx<T: Send + 'static, F: FnMut(&rusqlite::Transaction<'_>) -> Result<T> + Send + 'static>(&self, est_bytes: usize, f: F) -> Result<T> {
        self.submit_write(est_bytes, move |conn| with_immediate_tx(conn, f)).await
    }

    pub async fn maintain_retention(&self, policy: RetentionPolicy, vacuum: bool) -> Result<StoreRetentionStats> {
        self.submit_write(0, move |conn| db_maintain_retention(conn, &policy, vacuum)).await
    }
    pub async fn maintain_retention_default(&self) -> Result<StoreRetentionStats> {
        self.maintain_retention(RetentionPolicy::default(), false).await
    }
    pub async fn kv_put(&self, key: impl Into<String>, value: impl Into<String>) -> Result<()> {
        let (k, v) = (key.into(), value.into());
        self.submit_tx(k.len().saturating_add(v.len()), move |tx| db_kv_put(tx, &k, &v)).await
    }
    pub async fn kv_mutate_immediate<F>(&self, key: impl Into<String>, mutate: F) -> Result<Option<String>>
    where F: FnOnce(Option<String>) -> Result<Option<(String, Vec<(String, String)>)>> + Send + 'static {
        self.kv_mutate_immediate_bounded(key, Duration::from_millis(DEFAULT_BUSY_TIMEOUT_MS), mutate).await
    }
    pub async fn kv_mutate_immediate_bounded<F>(&self, key: impl Into<String>, max_wait: Duration, mutate: F) -> Result<Option<String>>
    where F: FnOnce(Option<String>) -> Result<Option<(String, Vec<(String, String)>)>> + Send + 'static {
        let (key, deadline, mut func): (String, Instant, KvMutateFn) = (key.into(), Instant::now() + max_wait, Box::new(mutate));
        loop {
            let k = key.clone();
            match self.submit_write(k.len(), move |conn| db_kv_mutate_immediate(conn, &k, func)).await? {
                KvMutateStep::Done(val) => return Ok(val),
                KvMutateStep::Busy(returned) => {
                    anyhow::ensure!(Instant::now() < deadline, "database is locked after {}ms waiting for immediate KV transaction on '{key}'", max_wait.as_millis());
                    func = returned;
                    tokio::time::sleep(Duration::from_millis(WRITER_RETRY_BACKOFF_MS)).await;
                }
            }
        }
    }
    pub async fn kv_mutate_immediate_try<F>(&self, key: impl Into<String>, mutate: F) -> Result<KvMutateTryOutcome>
    where F: FnOnce(Option<String>) -> Result<Option<(String, Vec<(String, String)>)>> + Send + 'static {
        let (key, func): (String, KvMutateFn) = (key.into(), Box::new(mutate));
        match self.submit_write(key.len(), move |conn| db_kv_mutate_immediate(conn, &key, func)).await? {
            KvMutateStep::Done(val) => Ok(KvMutateTryOutcome::Committed(val)),
            KvMutateStep::Busy(_) => Ok(KvMutateTryOutcome::DeferredBusy),
        }
    }
    pub async fn kv_get(&self, key: impl Into<String>) -> Result<Option<String>> {
        let k = key.into();
        self.with_reader(move |c| db_kv_get(c, &k)).await
    }
    pub async fn ast_get_batch(&self, keys: Vec<(String, String)>) -> Result<AstBlobMap> {
        if keys.is_empty() { return Ok(HashMap::new()); }
        self.with_reader(move |c| db_ast_get_batch(c, &keys)).await
    }
    pub async fn ast_exists_batch(&self, keys: Vec<(String, String)>) -> Result<HashSet<(String, String)>> {
        if keys.is_empty() { return Ok(HashSet::new()); }
        self.with_reader(move |c| db_ast_exists_batch(c, &keys)).await
    }
    pub async fn ast_put_batch(&self, items: Vec<(String, String, Vec<u8>)>) -> Result<()> {
        if items.is_empty() { return Ok(()); }
        let est = items.iter().map(|(h, g, p)| h.len() + g.len() + p.len()).sum();
        self.submit_tx(est, move |tx| db_ast_put_batch(tx, &items)).await
    }
    pub async fn ast_maintain(&self, max_unreferenced_rows: usize) -> Result<AstCacheMaintenanceStats> {
        self.submit_write(0, move |c| db_ast_maintain_with_force(c, max_unreferenced_rows, DEFAULT_MAX_UNREFERENCED_AST_BYTES, false)).await
    }
    pub async fn save_worktree_overlay(&self, worktree_id: impl Into<String>, base_commit: Option<String>, entries: Vec<OverlayFileEntry>) -> Result<()> {
        let w = worktree_id.into();
        let est = w.len() + base_commit.as_deref().map_or(0, str::len) + entries.iter().map(|e| e.rel_path.len() + e.blake3_hash.len() + e.grammar_id.len() + 32).sum::<usize>();
        self.submit_tx(est, move |tx| db_overlay_save(tx, &w, base_commit.as_deref(), &entries)).await
    }
    pub async fn load_worktree_overlay(&self, worktree_id: impl Into<String>) -> Result<Option<WorktreeOverlayRecord>> {
        let w = worktree_id.into();
        self.with_reader(move |c| db_overlay_load(c, &w)).await
    }
    pub async fn spill_put(&self, source: impl Into<String>, redacted_content: impl Into<String>) -> Result<SpillMetadata> {
        let (source, content) = (source.into(), redacted_content.into());
        let (hash, len) = (blake3_hex(content.as_bytes()), content.len());
        self.spill_put_prechunked(source, hash, len, chunk_text(&content, SPILL_CHUNK_TARGET_BYTES).into()).await
    }
    pub async fn spill_put_prechunked(&self, source: impl Into<String>, content_hash: impl Into<String>, total_bytes: usize, chunks: Arc<[String]>) -> Result<SpillMetadata> {
        let (source, content_hash) = (source.into(), content_hash.into());
        let (est, deadline) = (source.len() + content_hash.len() + total_bytes, Instant::now() + Duration::from_millis(DEFAULT_BUSY_TIMEOUT_MS));
        loop {
            let (s, h, c) = (source.clone(), content_hash.clone(), Arc::clone(&chunks));
            match self.submit_tx(est, move |tx| db_spill_put_prechunked(tx, &s, &h, total_bytes, &c)).await {
                Ok(meta) => return Ok(meta),
                Err(e) if is_anyhow_sqlite_busy(&e) && Instant::now() < deadline => tokio::time::sleep(Duration::from_millis(WRITER_RETRY_BACKOFF_MS)).await,
                Err(e) => return Err(e),
            }
        }
    }
    pub async fn spill_query(&self, spill_id: impl Into<String>, query: Option<String>, offset: usize, limit: usize) -> Result<SpillPage> {
        let s = spill_id.into();
        self.with_reader(move |c| db_spill_query(c, &s, query.as_deref(), offset, limit)).await
    }
    pub async fn save_semantic_index(&self, snapshot: SemanticIndexSnapshot) -> Result<()> {
        self.save_semantic_index_shared(Arc::new(snapshot)).await
    }
    pub async fn save_semantic_index_shared(&self, snapshot: Arc<SemanticIndexSnapshot>) -> Result<()> {
        let snap = Arc::clone(&snapshot);
        let (csr_blob, edge_count, export_count) = tokio::task::spawn_blocking(move || {
            let csr = CsrSemanticGraph::from_snapshots([snap.as_ref()]);
            (csr.encode(), csr.edges.len(), csr.exports.len())
        }).await.map_err(|e| anyhow::anyhow!("CSR encode task failed: {e}"))?;
        let (w, l, cfg, ts) = (snapshot.worktree_id.clone(), snapshot.lang.clone(), snapshot.config_hash.clone(), snapshot.tree_stamp.clone());
        self.submit_write(csr_blob.len() + 256, move |conn| {
            with_immediate_tx(conn, |tx| db_semantic_save_blob(tx, &w, &l, &cfg, &ts, edge_count, export_count, &csr_blob))?;
            if csr_blob.len() > 4 * 1024 * 1024 { let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);"); }
            Ok(())
        }).await
    }
    pub async fn apply_semantic_delta(&self, delta: SemanticDeltaUpdate) -> Result<Option<Vec<ExportedSymbolSig>>> {
        let est = delta.edges.len() * 128 + delta.exports.len() * 128 + 256;
        self.submit_tx(est, move |tx| db_semantic_apply_delta(tx, &delta)).await
    }
    pub async fn semantic_snapshot_header(&self, worktree_id: impl Into<String>, lang: impl Into<String>) -> Result<Option<(String, String, usize)>> {
        let (w, l) = (worktree_id.into(), lang.into());
        self.with_reader(move |c| db_semantic_header(c, &w, &l)).await
    }
    pub async fn query_semantic_impact_subgraph(
        &self, worktree_id: impl Into<String>, lang: impl Into<String>,
        symbols: Vec<String>, paths: Vec<String>, extra_export_files: Vec<String>,
    ) -> Result<Option<SemanticIndexSnapshot>> {
        let (w, l) = (worktree_id.into(), lang.into());
        self.with_reader(move |c| db_semantic_impact_subgraph(c, &w, &l, &symbols, &paths, &extra_export_files)).await
    }
    pub async fn load_semantic_index(&self, worktree_id: impl Into<String>, lang: impl Into<String>, config_hash: impl Into<String>, tree_stamp: impl Into<String>) -> Result<Option<SemanticIndexSnapshot>> {
        let (w, l, c, t) = (worktree_id.into(), lang.into(), config_hash.into(), tree_stamp.into());
        self.with_reader(move |conn| db_semantic_load(conn, &w, &l, &c, &t)).await
    }
    pub async fn load_latest_semantic_exports(&self, worktree_id: impl Into<String>, lang: impl Into<String>) -> Result<Vec<ExportedSymbolSig>> {
        let (w, l) = (worktree_id.into(), lang.into());
        self.with_reader(move |c| db_semantic_load_latest_exports(c, &w, &l)).await
    }
    pub async fn record_pending_failure(&self, worktree_id: impl Into<String>, symbol: impl Into<String>, file_path: impl Into<String>, error_sig: impl Into<String>) -> Result<()> {
        let (w, s, f, e) = (worktree_id.into(), symbol.into(), file_path.into(), error_sig.into());
        self.submit_tx(w.len() + s.len() + f.len() + e.len(), move |tx| db_pending_failure_record(tx, &w, &s, &f, &e)).await
    }
    pub async fn resolve_pending_failures(&self, worktree_id: impl Into<String>, fix_files: Vec<String>, verified_targets: Vec<String>) -> Result<Vec<HistoricalFixHint>> {
        let w = worktree_id.into();
        let est = w.len() + fix_files.iter().map(String::len).sum::<usize>() + verified_targets.iter().map(String::len).sum::<usize>();
        self.submit_tx(est, move |tx| db_pending_failure_resolve(tx, &w, &fix_files, &verified_targets)).await
    }
    pub async fn query_fix_clues(&self, worktree_id: Option<String>, symbols: Vec<String>, files: Vec<String>, error_hint: Option<String>, limit: usize) -> Result<Vec<HistoricalFixHint>> {
        self.with_reader(move |c| db_fix_clues_query(c, worktree_id.as_deref(), &symbols, &files, error_hint.as_deref(), limit)).await
    }
    #[allow(clippy::too_many_arguments)]
    pub async fn record_telemetry(&self, worktree_id: impl Into<String>, tool: impl Into<String>, saved: u64, raw: u64, folded: u64, redactions: u64, detail: impl Into<String>) -> Result<()> {
        let (w, t, d) = (worktree_id.into(), tool.into(), detail.into());
        self.submit_tx(w.len() + t.len() + d.len() + 48, move |tx| db_telemetry_record(tx, &w, &t, saved, raw, folded, redactions, &d)).await
    }
    #[allow(clippy::too_many_arguments)]
    pub fn record_telemetry_nowait(&self, worktree_id: impl Into<String>, tool: impl Into<String>, saved: u64, raw: u64, folded: u64, redactions: u64, detail: impl Into<String>) {
        let (w, t, d) = (worktree_id.into(), tool.into(), detail.into());
        let est = (w.len() + t.len() + d.len() + 48).min(self.write_byte_capacity);
        let permit = (est > 0).then(|| Arc::clone(&self.write_byte_budget).try_acquire_many_owned(est as u32).ok()).flatten();
        if est > 0 && permit.is_none() { return; }
        let _ = self.tx.try_send(WriteJob {
            _permit: permit,
            run: Box::new(move |c| { let _ = db_telemetry_record(c, &w, &t, saved, raw, folded, redactions, &d); true }),
        });
    }
    pub async fn load_telemetry_events(&self, worktree_id: Option<String>, limit: usize) -> Result<Vec<TelemetryEvent>> {
        self.with_reader(move |c| db_telemetry_load(c, worktree_id.as_deref(), limit)).await
    }
    pub async fn save_log_watermark(&self, watermark: LogWatermark) -> Result<()> {
        let est = watermark.source_path.len() + watermark.state_json.len() + 32;
        self.submit_tx(est, move |tx| db_log_watermark_save(tx, &watermark)).await
    }
    pub async fn load_log_watermark(&self, source_path: impl Into<String>) -> Result<Option<LogWatermark>> {
        let s = source_path.into();
        self.with_reader(move |c| db_log_watermark_load(c, &s)).await
    }
    pub async fn shutdown(&self) {
        let readers = Arc::clone(&self.readers);
        let _ = tokio::task::spawn_blocking(move || readers.close_all()).await;
        let (tx, rx) = oneshot::channel::<()>();
        if self.tx.send(WriteJob { _permit: None, run: Box::new(move |c| { let _ = c.execute_batch("PRAGMA wal_checkpoint(PASSIVE);"); let _ = tx.send(()); false }) }).await.is_ok() {
            let _ = rx.await;
        }
    }
}

fn open_readonly_connection(db_path: &Path) -> Result<Connection> {
    let conn = Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)
        .with_context(|| format!("failed to open read-only SQLite {}", db_path.display()))?;
    conn.execute_batch("PRAGMA query_only = ON; PRAGMA busy_timeout = 2000; PRAGMA mmap_size = 33554432;")?;
    Ok(conn)
}

pub fn query_spill_readonly(db_path: &Path, spill_id: &str, query: Option<&str>, offset: usize, limit: usize) -> Result<SpillPage> {
    db_spill_query(&open_readonly_connection(db_path)?, spill_id, query, offset, limit)
}

fn now_unix_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

fn is_rusqlite_busy(err: &rusqlite::Error) -> bool {
    matches!(err, rusqlite::Error::SqliteFailure(e, _) if matches!(e.code, rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked))
}

fn is_anyhow_sqlite_busy(err: &anyhow::Error) -> bool {
    err.downcast_ref::<rusqlite::Error>().is_some_and(is_rusqlite_busy)
}

fn with_immediate_tx<T>(conn: &mut Connection, mut f: impl FnMut(&rusqlite::Transaction<'_>) -> Result<T>) -> Result<T> {
    let (deadline, mut backoff_ms) = (Instant::now() + Duration::from_millis(IMMEDIATE_TX_MAX_WAIT_MS), 5u64);
    loop {
        let retry = match conn.transaction_with_behavior(TransactionBehavior::Immediate) {
            Ok(tx) => match f(&tx) {
                Ok(val) => match tx.commit() {
                    Ok(()) => return Ok(val),
                    Err(e) if is_rusqlite_busy(&e) && Instant::now() < deadline => true,
                    Err(e) => return Err(e.into()),
                },
                Err(err) if is_anyhow_sqlite_busy(&err) && Instant::now() < deadline => { drop(tx); true }
                Err(err) => return Err(err),
            },
            Err(e) if is_rusqlite_busy(&e) && Instant::now() < deadline => true,
            Err(e) => return Err(e.into()),
        };
        if retry {
            thread::sleep(Duration::from_millis(backoff_ms));
            backoff_ms = (backoff_ms * 2).min(160);
        }
    }
}

fn open_and_init_connection(target: &DbTarget) -> Result<Connection> {
    let mut conn = match target {
        DbTarget::File(path) => Connection::open(path).with_context(|| format!("failed to open SQLite database {}", path.display()))?,
        DbTarget::SharedMemory(uri) => Connection::open_with_flags(
            uri, OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE | OpenFlags::SQLITE_OPEN_URI | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        ).with_context(|| format!("failed to open shared-memory SQLite {uri}"))?,
    };
    conn.busy_timeout(Duration::from_millis(OPEN_BUSY_TIMEOUT_MS)).context("failed to set open busy_timeout")?;
    let init_sql = "PRAGMA journal_mode=WAL; PRAGMA journal_size_limit=67108864; PRAGMA synchronous=NORMAL;
         PRAGMA mmap_size=33554432; PRAGMA foreign_keys=ON;
         CREATE TABLE IF NOT EXISTS kv_store (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS ast_blobs (blake3_hash TEXT NOT NULL, grammar_id TEXT NOT NULL, payload BLOB NOT NULL, updated_at INTEGER NOT NULL, PRIMARY KEY (blake3_hash, grammar_id));
         CREATE INDEX IF NOT EXISTS idx_ast_blobs_updated_at ON ast_blobs(updated_at DESC);
         CREATE TABLE IF NOT EXISTS branch_snapshots (worktree_id TEXT PRIMARY KEY, base_commit TEXT, snapshot_json TEXT NOT NULL, updated_at INTEGER NOT NULL, worktree_root TEXT);
         CREATE TABLE IF NOT EXISTS spills (spill_id TEXT PRIMARY KEY, source TEXT NOT NULL, total_bytes INTEGER NOT NULL, total_chunks INTEGER NOT NULL, created_at INTEGER NOT NULL, content_hash TEXT);
         CREATE INDEX IF NOT EXISTS idx_spills_content_hash ON spills(content_hash);
         CREATE TABLE IF NOT EXISTS spill_chunks (spill_id TEXT NOT NULL, chunk_index INTEGER NOT NULL, content TEXT NOT NULL, PRIMARY KEY (spill_id, chunk_index), FOREIGN KEY (spill_id) REFERENCES spills(spill_id) ON DELETE CASCADE);
         CREATE TABLE IF NOT EXISTS semantic_csr_snapshots (worktree_id TEXT NOT NULL, lang TEXT NOT NULL, config_hash TEXT NOT NULL, tree_stamp TEXT NOT NULL, edge_count INTEGER NOT NULL DEFAULT 0, export_count INTEGER NOT NULL DEFAULT 0, csr_blob BLOB NOT NULL, updated_at INTEGER NOT NULL, PRIMARY KEY (worktree_id, lang));
         CREATE TABLE IF NOT EXISTS pending_test_failures (worktree_id TEXT NOT NULL, symbol TEXT NOT NULL, file_path TEXT NOT NULL, error_sig TEXT NOT NULL, failed_at INTEGER NOT NULL, PRIMARY KEY (worktree_id, symbol));
         CREATE TABLE IF NOT EXISTS historical_fix_clues (id INTEGER PRIMARY KEY AUTOINCREMENT, worktree_id TEXT NOT NULL, symbol TEXT NOT NULL, file_path TEXT NOT NULL, error_sig TEXT NOT NULL, hint TEXT NOT NULL, match_basis TEXT NOT NULL, created_at INTEGER NOT NULL);
         CREATE INDEX IF NOT EXISTS idx_fix_clues_sym ON historical_fix_clues(symbol, file_path, created_at DESC);
         CREATE TABLE IF NOT EXISTS telemetry_events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts_ms INTEGER NOT NULL, worktree_id TEXT NOT NULL, tool TEXT NOT NULL, saved_read_bytes INTEGER NOT NULL DEFAULT 0, raw_bytes INTEGER NOT NULL DEFAULT 0, folded_bytes INTEGER NOT NULL DEFAULT 0, redaction_count INTEGER NOT NULL DEFAULT 0, detail TEXT NOT NULL DEFAULT '');
         CREATE INDEX IF NOT EXISTS idx_telemetry_events_wt_ts ON telemetry_events(worktree_id, ts_ms DESC);
         CREATE TABLE IF NOT EXISTS log_watermarks (source_path TEXT PRIMARY KEY, byte_offset INTEGER NOT NULL, file_size INTEGER NOT NULL, mtime_ms INTEGER NOT NULL, state_json TEXT NOT NULL, updated_at INTEGER NOT NULL);";
    let (deadline, mut backoff_ms) = (Instant::now() + Duration::from_millis(OPEN_INIT_MAX_WAIT_MS), 20u64);
    loop {
        match conn.execute_batch(init_sql) {
            Ok(()) => break,
            Err(e) if is_rusqlite_busy(&e) && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(backoff_ms));
                backoff_ms = (backoff_ms * 2).min(200);
            }
            Err(e) if is_rusqlite_busy(&e) => {
                return Err(anyhow::Error::from(e)).with_context(|| format!(
                    "failed to initialize Olem SQLite WAL schema at {}: another olem process holds the database lock (run `olem status --diagnose`)",
                    target.display_name()
                ));
            }
            Err(e) => return Err(anyhow::Error::from(e)).context("failed to initialize Olem SQLite WAL schema"),
        }
    }
    migrate_schema_if_needed(&mut conn)?;
    if maintenance_value(&conn, RETENTION_MAINTENANCE_KEY)?.is_none() {
        let _ = db_maintain_retention(&mut conn, &RetentionPolicy::default(), false);
    }
    conn.busy_timeout(Duration::from_millis(WRITER_STEP_BUSY_TIMEOUT_MS)).context("failed to set writer step busy_timeout")?;
    Ok(conn)
}

fn table_has_column(conn: &Connection, table: &str, column: &str) -> Result<bool> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    Ok(stmt.query_map([], |r| r.get::<_, String>(1))?.filter_map(Result::ok).any(|c| c == column))
}

fn migrate_schema_if_needed(conn: &mut Connection) -> Result<()> {
    let current_ver: i32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if current_ver >= CURRENT_SCHEMA_VERSION && table_has_column(conn, "spills", "content_hash")? {
        return Ok(());
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let user_ver: i32 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if !table_has_column(&tx, "spills", "content_hash")? {
        tx.execute_batch("ALTER TABLE spills ADD COLUMN content_hash TEXT;")?;
    }
    if user_ver < CURRENT_SCHEMA_VERSION {
        tx.execute_batch(
            "DROP TRIGGER IF EXISTS trg_spill_chunks_ai; DROP TRIGGER IF EXISTS trg_spill_chunks_au; DROP TRIGGER IF EXISTS trg_spill_chunks_ad;
             DROP TABLE IF EXISTS spill_fts_porter; DROP TABLE IF EXISTS spill_fts_trigram;
             DROP TABLE IF EXISTS semantic_edges; DROP TABLE IF EXISTS semantic_exports;
             DROP TABLE IF EXISTS semantic_file_stamps; DROP TABLE IF EXISTS semantic_snapshots; DROP TABLE IF EXISTS dev_graph_hints;
             CREATE VIRTUAL TABLE spill_fts_trigram USING fts5(content, content='spill_chunks', content_rowid='rowid', tokenize='trigram');
             CREATE TRIGGER trg_spill_chunks_ai AFTER INSERT ON spill_chunks BEGIN INSERT INTO spill_fts_trigram(rowid, content) VALUES (new.rowid, new.content); END;
             CREATE TRIGGER trg_spill_chunks_ad AFTER DELETE ON spill_chunks BEGIN INSERT INTO spill_fts_trigram(spill_fts_trigram, rowid, content) VALUES ('delete', old.rowid, old.content); END;
             INSERT INTO spill_fts_trigram(spill_fts_trigram) VALUES ('rebuild');",
        ).context("failed to migrate SQLite schema to v5 CSR + trigram FTS")?;
        tx.pragma_update(None, "user_version", CURRENT_SCHEMA_VERSION)?;
    }
    tx.commit()?;
    Ok(())
}

fn maintenance_value(conn: &Connection, key: &str) -> Result<Option<String>> {
    let now = now_unix_ms();
    Ok(conn.query_row(
        "SELECT value FROM kv_store WHERE key = ?1 AND updated_at > ?2 AND updated_at <= ?3",
        params![key, now.saturating_sub(MAINTENANCE_INTERVAL_MS), now], |r| r.get(0),
    ).optional()?)
}

fn db_maintain_retention(conn: &mut Connection, policy: &RetentionPolicy, vacuum: bool) -> Result<StoreRetentionStats> {
    let now = now_unix_ms();
    let mut stats = StoreRetentionStats { schema_version: conn.query_row("PRAGMA user_version", [], |r| r.get(0))?, ..Default::default() };
    let (spill_cut, tel_cut, op_cut) = (now.saturating_sub(policy.max_spill_age_ms), now.saturating_sub(policy.max_telemetry_age_ms), now.saturating_sub(policy.max_op_receipt_age_ms));
    with_immediate_tx(conn, |tx| {
        stats.spills_deleted += tx.execute("DELETE FROM spills WHERE created_at < ?1", params![spill_cut])?;
        stats.spills_deleted += tx.execute("DELETE FROM spills WHERE spill_id NOT IN (SELECT spill_id FROM spills ORDER BY created_at DESC LIMIT ?1)", params![policy.max_spills as i64])?;
        while tx.query_row("SELECT COALESCE(SUM(total_bytes), 0) FROM spills", [], |r| r.get::<_, i64>(0)).unwrap_or(0) as u64 > policy.max_spill_total_bytes {
            let del = tx.execute("DELETE FROM spills WHERE spill_id IN (SELECT spill_id FROM spills ORDER BY created_at ASC LIMIT 8)", [])?;
            if del == 0 { break; }
            stats.spills_deleted += del;
        }
        stats.telemetry_deleted += tx.execute("DELETE FROM telemetry_events WHERE ts_ms < ?1", params![tel_cut])?;
        stats.telemetry_deleted += tx.execute("DELETE FROM telemetry_events WHERE id NOT IN (SELECT id FROM telemetry_events ORDER BY ts_ms DESC, id DESC LIMIT ?1)", params![policy.max_telemetry_rows as i64])?;
        stats.op_receipts_deleted += tx.execute("DELETE FROM kv_store WHERE key GLOB 'op:*' AND updated_at < ?1", params![op_cut])?;
        stats.op_receipts_deleted += tx.execute("DELETE FROM kv_store WHERE key GLOB 'op:*' AND key NOT IN (SELECT key FROM kv_store WHERE key GLOB 'op:*' ORDER BY updated_at DESC, key DESC LIMIT ?1)", params![policy.max_op_receipts as i64])?;
        tx.execute("DELETE FROM kv_store AS fp WHERE key GLOB 'op_fp:*' AND NOT EXISTS (SELECT 1 FROM kv_store AS r WHERE r.key = 'op:' || fp.value)", [])?;
        stats.fix_clues_deleted += tx.execute("DELETE FROM historical_fix_clues WHERE id NOT IN (SELECT id FROM historical_fix_clues ORDER BY created_at DESC, id DESC LIMIT ?1)", params![policy.max_fix_clues as i64])?;
        let _ = tx.execute("DELETE FROM pending_test_failures WHERE failed_at < ?1", params![spill_cut]);
        Ok(())
    })?;
    let pruned = prune_vanished_worktrees(conn, now).unwrap_or(0);
    if let Ok(ast) = db_ast_maintain_with_force(conn, policy.max_unreferenced_ast_rows, policy.max_unreferenced_ast_bytes, vacuum || pruned > 0) {
        stats.ast_blobs_evicted = ast.evicted_rows;
    }
    let _ = with_immediate_tx(conn, |tx| db_kv_put(tx, RETENTION_MAINTENANCE_KEY, "1"));
    let _ = conn.execute_batch(if vacuum { "PRAGMA wal_checkpoint(TRUNCATE); VACUUM;" } else { "PRAGMA wal_checkpoint(PASSIVE);" });
    Ok(stats)
}

fn db_kv_put(conn: &Connection, key: &str, value: &str) -> Result<()> {
    conn.execute("INSERT INTO kv_store(key, value, updated_at) VALUES (?1, ?2, ?3) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at", params![key, value, now_unix_ms()])?;
    Ok(())
}

fn db_kv_mutate_immediate(conn: &mut Connection, key: &str, mutate: KvMutateFn) -> Result<KvMutateStep> {
    let tx = match conn.transaction_with_behavior(TransactionBehavior::Immediate) {
        Ok(tx) => tx,
        Err(e) if is_rusqlite_busy(&e) => return Ok(KvMutateStep::Busy(mutate)),
        Err(e) => return Err(e.into()),
    };
    let current = tx.query_row("SELECT value FROM kv_store WHERE key = ?1", params![key], |r| r.get(0)).optional()?;
    let Some((new_value, extra_kv)) = mutate(current)? else { return Ok(KvMutateStep::Done(None)); };
    let now = now_unix_ms();
    {
        let mut stmt = tx.prepare("INSERT INTO kv_store(key, value, updated_at) VALUES (?1, ?2, ?3) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at")?;
        stmt.execute(params![key, &new_value, now])?;
        for (ek, ev) in &extra_kv { stmt.execute(params![ek, ev, now])?; }
    }
    tx.commit()?;
    Ok(KvMutateStep::Done(Some(new_value)))
}

fn db_kv_get(conn: &Connection, key: &str) -> Result<Option<String>> {
    Ok(conn.query_row("SELECT value FROM kv_store WHERE key = ?1", params![key], |r| r.get(0)).optional()?)
}

fn ast_batch_in_sql<'a>(cols: &str, chunk: &'a [(String, String)]) -> (String, Vec<&'a dyn rusqlite::ToSql>) {
    let mut sql = format!("SELECT {cols} FROM ast_blobs WHERE (blake3_hash, grammar_id) IN (VALUES ");
    let mut values: Vec<&'a dyn rusqlite::ToSql> = Vec::with_capacity(chunk.len() * 2);
    for (idx, (h, g)) in chunk.iter().enumerate() {
        if idx > 0 { sql.push(','); }
        sql.push_str("(?,?)");
        values.push(h); values.push(g);
    }
    sql.push(')');
    (sql, values)
}

fn db_ast_get_batch(conn: &Connection, keys: &[(String, String)]) -> Result<AstBlobMap> {
    let mut out = HashMap::with_capacity(keys.len());
    for chunk in keys.chunks(128) {
        let (sql, vals) = ast_batch_in_sql("blake3_hash, grammar_id, payload", chunk);
        let mut stmt = conn.prepare(&sql)?;
        for r in stmt.query_map(rusqlite::params_from_iter(vals), |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Vec<u8>>(2)?)))? {
            let (h, g, p) = r?; out.insert((h, g), p);
        }
    }
    Ok(out)
}

fn db_ast_exists_batch(conn: &Connection, keys: &[(String, String)]) -> Result<HashSet<(String, String)>> {
    let mut out = HashSet::with_capacity(keys.len());
    for chunk in keys.chunks(128) {
        let (sql, vals) = ast_batch_in_sql("blake3_hash, grammar_id", chunk);
        let mut stmt = conn.prepare(&sql)?;
        for r in stmt.query_map(rusqlite::params_from_iter(vals), |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
            out.insert(r?);
        }
    }
    Ok(out)
}

fn db_ast_put_batch(conn: &Connection, items: &[(String, String, Vec<u8>)]) -> Result<()> {
    let now = now_unix_ms();
    let mut stmt = conn.prepare("INSERT INTO ast_blobs(blake3_hash, grammar_id, payload, updated_at) VALUES (?1, ?2, ?3, ?4) ON CONFLICT(blake3_hash, grammar_id) DO UPDATE SET payload = excluded.payload, updated_at = excluded.updated_at")?;
    for (h, g, p) in items { stmt.execute(params![h, g, p, now])?; }
    Ok(())
}

fn db_ast_maintain_with_force(conn: &mut Connection, max_rows: usize, max_bytes: u64, force: bool) -> Result<AstCacheMaintenanceStats> {
    with_immediate_tx(conn, |tx| {
        if !force
            && let Some(raw) = maintenance_value(tx, AST_MAINTENANCE_KEY)?
            && let Ok((cr, cb, mut st)) = serde_json::from_str::<(usize, u64, AstCacheMaintenanceStats)>(&raw)
            && cr == max_rows && cb == max_bytes
        {
            let (rows, bytes): (i64, i64) = tx.query_row("SELECT COUNT(*), COALESCE(SUM(LENGTH(payload)), 0) FROM ast_blobs", [], |r| Ok((r.get(0)?, r.get(1)?)))?;
            st.total_rows = rows.max(0) as usize; st.total_bytes = bytes.max(0) as usize; st.evicted_rows = 0;
            return Ok(st);
        }
        let stats = db_ast_maintain_uncached(tx, max_rows, max_bytes)?;
        db_kv_put(tx, AST_MAINTENANCE_KEY, &serde_json::to_string(&(max_rows, max_bytes, &stats))?)?;
        Ok(stats)
    })
}

fn db_ast_maintain_uncached(conn: &Connection, max_rows: usize, max_bytes: u64) -> Result<AstCacheMaintenanceStats> {
    let mut live = HashSet::new();
    {
        let mut stmt = conn.prepare("SELECT snapshot_json FROM branch_snapshots")?;
        for json in stmt.query_map([], |r| r.get::<_, String>(0))?.flatten() {
            if let Ok(entries) = serde_json::from_str::<Vec<OverlayFileEntry>>(&json) {
                live.extend(entries.into_iter().filter(|e| !e.is_deleted && !e.blake3_hash.is_empty()).map(|e| (e.blake3_hash, e.grammar_id)));
            }
        }
    }
    let mut to_delete = Vec::new();
    {
        let mut stmt = conn.prepare("SELECT blake3_hash, grammar_id, LENGTH(payload) FROM ast_blobs ORDER BY updated_at DESC, rowid DESC")?;
        let (mut kept_rows, mut kept_bytes, mut over_cap) = (0usize, 0u64, false);
        for r in stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?.max(0) as u64)))? {
            let (h, g, b) = r?;
            let key = (h, g);
            if live.contains(&key) { continue; }
            if !over_cap && kept_rows < max_rows && kept_bytes.saturating_add(b) <= max_bytes {
                kept_rows += 1; kept_bytes = kept_bytes.saturating_add(b);
            } else { over_cap = true; to_delete.push(key); }
        }
    }
    let mut evicted_rows = 0usize;
    if !to_delete.is_empty() {
        let mut del = conn.prepare("DELETE FROM ast_blobs WHERE blake3_hash = ?1 AND grammar_id = ?2")?;
        for (h, g) in &to_delete { evicted_rows += del.execute(params![h, g])?; }
    }
    let (rows, bytes): (i64, i64) = conn.query_row("SELECT COUNT(*), COALESCE(SUM(LENGTH(payload)), 0) FROM ast_blobs", [], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(AstCacheMaintenanceStats { total_rows: rows.max(0) as usize, total_bytes: bytes.max(0) as usize, evicted_rows })
}

fn prune_vanished_worktrees(conn: &mut Connection, now_ms: i64) -> Result<usize> {
    let cutoff = now_ms.saturating_sub(VANISHED_WORKTREE_GRACE_MS);
    let mut vanished = Vec::new();
    {
        let mut stmt = conn.prepare("SELECT b.worktree_id, COALESCE(NULLIF(b.worktree_root, ''), kv.value) FROM branch_snapshots AS b LEFT JOIN kv_store AS kv ON kv.key = ?1 || b.worktree_id WHERE b.updated_at < ?2")?;
        for r in stmt.query_map(params![WORKTREE_ROOT_KV_PREFIX, cutoff], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)))? {
            let (wt, root_opt) = r?;
            if root_opt.as_deref().is_some_and(|s| { let p = Path::new(s.trim()); !s.trim().is_empty() && p.is_absolute() && matches!(p.try_exists(), Ok(false)) }) {
                vanished.push(wt);
            }
        }
    }
    if vanished.is_empty() { return Ok(0); }
    with_immediate_tx(conn, |tx| {
        for wt in &vanished {
            tx.execute("DELETE FROM branch_snapshots WHERE worktree_id = ?1", params![wt])?;
            tx.execute("DELETE FROM semantic_csr_snapshots WHERE worktree_id = ?1", params![wt])?;
            tx.execute("DELETE FROM kv_store WHERE key = ?1", params![format!("{WORKTREE_ROOT_KV_PREFIX}{wt}")])?;
        }
        Ok(())
    })?;
    Ok(vanished.len())
}

fn db_overlay_save(conn: &Connection, worktree_id: &str, base_commit: Option<&str>, entries: &[OverlayFileEntry]) -> Result<()> {
    conn.execute("INSERT INTO branch_snapshots(worktree_id, base_commit, snapshot_json, updated_at) VALUES (?1, ?2, ?3, ?4) ON CONFLICT(worktree_id) DO UPDATE SET base_commit = excluded.base_commit, snapshot_json = excluded.snapshot_json, updated_at = excluded.updated_at",
        params![worktree_id, base_commit, serde_json::to_string(entries)?, now_unix_ms()])?;
    Ok(())
}

fn db_overlay_load(conn: &Connection, worktree_id: &str) -> Result<Option<WorktreeOverlayRecord>> {
    let Some((base_commit, json)): Option<(Option<String>, String)> = conn.query_row(
        "SELECT base_commit, snapshot_json FROM branch_snapshots WHERE worktree_id = ?1", params![worktree_id], |r| Ok((r.get(0)?, r.get(1)?)),
    ).optional()? else { return Ok(None); };
    Ok(Some(WorktreeOverlayRecord { worktree_id: worktree_id.into(), base_commit, entries: serde_json::from_str(&json)? }))
}

fn is_diagnostic_boundary(line: &str) -> bool {
    let t = line.trim_start();
    ["error[", "error:", "warning[", "FAIL ", "FAILED ", "---- ", "Traceback (most recent call last):", "=== "]
        .iter().any(|p| t.starts_with(p)) || t.contains("panicked at")
}

fn chunk_text(text: &str, target_bytes: usize) -> Vec<String> {
    if text.is_empty() { return vec![String::new()]; }
    let (half, soft) = ((target_bytes / 2).max(1), (target_bytes * 3 / 4).max(1));
    let (mut chunks, mut cur) = (Vec::new(), String::new());
    for line in text.split_inclusive('\n') {
        if !cur.is_empty() && ((cur.len() >= half && is_diagnostic_boundary(line)) || (cur.len() >= soft && line.trim().is_empty()) || cur.len() + line.len() > target_bytes) {
            chunks.push(std::mem::take(&mut cur));
        }
        if line.len() > target_bytes * 2 {
            let mut start = 0;
            while start < line.len() {
                let mut end = (start + target_bytes).min(line.len());
                while end < line.len() && !line.is_char_boundary(end) { end -= 1; }
                if end == start { end = line.len(); }
                chunks.push(line[start..end].into());
                start = end;
            }
        } else { cur.push_str(line); }
    }
    if !cur.is_empty() { chunks.push(cur); }
    chunks
}

pub fn chunk_spill_text(content: &str) -> Vec<String> { chunk_text(content, SPILL_CHUNK_TARGET_BYTES) }

/// BM25 (k1 = 1.2, b = 0.75) over substring term frequencies.
pub fn score_spill_chunks(chunks: &[&str], query: &str) -> Vec<(usize, f64)> {
    const K1: f64 = 1.2;
    const B: f64 = 0.75;
    let mut terms = Vec::new();
    for t in query.split(|c: char| !c.is_alphanumeric() && c != '_').map(str::to_ascii_lowercase) {
        if t.len() >= 2 && !terms.contains(&t) { terms.push(t); }
    }
    if terms.is_empty() || chunks.is_empty() { return Vec::new(); }
    let lowered: Vec<String> = chunks.iter().map(|c| c.to_ascii_lowercase()).collect();
    let n = chunks.len() as f64;
    let avg_len = (lowered.iter().map(String::len).sum::<usize>() as f64 / n).max(1.0);
    let mut scores = vec![0.0f64; chunks.len()];
    for term in &terms {
        let tfs: Vec<usize> = lowered.iter().map(|c| c.matches(term.as_str()).count()).collect();
        let df = tfs.iter().filter(|&&tf| tf > 0).count() as f64;
        if df == 0.0 { continue; }
        let idf = (1.0 + (n - df + 0.5) / (df + 0.5)).ln();
        for (i, &tf) in tfs.iter().enumerate().filter(|(_, tf)| **tf > 0) {
            let tf = tf as f64;
            scores[i] += idf * (tf * (K1 + 1.0)) / (tf + K1 * (1.0 - B + B * lowered[i].len() as f64 / avg_len));
        }
    }
    let mut ranked: Vec<(usize, f64)> = scores.into_iter().enumerate().filter(|(_, s)| *s > 0.0).collect();
    ranked.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal).then_with(|| a.0.cmp(&b.0)));
    ranked
}

fn db_spill_put_prechunked(conn: &Connection, source: &str, content_hash: &str, total_bytes: usize, chunks: &[String]) -> Result<SpillMetadata> {
    let now = now_unix_ms();
    if let Some((spill_id, tb, tc)) = conn.query_row(
        "SELECT spill_id, total_bytes, total_chunks FROM spills WHERE content_hash = ?1 AND source = ?2 ORDER BY created_at DESC LIMIT 1",
        params![content_hash, source], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?)),
    ).optional()? {
        conn.execute("UPDATE spills SET created_at = ?1 WHERE spill_id = ?2", params![now, &spill_id])?;
        return Ok(SpillMetadata { spill_id, total_bytes: tb as usize, total_chunks: tc as usize });
    }
    let (spill_id, total_chunks) = (olem_proto::next_unique_id("spill"), chunks.len());
    conn.execute("INSERT INTO spills(spill_id, source, total_bytes, total_chunks, created_at, content_hash) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![&spill_id, source, total_bytes as i64, total_chunks as i64, now, content_hash])?;
    let mut stmt = conn.prepare("INSERT INTO spill_chunks(spill_id, chunk_index, content) VALUES (?1, ?2, ?3)")?;
    for (idx, chunk) in chunks.iter().enumerate() { stmt.execute(params![&spill_id, idx as i64, chunk])?; }
    Ok(SpillMetadata { spill_id, total_bytes, total_chunks })
}

fn build_trigram_fts_query(raw: &str) -> Option<String> {
    let terms: Vec<String> = raw.split_whitespace().map(|s| s.trim_matches('"')).filter(|s| s.chars().count() >= 3)
        .map(|s| format!("\"{}\"", s.replace('"', ""))).collect();
    (!terms.is_empty()).then(|| terms.join(" OR "))
}

fn db_spill_query(conn: &Connection, spill_id: &str, query: Option<&str>, offset: usize, limit: usize) -> Result<SpillPage> {
    let limit = limit.clamp(1, 50);
    let total_chunks = conn.query_row("SELECT total_chunks FROM spills WHERE spill_id = ?1", params![spill_id], |r| r.get::<_, i64>(0))
        .optional()?.ok_or_else(|| anyhow::anyhow!("unknown spill_id: {spill_id}"))? as usize;
    let page = |chunks| SpillPage { spill_id: spill_id.into(), total_chunks, offset, chunks };
    let Some(q) = query.map(str::trim).filter(|q| !q.is_empty()) else {
        let mut stmt = conn.prepare("SELECT chunk_index, content FROM spill_chunks WHERE spill_id = ?1 ORDER BY chunk_index ASC LIMIT ?2 OFFSET ?3")?;
        let chunks = stmt.query_map(params![spill_id, limit as i64, offset as i64], |r| Ok(SpillChunkView { chunk_index: r.get::<_, i64>(0)? as usize, score: 1.0, content: r.get(1)? }))?.collect::<rusqlite::Result<_>>()?;
        return Ok(page(chunks));
    };
    if let Some(trigram_q) = build_trigram_fts_query(q) {
        let bounds = conn.query_row("SELECT MIN(rowid), MAX(rowid) FROM spill_chunks WHERE spill_id = ?1", params![spill_id], |r| Ok((r.get::<_, Option<i64>>(0)?, r.get::<_, Option<i64>>(1)?)))
            .ok().and_then(|(lo, hi)| lo.zip(hi));
        if let Some((lo, hi)) = bounds {
            let mut matched = Vec::new();
            if let Ok(mut stmt) = conn.prepare(
                "SELECT sc.chunk_index, -bm25(spill_fts_trigram) FROM spill_fts_trigram JOIN spill_chunks sc ON sc.rowid = spill_fts_trigram.rowid
                 WHERE sc.spill_id = ?1 AND spill_fts_trigram MATCH ?2 AND spill_fts_trigram.rowid BETWEEN ?3 AND ?4
                 ORDER BY bm25(spill_fts_trigram), sc.chunk_index ASC LIMIT ?5 OFFSET ?6",
            ) && let Ok(rows) = stmt.query_map(params![spill_id, &trigram_q, lo, hi, limit as i64, offset as i64], |r| Ok((r.get::<_, i64>(0)? as usize, r.get::<_, f64>(1)?.max(0.01)))) {
                matched.extend(rows.flatten());
            }
            if !matched.is_empty() {
                let mut sql = String::from("SELECT chunk_index, content FROM spill_chunks WHERE spill_id = ?1 AND chunk_index IN (");
                let mut bind = Vec::with_capacity(matched.len() + 1);
                bind.push(rusqlite::types::Value::Text(spill_id.into()));
                for (i, &(idx, _)) in matched.iter().enumerate() {
                    if i > 0 { sql.push(','); }
                    sql.push('?');
                    bind.push(rusqlite::types::Value::Integer(idx as i64));
                }
                sql.push(')');
                let mut stmt = conn.prepare(&sql)?;
                let mut content_by_idx: HashMap<usize, String> = stmt.query_map(rusqlite::params_from_iter(bind), |r| Ok((r.get::<_, i64>(0)? as usize, r.get::<_, String>(1)?)))?.collect::<rusqlite::Result<_>>()?;
                let chunks = matched.into_iter().filter_map(|(i, score)| content_by_idx.remove(&i).map(|content| SpillChunkView { chunk_index: i, score, content })).collect();
                return Ok(page(chunks));
            }
        }
        return Ok(page(Vec::new()));
    }
    let mut stmt = conn.prepare("SELECT chunk_index, content FROM spill_chunks WHERE spill_id = ?1 AND INSTR(LOWER(content), ?2) > 0 ORDER BY chunk_index ASC LIMIT ?3 OFFSET ?4")?;
    let chunks = stmt.query_map(params![spill_id, q.to_ascii_lowercase(), limit as i64, offset as i64], |r| {
        let idx = r.get::<_, i64>(0)? as usize;
        Ok(SpillChunkView { chunk_index: idx, score: 1.0 / (60.0 + (idx + 1) as f64), content: r.get(1)? })
    })?.collect::<rusqlite::Result<_>>()?;
    Ok(page(chunks))
}

#[allow(clippy::too_many_arguments)]
fn db_semantic_save_blob(conn: &Connection, worktree_id: &str, lang: &str, config_hash: &str, tree_stamp: &str, edge_count: usize, export_count: usize, csr_blob: &[u8]) -> Result<()> {
    conn.execute(
        "INSERT INTO semantic_csr_snapshots(worktree_id, lang, config_hash, tree_stamp, edge_count, export_count, csr_blob, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT(worktree_id, lang) DO UPDATE SET config_hash=excluded.config_hash, tree_stamp=excluded.tree_stamp, edge_count=excluded.edge_count, export_count=excluded.export_count, csr_blob=excluded.csr_blob, updated_at=excluded.updated_at",
        params![worktree_id, lang, config_hash, tree_stamp, edge_count as i64, export_count as i64, csr_blob, now_unix_ms()],
    )?;
    Ok(())
}

fn db_semantic_header(conn: &Connection, worktree_id: &str, lang: &str) -> Result<Option<(String, String, usize)>> {
    Ok(conn.query_row(
        "SELECT config_hash, tree_stamp, edge_count, export_count FROM semantic_csr_snapshots WHERE worktree_id = ?1 AND lang = ?2",
        params![worktree_id, lang], |r| Ok((r.get(0)?, r.get(1)?, (r.get::<_, i64>(2)?.max(0) as usize).saturating_add(r.get::<_, i64>(3)?.max(0) as usize))),
    ).optional()?)
}

fn db_semantic_load(conn: &Connection, worktree_id: &str, lang: &str, config_hash: &str, tree_stamp: &str) -> Result<Option<SemanticIndexSnapshot>> {
    let Some(blob): Option<Vec<u8>> = conn.query_row(
        "SELECT csr_blob FROM semantic_csr_snapshots WHERE worktree_id = ?1 AND lang = ?2 AND config_hash = ?3 AND tree_stamp = ?4",
        params![worktree_id, lang, config_hash, tree_stamp], |r| r.get(0),
    ).optional()? else { return Ok(None); };
    Ok(Some(CsrSemanticGraph::decode(&blob)?.to_snapshot(worktree_id.into(), lang.into(), config_hash.into(), tree_stamp.into())))
}

fn db_semantic_load_latest_exports(conn: &Connection, worktree_id: &str, lang: &str) -> Result<Vec<ExportedSymbolSig>> {
    let Some(blob): Option<Vec<u8>> = conn.query_row(
        "SELECT csr_blob FROM semantic_csr_snapshots WHERE worktree_id = ?1 AND lang = ?2", params![worktree_id, lang], |r| r.get(0),
    ).optional()? else { return Ok(Vec::new()); };
    let csr = CsrSemanticGraph::decode(&blob)?;
    Ok(csr.exports.iter().map(|ex| csr.materialize_export(ex)).collect())
}

fn db_semantic_apply_delta(conn: &Connection, delta: &SemanticDeltaUpdate) -> Result<Option<Vec<ExportedSymbolSig>>> {
    let Some((cfg, prev_tree, blob)): Option<(String, String, Vec<u8>)> = conn.query_row(
        "SELECT config_hash, tree_stamp, csr_blob FROM semantic_csr_snapshots WHERE worktree_id = ?1 AND lang = ?2",
        params![&delta.worktree_id, &delta.lang], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    ).optional()? else { return Ok(None); };
    if cfg != delta.config_hash || prev_tree != delta.prev_tree_stamp { return Ok(None); }
    let prev_csr = CsrSemanticGraph::decode(&blob)?;
    let prev_exports: Vec<ExportedSymbolSig> = prev_csr.exports.iter().map(|ex| prev_csr.materialize_export(ex)).collect();
    let touched: HashSet<String> = delta.dirty_files.iter().chain(&delta.removed_files).map(|f| norm_rel_path(f)).collect();
    let mut edges: Vec<SemanticEdge> = (0..prev_csr.edges.len())
        .filter(|&i| !touched.contains(prev_csr.arena.file_str(prev_csr.edges[i].from_file)))
        .map(|i| prev_csr.materialize_edge(i)).collect();
    edges.extend(delta.edges.iter().cloned());
    let mut exports: Vec<ExportedSymbolSig> = prev_exports.iter().filter(|ex| !touched.contains(&norm_rel_path(&ex.file))).cloned().collect();
    exports.extend(delta.exports.iter().cloned());
    let next_csr = CsrSemanticGraph::from_snapshots([&SemanticIndexSnapshot {
        worktree_id: delta.worktree_id.clone(), lang: delta.lang.clone(), config_hash: delta.config_hash.clone(),
        tree_stamp: delta.tree_stamp.clone(), edges, exports,
    }]);
    let next_blob = next_csr.encode();
    db_semantic_save_blob(conn, &delta.worktree_id, &delta.lang, &delta.config_hash, &delta.tree_stamp, next_csr.edges.len(), next_csr.exports.len(), &next_blob)?;
    Ok(Some(prev_exports))
}

fn db_semantic_impact_subgraph(conn: &Connection, worktree_id: &str, lang: &str, symbols: &[String], paths: &[String], extra_export_files: &[String]) -> Result<Option<SemanticIndexSnapshot>> {
    let Some((config_hash, tree_stamp, blob)): Option<(String, String, Vec<u8>)> = conn.query_row(
        "SELECT config_hash, tree_stamp, csr_blob FROM semantic_csr_snapshots WHERE worktree_id = ?1 AND lang = ?2",
        params![worktree_id, lang], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    ).optional()? else { return Ok(None); };
    let csr = CsrSemanticGraph::decode(&blob)?;
    let target_paths: BTreeSet<String> = paths.iter().map(|p| norm_rel_path(p)).filter(|p| !p.is_empty()).collect();
    let mut seed_tails: BTreeSet<String> = symbols.iter().map(|s| symbol_tail_name(s).into()).filter(|t: &String| !t.is_empty()).collect();
    let mut seed_full: BTreeSet<String> = symbols.iter().map(|s| s.trim().into()).filter(|s: &String| !s.is_empty()).collect();
    let export_files: BTreeSet<String> = target_paths.iter().cloned().chain(extra_export_files.iter().map(|f| norm_rel_path(f)).filter(|f| !f.is_empty())).collect();

    let (mut exports, mut seen_exp) = (Vec::new(), HashSet::new());
    for (idx, ex) in csr.exports.iter().enumerate() {
        let (file, sym) = (csr.arena.file_str(ex.file), csr.arena.sym_str(ex.sym));
        let tail = symbol_tail_name(sym);
        let in_target = target_paths.contains(file);
        if in_target || export_files.contains(file) || seed_tails.contains(tail) {
            if in_target && !tail.is_empty() { seed_tails.insert(tail.into()); }
            if in_target || seed_tails.contains(tail) { seed_full.insert(sym.into()); }
            if seen_exp.insert(idx) { exports.push(csr.materialize_export(ex)); }
        }
    }
    let (mut seen_edges, mut hop1_pairs, mut trait_tails) = (HashSet::new(), BTreeSet::new(), BTreeSet::new());
    for s in &seed_full {
        if let Some((prefix, _)) = s.rsplit_once("::") { let pt = symbol_tail_name(prefix); if !pt.is_empty() { trait_tails.insert(pt.to_string()); } }
        let st = symbol_tail_name(s);
        if !st.is_empty() { trait_tails.insert(st.to_string()); }
    }
    let mut record_hop1 = |eid: u32| {
        seen_edges.insert(eid);
        let e = csr.edges[eid as usize];
        if e.kind() == EdgeKind::ImplementsTrait {
            let tt = symbol_tail_name(csr.arena.sym_str(e.to_sym));
            if !tt.is_empty() { trait_tails.insert(tt.into()); }
        }
        let ftail = symbol_tail_name(csr.arena.sym_str(e.from_sym));
        if !ftail.is_empty() { hop1_pairs.insert((csr.arena.file_str(e.from_file).to_string(), ftail.to_string())); }
    };
    for tf in &target_paths { for &eid in csr.rev_file_edges_by_name(tf) { record_hop1(eid); } }
    for tail in &seed_tails { for &eid in csr.rev_tail_edges_by_name(tail) { record_hop1(eid); } }
    for tt in &trait_tails {
        for &eid in csr.rev_tail_edges_by_name(tt) {
            if csr.edges[eid as usize].kind() == EdgeKind::ImplementsTrait { seen_edges.insert(eid); }
        }
    }
    for (hop1_file, hop1_tail) in &hop1_pairs {
        for &eid in csr.rev_tail_edges_by_name(hop1_tail) {
            let tf = csr.arena.file_str(csr.edges[eid as usize].to_file);
            if tf.is_empty() || tf == hop1_file { seen_edges.insert(eid); }
        }
    }
    let mut edge_ids: Vec<u32> = seen_edges.into_iter().collect();
    edge_ids.sort_unstable();
    Ok(Some(SemanticIndexSnapshot {
        worktree_id: worktree_id.into(), lang: lang.into(), config_hash, tree_stamp,
        edges: edge_ids.into_iter().map(|id| csr.materialize_edge(id as usize)).collect(), exports,
    }))
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars { return s.into(); }
    let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn db_pending_failure_record(conn: &Connection, worktree_id: &str, symbol: &str, file_path: &str, error_sig: &str) -> Result<()> {
    conn.execute("INSERT INTO pending_test_failures(worktree_id, symbol, file_path, error_sig, failed_at) VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT(worktree_id, symbol) DO UPDATE SET file_path=excluded.file_path, error_sig=excluded.error_sig, failed_at=excluded.failed_at",
        params![worktree_id, symbol, file_path, error_sig, now_unix_ms()])?;
    Ok(())
}

fn db_pending_failure_resolve(conn: &Connection, worktree_id: &str, fix_files: &[String], verified_targets: &[String]) -> Result<Vec<HistoricalFixHint>> {
    let pending: Vec<(String, String, String)> = conn.prepare("SELECT symbol, file_path, error_sig FROM pending_test_failures WHERE worktree_id = ?1")?
        .query_map(params![worktree_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<rusqlite::Result<_>>()?;
    if pending.is_empty() { return Ok(Vec::new()); }
    let now = now_unix_ms();
    let files_str = if fix_files.is_empty() { "target file".into() } else { fix_files.iter().take(3).cloned().collect::<Vec<_>>().join(", ") };
    let tests_str = if verified_targets.is_empty() { "verify".into() } else { verified_targets.iter().take(2).cloned().collect::<Vec<_>>().join(", ") };
    let mut created = Vec::with_capacity(pending.len());
    {
        let mut ins = conn.prepare("INSERT INTO historical_fix_clues(worktree_id, symbol, file_path, error_sig, hint, match_basis, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)")?;
        for (symbol, file_path, error_sig) in pending {
            let short_err = truncate_chars(&error_sig, 45);
            let hint = truncate_chars(&format!("{symbol} failed ({short_err}); fixed by updating {files_str} & passing {tests_str}"), 120);
            let match_basis = format!("worktree={}, symbol={symbol}, error_sig={short_err}", &worktree_id[..worktree_id.len().min(8)]);
            ins.execute(params![worktree_id, &symbol, &file_path, &error_sig, &hint, &match_basis, now])?;
            created.push(HistoricalFixHint { symbol, error_sig, hint, match_basis });
        }
    }
    conn.execute("DELETE FROM pending_test_failures WHERE worktree_id = ?1", params![worktree_id])?;
    Ok(created)
}

fn db_fix_clues_query(conn: &Connection, worktree_id: Option<&str>, symbols: &[String], files: &[String], error_hint: Option<&str>, limit: usize) -> Result<Vec<HistoricalFixHint>> {
    let cap = limit.min(2);
    if cap == 0 { return Ok(Vec::new()); }
    let mut stmt = conn.prepare("SELECT worktree_id, symbol, file_path, error_sig, hint, match_basis FROM historical_fix_clues ORDER BY created_at DESC, id DESC LIMIT 200")?;
    let err_needle = error_hint.map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());
    let mut scored = Vec::new();
    for r in stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?, r.get::<_, String>(4)?, r.get::<_, String>(5)?)))? {
        let (wt, sym, fp, err_sig, hint, basis) = r?;
        let sym_hit = symbols.iter().any(|q| { let (ql, sl) = (q.to_ascii_lowercase(), sym.to_ascii_lowercase()); sl == ql || sl.ends_with(&format!("::{ql}")) || ql.ends_with(&format!("::{sl}")) });
        let file_hit = files.iter().any(|f| { let (fn_n, fp_n) = (norm_rel_path(f), norm_rel_path(&fp)); fp_n == fn_n || fp_n.ends_with(&fn_n) });
        let err_hit = err_needle.as_ref().is_some_and(|n| { let el = err_sig.to_ascii_lowercase(); el.contains(n) || n.contains(&el) });
        if !sym_hit && !file_hit && !err_hit { continue; }
        let score = if sym_hit { 10 } else { 0 } + if file_hit { 4 } else { 0 } + if err_hit { 6 } else { 0 } + if worktree_id == Some(wt.as_str()) { 2 } else { 0 };
        scored.push((score, HistoricalFixHint { symbol: sym, error_sig: err_sig, hint: truncate_chars(&hint, 120), match_basis: basis }));
    }
    scored.sort_by_key(|b| std::cmp::Reverse(b.0));
    let (mut seen, mut out) = (HashSet::new(), Vec::new());
    for (_, item) in scored {
        if seen.insert((item.symbol.clone(), item.hint.clone())) { out.push(item); if out.len() >= cap { break; } }
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn db_telemetry_record(conn: &Connection, wt: &str, tool: &str, saved: u64, raw: u64, folded: u64, redactions: u64, detail: &str) -> Result<()> {
    conn.execute("INSERT INTO telemetry_events(ts_ms, worktree_id, tool, saved_read_bytes, raw_bytes, folded_bytes, redaction_count, detail) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![now_unix_ms(), wt, tool, saved as i64, raw as i64, folded as i64, redactions as i64, detail])?;
    Ok(())
}

fn db_telemetry_load(conn: &Connection, worktree_id: Option<&str>, limit: usize) -> Result<Vec<TelemetryEvent>> {
    let lim = if limit == 0 { 10_000 } else { limit as i64 };
    let map_row = |r: &rusqlite::Row<'_>| Ok(TelemetryEvent {
        id: r.get(0)?, ts_ms: r.get(1)?, worktree_id: r.get(2)?, tool: r.get(3)?,
        saved_read_bytes: r.get::<_, i64>(4)?.max(0) as u64, raw_bytes: r.get::<_, i64>(5)?.max(0) as u64,
        folded_bytes: r.get::<_, i64>(6)?.max(0) as u64, redaction_count: r.get::<_, i64>(7)?.max(0) as u64, detail: r.get(8)?,
    });
    if let Some(wt) = worktree_id {
        let mut stmt = conn.prepare("SELECT id, ts_ms, worktree_id, tool, saved_read_bytes, raw_bytes, folded_bytes, redaction_count, detail FROM telemetry_events WHERE worktree_id = ?1 ORDER BY ts_ms DESC, id DESC LIMIT ?2")?;
        Ok(stmt.query_map(params![wt, lim], map_row)?.collect::<rusqlite::Result<_>>()?)
    } else {
        let mut stmt = conn.prepare("SELECT id, ts_ms, worktree_id, tool, saved_read_bytes, raw_bytes, folded_bytes, redaction_count, detail FROM telemetry_events ORDER BY ts_ms DESC, id DESC LIMIT ?1")?;
        Ok(stmt.query_map(params![lim], map_row)?.collect::<rusqlite::Result<_>>()?)
    }
}

fn db_log_watermark_save(conn: &Connection, wm: &LogWatermark) -> Result<()> {
    let updated_at = if wm.updated_at > 0 { wm.updated_at } else { now_unix_ms() };
    conn.execute("INSERT INTO log_watermarks(source_path, byte_offset, file_size, mtime_ms, state_json, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT(source_path) DO UPDATE SET byte_offset=excluded.byte_offset, file_size=excluded.file_size, mtime_ms=excluded.mtime_ms, state_json=excluded.state_json, updated_at=excluded.updated_at",
        params![wm.source_path, wm.byte_offset as i64, wm.file_size as i64, wm.mtime_ms, wm.state_json, updated_at])?;
    Ok(())
}

fn db_log_watermark_load(conn: &Connection, source_path: &str) -> Result<Option<LogWatermark>> {
    Ok(conn.query_row("SELECT source_path, byte_offset, file_size, mtime_ms, state_json, updated_at FROM log_watermarks WHERE source_path = ?1", params![source_path], |r| Ok(LogWatermark {
        source_path: r.get(0)?, byte_offset: r.get::<_, i64>(1)?.max(0) as u64, file_size: r.get::<_, i64>(2)?.max(0) as u64,
        mtime_ms: r.get(3)?, state_json: r.get(4)?, updated_at: r.get(5)?,
    })).optional()?)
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
        let out = store.kv_mutate_immediate("k1", |cur| { assert_eq!(cur.as_deref(), Some("v1")); Ok(Some(("v2".into(), vec![("k2".into(), "extra".into())]))) }).await.unwrap();
        assert_eq!(out.as_deref(), Some("v2"));
        assert_eq!(store.kv_get("k2").await.unwrap().as_deref(), Some("extra"));
        let h = blake3_hex(b"hello");
        store.ast_put_batch(vec![(h.clone(), "typescript".into(), b"ts".to_vec()), (h.clone(), "tsx".into(), b"tsx".to_vec())]).await.unwrap();
        let got = store.ast_get_batch(vec![(h.clone(), "typescript".into()), (h.clone(), "tsx".into())]).await.unwrap();
        assert_eq!(got.get(&(h.clone(), "typescript".into())).map(Vec::as_slice), Some(&b"ts"[..]));
        assert_eq!(got.get(&(h.clone(), "tsx".into())).map(Vec::as_slice), Some(&b"tsx"[..]));
        let exists = store.ast_exists_batch(vec![(h.clone(), "tsx".into()), ("missing".into(), "rust".into())]).await.unwrap();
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
                assert_eq!(h.kv_get(format!("k{i}")).await.unwrap().as_deref(), Some("v"));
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
        let content = "alpha info\n\nerror[E0308]: mismatched types in apply_fee_calc\n\ntrailing xy ok\n";
        let meta = store.spill_put("verify", content).await.unwrap();
        assert_eq!(meta.spill_id, store.spill_put("verify", content).await.unwrap().spill_id);
        let hits = store.spill_query(&meta.spill_id, Some("apply_fee_calc".into()), 0, 5).await.unwrap();
        assert!(hits.chunks.len() == 1 && hits.chunks[0].content.contains("apply_fee_calc"));
        assert_eq!(store.spill_query(&meta.spill_id, Some("xy".into()), 0, 5).await.unwrap().chunks.len(), 1);
        assert_eq!(query_spill_readonly(&db, &meta.spill_id, Some("E0308"), 0, 5).unwrap().chunks.len(), 1);
        store.shutdown().await;
    }

    #[tokio::test]
    async fn semantic_csr_blob_save_delta_and_subgraph() {
        let store = StoreHandle::open(":memory:").unwrap();
        let edge = |ff: &str, fs: &str, fl, tf: &str, ts: &str, tl| SemanticEdge {
            from_file: ff.into(), from_symbol: fs.into(), from_line: fl, to_file: tf.into(), to_symbol: ts.into(), to_line: tl,
            kind: EdgeKind::Calls, source: EdgeSource::SyntaxInferred, detail: "call".into(),
        };
        store.save_semantic_index(SemanticIndexSnapshot {
            worktree_id: "wt1".into(), lang: "rust".into(), config_hash: "cfg1".into(), tree_stamp: "t1".into(),
            edges: vec![edge("src/caller.rs", "mid", 10, "src/core.rs", "target_fn", 2), edge("src/top.rs", "main", 4, "src/caller.rs", "mid", 10)],
            exports: vec![ExportedSymbolSig { file: "src/core.rs".into(), symbol: "target_fn".into(), kind: "fn".into(), signature: "pub fn target_fn()".into(), sig_hash: "h1".into(), line: 2 }],
        }).await.unwrap();
        assert_eq!(store.semantic_snapshot_header("wt1", "rust").await.unwrap(), Some(("cfg1".into(), "t1".into(), 3)));
        let sub = store.query_semantic_impact_subgraph("wt1", "rust", vec!["target_fn".into()], vec!["src/core.rs".into()], vec![]).await.unwrap().unwrap();
        assert_eq!(sub.edges.len(), 2, "must include both 1-hop and 2-hop callers");
        let prev = store.apply_semantic_delta(SemanticDeltaUpdate {
            worktree_id: "wt1".into(), lang: "rust".into(), config_hash: "cfg1".into(), prev_tree_stamp: "t1".into(), tree_stamp: "t2".into(),
            dirty_files: vec!["src/caller.rs".into()], removed_files: vec![], edges: vec![], exports: vec![],
        }).await.unwrap().unwrap();
        assert_eq!(prev.len(), 1);
        assert_eq!(store.load_semantic_index("wt1", "rust", "cfg1", "t2").await.unwrap().unwrap().edges.len(), 1);
        store.shutdown().await;
    }

    #[tokio::test]
    async fn ast_maintain_keeps_live_overlay_blobs_and_evicts_unreferenced() {
        let store = StoreHandle::open(":memory:").unwrap();
        store.ast_put_batch(vec![("live".into(), "rust".into(), vec![1u8; 64]), ("old1".into(), "rust".into(), vec![2u8; 64]), ("old2".into(), "rust".into(), vec![3u8; 64])]).await.unwrap();
        store.save_worktree_overlay("wt1", None, vec![OverlayFileEntry { rel_path: "src/a.rs".into(), blake3_hash: "live".into(), grammar_id: "rust".into(), is_deleted: false }]).await.unwrap();
        assert_eq!(store.ast_maintain(1).await.unwrap().evicted_rows, 1);
        assert_eq!(store.ast_exists_batch(vec![("live".into(), "rust".into())]).await.unwrap().len(), 1);
        store.shutdown().await;
    }
}
