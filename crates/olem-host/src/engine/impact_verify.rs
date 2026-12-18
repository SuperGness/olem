use super::*;
use olem_proto::impact_query::first_hop_callers;
use std::hash::{Hash, Hasher};

const SEMANTIC_FULL_LOAD_MAX_ITEMS: usize = 200_000;
const SEMANTIC_MEM_CACHE_MAX_BYTES: usize = 64 * 1024 * 1024;
const INDEX_BATCH_BYTES: usize = 8 * 1024 * 1024;
const INDEX_BATCH_FILES: usize = 128;
const INDEX_MANIFEST_VERSION: u32 = 1;

fn semantic_csr_cache_key(snapshots: &[Arc<SemanticIndexSnapshot>]) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    snapshots.len().hash(&mut hasher);
    for snapshot in snapshots {
        (Arc::as_ptr(snapshot) as usize).hash(&mut hasher);
        snapshot.edges.len().hash(&mut hasher);
        snapshot.exports.len().hash(&mut hasher);
    }
    hasher.finish()
}

type SemanticCacheKey = (String, String);
type SemanticBuilderFn = fn(&Path, &str) -> Result<Option<SemanticIndexSnapshot>>;

struct SemanticCacheEntry {
    snapshot: Arc<SemanticIndexSnapshot>,
    bytes: usize,
    last_used: u64,
}

pub(super) struct SemanticMemoryCache {
    entries: HashMap<SemanticCacheKey, SemanticCacheEntry>,
    worktree_generations: HashMap<String, u64>,
    committed_generations: HashMap<SemanticCacheKey, u64>,
    bytes: usize,
    budget: usize,
    clock: u64,
}

impl Default for SemanticMemoryCache {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            worktree_generations: HashMap::new(),
            committed_generations: HashMap::new(),
            bytes: 0,
            budget: SEMANTIC_MEM_CACHE_MAX_BYTES,
            clock: 0,
        }
    }
}

impl SemanticMemoryCache {
    fn next_generation(&mut self, worktree_id: &str) -> u64 {
        let entry = self
            .worktree_generations
            .entry(worktree_id.to_string())
            .or_insert(0);
        *entry = entry.saturating_add(1);
        *entry
    }

    fn get(
        &mut self,
        key: &SemanticCacheKey,
        cfg: &str,
        tree: &str,
    ) -> Option<Arc<SemanticIndexSnapshot>> {
        let entry = self.entries.get_mut(key)?;
        if entry.snapshot.config_hash != cfg || entry.snapshot.tree_stamp != tree {
            return None;
        }
        self.clock = self.clock.saturating_add(1);
        entry.last_used = self.clock;
        Some(Arc::clone(&entry.snapshot))
    }

    fn remove(&mut self, key: &SemanticCacheKey) {
        if let Some(entry) = self.entries.remove(key) {
            self.bytes = self.bytes.saturating_sub(entry.bytes);
        }
    }

    fn commit_generation(&mut self, key: &SemanticCacheKey, generation: u64) -> bool {
        if self
            .committed_generations
            .get(key)
            .is_some_and(|&c| generation < c)
        {
            return false;
        }
        let wt_gen = self.worktree_generations.entry(key.0.clone()).or_insert(0);
        *wt_gen = (*wt_gen).max(generation);
        self.committed_generations.insert(key.clone(), generation);
        true
    }

    fn remove_with_generation(&mut self, key: &SemanticCacheKey, generation: u64) {
        if self.commit_generation(key, generation) {
            self.remove(key);
        }
    }

    fn insert(&mut self, snapshot: Arc<SemanticIndexSnapshot>, generation: u64) -> bool {
        let key = (snapshot.worktree_id.clone(), snapshot.lang.clone());
        if !self.commit_generation(&key, generation) {
            return false;
        }
        let bytes = semantic_snapshot_bytes(&snapshot)
            .saturating_add(key.0.capacity() + key.1.capacity())
            .saturating_add(std::mem::size_of::<(SemanticCacheKey, SemanticCacheEntry)>() * 2);
        self.remove(&key);
        if bytes > self.budget {
            return false;
        }
        while self.bytes > self.budget - bytes {
            let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.last_used)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            self.remove(&oldest);
        }
        self.clock = self.clock.saturating_add(1);
        self.bytes += bytes;
        self.entries.insert(
            key,
            SemanticCacheEntry {
                snapshot,
                bytes,
                last_used: self.clock,
            },
        );
        true
    }
}

fn semantic_snapshot_bytes(s: &SemanticIndexSnapshot) -> usize {
    std::mem::size_of::<SemanticIndexSnapshot>()
        + 2 * std::mem::size_of::<usize>()
        + s.worktree_id.capacity()
        + s.lang.capacity()
        + s.config_hash.capacity()
        + s.tree_stamp.capacity()
        + s.edges.capacity() * std::mem::size_of::<olem_proto::SemanticEdge>()
        + s.exports.capacity() * std::mem::size_of::<ExportedSymbolSig>()
        + s.edges
            .iter()
            .map(|e| {
                e.from_file.capacity()
                    + e.from_symbol.capacity()
                    + e.to_file.capacity()
                    + e.to_symbol.capacity()
                    + e.detail.capacity()
            })
            .sum::<usize>()
        + s.exports
            .iter()
            .map(|e| {
                e.file.capacity()
                    + e.symbol.capacity()
                    + e.kind.capacity()
                    + e.signature.capacity()
                    + e.sig_hash.capacity()
            })
            .sum::<usize>()
}

type WorktreeLockMap = HashMap<PathBuf, std::sync::Weak<tokio::sync::Mutex<()>>>;

fn semantic_read_or_miss<T>(
    result: Result<Option<T>>,
    lang: &str,
    stage: &str,
    wt_id: &str,
) -> Option<T> {
    result.unwrap_or_else(|err| {
        olem_proto::log_daemon_event(
            "warn",
            "semantic_index_unreadable",
            &format!(
                "lang={lang} stage={stage} worktree={wt_id} error={err:#}; rebuilding from source"
            ),
        );
        None
    })
}

fn worktree_scoped_lock(
    locks_cell: &OnceLock<Mutex<WorktreeLockMap>>,
    root: &Path,
) -> Arc<tokio::sync::Mutex<()>> {
    let root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let mut locks = locks_cell.get_or_init(|| Mutex::new(HashMap::new())).lock();
    if let Some(lock) = locks.get(&root).and_then(std::sync::Weak::upgrade) {
        return lock;
    }
    locks.retain(|_, lock| lock.strong_count() > 0);
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    locks.insert(root, Arc::downgrade(&lock));
    lock
}

fn worktree_overlay_lock(root: &Path) -> Arc<tokio::sync::Mutex<()>> {
    static LOCKS: OnceLock<Mutex<WorktreeLockMap>> = OnceLock::new();
    worktree_scoped_lock(&LOCKS, root)
}

fn worktree_semantic_lock(root: &Path) -> Arc<tokio::sync::Mutex<()>> {
    static LOCKS: OnceLock<Mutex<WorktreeLockMap>> = OnceLock::new();
    worktree_scoped_lock(&LOCKS, root)
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct IndexFileIdentity {
    len: u64,
    dev: u64,
    ino: u64,
    mtime_secs: i64,
    mtime_nanos: i64,
    ctime_secs: i64,
    ctime_nanos: i64,
    mode: u32,
}

fn index_file_identity(path: &Path, meta: &fs::Metadata) -> Option<IndexFileIdentity> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let _ = path;
        Some(IndexFileIdentity {
            len: meta.len(),
            dev: meta.dev(),
            ino: meta.ino(),
            mtime_secs: meta.mtime(),
            mtime_nanos: meta.mtime_nsec(),
            ctime_secs: meta.ctime(),
            ctime_nanos: meta.ctime_nsec(),
            mode: meta.mode(),
        })
    }
    #[cfg(windows)]
    {
        let (dev, ino, ctime_secs, ctime_nanos) = olem_proto::query_file_os_identity(path)?;
        let mtime = meta
            .modified()
            .ok()?
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?;
        Some(IndexFileIdentity {
            len: meta.len(),
            dev,
            ino,
            mtime_secs: mtime.as_secs() as i64,
            mtime_nanos: mtime.subsec_nanos() as i64,
            ctime_secs,
            ctime_nanos,
            mode: if meta.permissions().readonly() {
                0o444
            } else {
                0o644
            },
        })
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, meta);
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct IndexedFile {
    identity: Option<IndexFileIdentity>,
    hash: String,
    grammar: GrammarId,
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
struct IndexManifest {
    version: u32,
    files: BTreeMap<String, IndexedFile>,
    #[serde(default)]
    l0_manifest_stamp: Option<String>,
    #[serde(default)]
    l0_cache_hash: Option<String>,
}

fn compute_index_manifest_stamp(
    base_commit: &Option<String>,
    files: &BTreeMap<String, IndexedFile>,
) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"l0-manifest-v1\0");
    if let Some(commit) = base_commit {
        h.update(commit.as_bytes());
    }
    h.update(b"\0");
    for (rel, file) in files {
        h.update(rel.as_bytes());
        h.update(b"\0");
        h.update(file.hash.as_bytes());
        h.update(b"\0");
        h.update(file.grammar.as_str().as_bytes());
        h.update(b"\0");
    }
    h.finalize().to_hex().to_string()
}

struct IndexCandidate {
    rel: String,
    identity: Option<IndexFileIdentity>,
    size: u64,
    grammar: GrammarId,
    cached_hash: Option<String>,
}

struct PreparedIndexFile {
    rel: String,
    file: IndexedFile,
    bytes: Option<Vec<u8>>,
}

fn scan_index_candidates(root: &Path, manifest: &IndexManifest) -> Vec<IndexCandidate> {
    let mut files = Vec::new();
    for (_, path) in olem_graph::walk_repo_files(root, root, None, true) {
        if is_sensitive_path(&path) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let identity = index_file_identity(&path, &meta);
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let grammar = GrammarId::from_path(&path);
        let cached_hash = manifest
            .files
            .get(&rel)
            .filter(|old| identity.is_some() && old.identity == identity && old.grammar == grammar)
            .map(|old| old.hash.clone());
        files.push(IndexCandidate {
            rel,
            identity,
            size: meta.len(),
            grammar,
            cached_hash,
        });
    }
    files.sort_by(|a, b| a.rel.cmp(&b.rel));
    files
}

fn read_index_file(
    root: &Path,
    rel: String,
    grammar: GrammarId,
    retain_bytes: usize,
) -> Result<PreparedIndexFile> {
    use std::io::Read as _;
    let path = root.join(&rel);
    let path_before = fs::symlink_metadata(&path)?;
    anyhow::ensure!(path_before.is_file(), "index input is not a regular file");
    let mut input = fs::File::open(&path)?;
    let before = index_file_identity(&path, &input.metadata()?);
    let mut bytes = Vec::new();
    (&mut input)
        .take(retain_bytes.saturating_add(1) as u64)
        .read_to_end(&mut bytes)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(&bytes);
    let bytes = if bytes.len() > retain_bytes {
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = input.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        None
    } else {
        Some(bytes)
    };
    let after = index_file_identity(&path, &input.metadata()?);
    let path_after = fs::symlink_metadata(&path)?;
    let now_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    let identity = before.filter(|id| {
        path_after.is_file()
            && Some(id) == after.as_ref()
            && Some(id) == index_file_identity(&path, &path_before).as_ref()
            && Some(id) == index_file_identity(&path, &path_after).as_ref()
            && id.mtime_secs.max(id.ctime_secs).saturating_add(2) <= now_s
    });
    Ok(PreparedIndexFile {
        rel,
        file: IndexedFile {
            identity,
            hash: hasher.finalize().to_hex().to_string(),
            grammar,
        },
        bytes,
    })
}

fn prepare_index_batch(root: &Path, candidates: Vec<IndexCandidate>) -> Vec<PreparedIndexFile> {
    let mut remaining = INDEX_BATCH_BYTES;
    candidates
        .into_iter()
        .filter_map(|c| match c.cached_hash {
            Some(hash) => Some(PreparedIndexFile {
                rel: c.rel,
                file: IndexedFile {
                    identity: c.identity,
                    hash,
                    grammar: c.grammar,
                },
                bytes: None,
            }),
            None => {
                let p = read_index_file(root, c.rel, c.grammar, remaining).ok()?;
                remaining = remaining.saturating_sub(p.bytes.as_ref().map_or(0, Vec::len));
                Some(p)
            }
        })
        .collect()
}

fn parse_index_file(
    root: &Path,
    mut prepared: PreparedIndexFile,
) -> Result<(String, IndexedFile, Vec<u8>)> {
    if prepared.bytes.is_none() {
        prepared = read_index_file(root, prepared.rel, prepared.file.grammar, usize::MAX - 1)?;
    }
    let text = DecodedFile::decode_text(prepared.bytes.as_ref().expect("retained index bytes"));
    let outline = extract_outline(&prepared.rel, prepared.file.grammar, &text);
    Ok((prepared.rel, prepared.file, serde_json::to_vec(&outline)?))
}

fn overlay_matches(
    record: &olem_store::WorktreeOverlayRecord,
    base_commit: &Option<String>,
    entries: &[OverlayFileEntry],
) -> bool {
    record.base_commit == *base_commit
        && record.entries.len() == entries.len()
        && record.entries.iter().zip(entries).all(|(a, b)| {
            a.rel_path == b.rel_path
                && a.blake3_hash == b.blake3_hash
                && a.grammar_id == b.grammar_id
                && a.is_deleted == b.is_deleted
        })
}

struct SemanticRefreshCtx<'a> {
    canon_root: &'a Path,
    wt_id: &'a str,
    generation: u64,
    empty_hash: &'a str,
    symbols: &'a [String],
    paths: &'a [String],
}

impl OlemEngine {
    pub async fn code_mode(
        &self,
        req: CodeModeRequest,
        daemon_socket: Option<&Path>,
    ) -> Result<CodeModeResponse> {
        let root = self.resolve_root(req.worktree_root.as_ref())?;
        olem_sandbox::run_code_mode(&root, daemon_socket, Some(self.store.db_path()), req).await
    }

    pub async fn verify(&self, req: VerifyRequest) -> Result<VerifyResponse> {
        let root = self.resolve_root(req.worktree_root.as_ref())?;
        let vresp = olem_verify::run_verify(&root, &req, Some(&self.store)).await?;
        self.record_verify_outcome_for_fix_clues(&root, &req.changed_files, &vresp)
            .await;
        let wt_repo = discover_repo(&root);
        let _ = self
            .store
            .record_telemetry(
                &wt_repo.worktree_id,
                "olem_verify",
                0,
                vresp.raw_bytes as u64,
                vresp.folded_bytes as u64,
                0,
                &vresp.toolchain,
            )
            .await;
        append_continuity_entry(
            &wt_repo,
            &format!(
                "verify scope={:?} passed={} tests={:?} snapshot={}",
                vresp.scope, vresp.passed, vresp.executed_test_count, vresp.input_snapshot_id
            ),
        );
        Ok(vresp)
    }

    pub(super) async fn record_verify_outcome_for_fix_clues(
        &self,
        root: &Path,
        changed_files: &[String],
        vresp: &VerifyResponse,
    ) {
        if vresp.tainted_by_concurrent_edit || vresp.zero_tests_executed {
            return;
        }
        let wt = discover_repo(root);
        if vresp.passed {
            let _ = self
                .store
                .resolve_pending_failures(
                    &wt.worktree_id,
                    changed_files.to_vec(),
                    vresp.executed_targets.clone(),
                )
                .await;
            return;
        }
        let err_sig = extract_redacted_error_signature(&vresp.output);
        for (sym, file) in extract_failure_symbols(root, changed_files, &vresp.output)
            .into_iter()
            .take(8)
        {
            let _ = self
                .store
                .record_pending_failure(&wt.worktree_id, sym, file, err_sig.clone())
                .await;
        }
    }

    pub async fn ensure_semantic_snapshots(
        &self,
        root: &Path,
    ) -> Result<(Vec<SemanticIndexSnapshot>, Vec<ExportedSymbolSig>)> {
        let (arcs, prev) = self.ensure_semantic_snapshots_arc(root).await?;
        Ok((arcs.into_iter().map(|a| (*a).clone()).collect(), prev))
    }

    #[doc(hidden)]
    pub fn semantic_warmup_idle(&self) -> bool {
        self.semantic_warm_inflight.lock().is_empty()
    }

    pub(super) async fn ensure_semantic_snapshots_arc(
        &self,
        root: &Path,
    ) -> Result<(Vec<Arc<SemanticIndexSnapshot>>, Vec<ExportedSymbolSig>)> {
        let (snapshots, prev_exports, _) =
            self.prepare_impact_semantic_inputs(root, &[], &[]).await?;
        Ok((snapshots, prev_exports))
    }

    async fn prepare_impact_semantic_inputs(
        &self,
        root: &Path,
        symbols: &[String],
        paths: &[String],
    ) -> Result<(
        Vec<Arc<SemanticIndexSnapshot>>,
        Vec<ExportedSymbolSig>,
        bool,
    )> {
        let (engine, root, symbols, paths) = (
            self.clone(),
            root.to_path_buf(),
            symbols.to_vec(),
            paths.to_vec(),
        );
        tokio::spawn(async move {
            let wt = discover_repo(&root);
            let lock = worktree_semantic_lock(&wt.worktree_root);
            let _guard = lock.lock().await;
            engine
                .prepare_impact_semantic_inputs_locked(wt, &symbols, &paths)
                .await
        })
        .await?
    }

    #[allow(clippy::too_many_arguments)]
    async fn refresh_semantic_index(
        &self,
        ctx: &SemanticRefreshCtx<'_>,
        lang: &'static str,
        cfg_hash: &str,
        tree_stamp: &str,
        build_fn: SemanticBuilderFn,
        snapshots: &mut Vec<Arc<SemanticIndexSnapshot>>,
        prev_exports: &mut Vec<ExportedSymbolSig>,
    ) -> Result<bool> {
        let cache_key = (ctx.wt_id.to_string(), lang.to_string());
        if tree_stamp == ctx.empty_hash {
            if let Some((_, saved_tree, _)) =
                self.store.semantic_snapshot_header(ctx.wt_id, lang).await?
                && saved_tree != tree_stamp
            {
                let exports = self
                    .store
                    .load_latest_semantic_exports(ctx.wt_id, lang)
                    .await
                    .map(Some);
                let exports = semantic_read_or_miss(
                    exports,
                    lang,
                    "previous_exports_before_clear",
                    ctx.wt_id,
                )
                .unwrap_or_default();
                self.store
                    .save_semantic_index(SemanticIndexSnapshot {
                        worktree_id: ctx.wt_id.to_owned(),
                        lang: lang.to_owned(),
                        config_hash: cfg_hash.to_owned(),
                        tree_stamp: tree_stamp.to_owned(),
                        edges: Vec::new(),
                        exports: Vec::new(),
                    })
                    .await
                    .with_context(|| format!("saving empty {lang} index after source removal"))?;
                prev_exports.extend(exports);
            }
            self.semantic_mem_cache
                .lock()
                .remove_with_generation(&cache_key, ctx.generation);
            return Ok(false);
        }
        let header = semantic_read_or_miss(
            self.store.semantic_snapshot_header(ctx.wt_id, lang).await,
            lang,
            "header",
            ctx.wt_id,
        );
        if header.as_ref().is_some_and(|(saved_cfg, saved_tree, _)| {
            saved_cfg == cfg_hash && saved_tree == tree_stamp
        }) && let Some(cached) = self
            .semantic_mem_cache
            .lock()
            .get(&cache_key, cfg_hash, tree_stamp)
        {
            snapshots.push(cached);
            return Ok(false);
        }
        let mut resolved = false;
        let mut projected = false;

        if let Some((ref saved_cfg, ref saved_tree, total_items)) = header
            && saved_cfg == cfg_hash
        {
            if saved_tree == tree_stamp {
                // An impact request only needs the target closure. Query the
                // segmented store directly when a scope is available so large
                // indexes do not materialize every edge into heap-allocated
                // strings before analysis.
                let prefer_projection = !ctx.symbols.is_empty() || !ctx.paths.is_empty();
                if prefer_projection {
                    if let Some(sub) = semantic_read_or_miss(
                        self.store
                            .query_semantic_impact_subgraph(
                                ctx.wt_id,
                                lang,
                                ctx.symbols.to_vec(),
                                ctx.paths.to_vec(),
                                Vec::new(),
                            )
                            .await,
                        lang,
                        "subgraph",
                        ctx.wt_id,
                    ) {
                        snapshots.push(Arc::new(sub));
                        resolved = true;
                        projected = true;
                    }
                }
                if !resolved && total_items <= SEMANTIC_FULL_LOAD_MAX_ITEMS {
                    if let Some(cached) = semantic_read_or_miss(
                        self.store
                            .load_semantic_index(ctx.wt_id, lang, cfg_hash, tree_stamp)
                            .await,
                        lang,
                        "load",
                        ctx.wt_id,
                    ) {
                        let arc = Arc::new(cached);
                        self.semantic_mem_cache
                            .lock()
                            .insert(Arc::clone(&arc), ctx.generation);
                        snapshots.push(arc);
                        resolved = true;
                    }
                } else if let Some(sub) = semantic_read_or_miss(
                    self.store
                        .query_semantic_impact_subgraph(
                            ctx.wt_id,
                            lang,
                            ctx.symbols.to_vec(),
                            ctx.paths.to_vec(),
                            Vec::new(),
                        )
                        .await,
                    lang,
                    "subgraph",
                    ctx.wt_id,
                ) {
                    snapshots.push(Arc::new(sub));
                    resolved = true;
                    projected = true;
                }
            } else if lang == "rust" {
                let (d_root, d_wt, d_cfg, d_prev, d_new) = (
                    ctx.canon_root.to_path_buf(),
                    ctx.wt_id.to_string(),
                    cfg_hash.to_string(),
                    saved_tree.clone(),
                    tree_stamp.to_string(),
                );
                let delta_opt = olem_proto::spawn_blocking_with_disk_io(move || {
                    olem_graph::try_index_rust_worktree_delta(
                        &d_root, &d_wt, &d_cfg, &d_prev, &d_new,
                    )
                })
                .await??;
                if let Some(delta) = delta_opt {
                    let dirty_for_exports: Vec<_> = delta
                        .dirty_files
                        .iter()
                        .chain(&delta.removed_files)
                        .cloned()
                        .collect();
                    if let Some(prior_dirty_exports) = semantic_read_or_miss(
                        self.store.apply_semantic_delta(delta).await,
                        lang,
                        "delta",
                        ctx.wt_id,
                    ) {
                        let touched: HashSet<_> = dirty_for_exports.iter().collect();
                        prev_exports.extend(
                            prior_dirty_exports
                                .into_iter()
                                .filter(|e| touched.contains(&e.file)),
                        );
                        self.semantic_mem_cache
                            .lock()
                            .remove_with_generation(&cache_key, ctx.generation);
                        if let Some(sub) = semantic_read_or_miss(
                            self.store
                                .query_semantic_impact_subgraph(
                                    ctx.wt_id,
                                    lang,
                                    ctx.symbols.to_vec(),
                                    ctx.paths.to_vec(),
                                    dirty_for_exports,
                                )
                                .await,
                            lang,
                            "subgraph",
                            ctx.wt_id,
                        ) {
                            snapshots.push(Arc::new(sub));
                            resolved = true;
                            projected = true;
                        }
                    }
                }
            }
        }

        if !resolved {
            if let Some(exports) = semantic_read_or_miss(
                self.store
                    .load_latest_semantic_exports(ctx.wt_id, lang)
                    .await
                    .map(Some),
                lang,
                "previous_exports",
                ctx.wt_id,
            ) {
                prev_exports.extend(exports);
            }
            let (r_root, wt_owned) = (ctx.canon_root.to_path_buf(), ctx.wt_id.to_string());
            let Some(fresh) =
                olem_proto::spawn_blocking_with_disk_io(move || build_fn(&r_root, &wt_owned))
                    .await??
            else {
                return Ok(false);
            };
            let arc = Arc::new(fresh);
            let saved = self
                .store
                .save_semantic_index_shared(Arc::clone(&arc))
                .await;
            if arc.edges.len() + arc.exports.len() <= SEMANTIC_FULL_LOAD_MAX_ITEMS {
                if let Err(err) = saved {
                    olem_proto::log_daemon_event(
                        "warn",
                        "semantic_index_persist_failed",
                        &format!("lang={lang} error={err:#}"),
                    );
                }
                self.semantic_mem_cache
                    .lock()
                    .insert(Arc::clone(&arc), ctx.generation);
                snapshots.push(arc);
            } else {
                saved?;
                self.semantic_mem_cache
                    .lock()
                    .remove_with_generation(&cache_key, ctx.generation);
                drop(arc);
                olem_proto::release_process_freed_memory();
                if let Some(sub) = self
                    .store
                    .query_semantic_impact_subgraph(
                        ctx.wt_id,
                        lang,
                        ctx.symbols.to_vec(),
                        ctx.paths.to_vec(),
                        Vec::new(),
                    )
                    .await
                    .with_context(|| {
                        format!("semantic index for lang={lang} unreadable right after rebuild")
                    })?
                {
                    snapshots.push(Arc::new(sub));
                    projected = true;
                }
            }
        }
        Ok(projected)
    }

    async fn prepare_impact_semantic_inputs_locked(
        &self,
        wt: RepoIdentity,
        symbols: &[String],
        paths: &[String],
    ) -> Result<(
        Vec<Arc<SemanticIndexSnapshot>>,
        Vec<ExportedSymbolSig>,
        bool,
    )> {
        let canon_root = wt.worktree_root.clone();
        let wt_id = wt.worktree_id.clone();
        let generation = self.semantic_mem_cache.lock().next_generation(&wt_id);
        let stamp_root = canon_root.clone();
        let all = olem_proto::spawn_blocking_with_disk_io(move || {
            compute_all_semantic_stamps(&stamp_root)
        })
        .await?;
        let empty_hash = blake3::hash(b"").to_hex().to_string();
        let ctx = SemanticRefreshCtx {
            canon_root: &canon_root,
            wt_id: &wt_id,
            generation,
            empty_hash: &empty_hash,
            symbols,
            paths,
        };
        let (mut snapshots, mut prev_exports) = (Vec::new(), Vec::new());
        let mut cross_language_hop_limit_reached = false;
        let mut projected_langs = Vec::new();

        // Rust and TypeScript dominate cold semantic preparation. They do not
        // share mutable state, so prepare both in parallel and merge results
        // in the stable language order below.
        let (mut rust_snapshots, mut rust_exports) = (Vec::new(), Vec::new());
        let (mut ts_snapshots, mut ts_exports) = (Vec::new(), Vec::new());
        let (rust_result, ts_result) = tokio::join!(
            self.refresh_semantic_index(
                &ctx,
                "rust",
                &all.rust.0,
                &all.rust.1,
                |r, id| index_rust_worktree(r, id).map(Some),
                &mut rust_snapshots,
                &mut rust_exports,
            ),
            self.refresh_semantic_index(
                &ctx,
                "typescript",
                &all.ts.0,
                &all.ts.1,
                |r, id| index_typescript_worktree(r, id).map(Some),
                &mut ts_snapshots,
                &mut ts_exports,
            )
        );
        let rust_projected = rust_result?;
        let ts_projected = ts_result?;
        snapshots.append(&mut rust_snapshots);
        snapshots.append(&mut ts_snapshots);
        prev_exports.append(&mut rust_exports);
        prev_exports.append(&mut ts_exports);
        if rust_projected {
            projected_langs.push("rust");
        }
        if ts_projected {
            projected_langs.push("typescript");
        }

        let specs: [(&'static str, &str, &str, SemanticBuilderFn); 7] = [
            ("go", &all.go.0, &all.go.1, |r, id| {
                index_go_worktree(r, id).map(Some)
            }),
            ("java", &all.java.0, &all.java.1, |r, id| {
                index_java_worktree(r, id).map(Some)
            }),
            ("python", &all.python.0, &all.python.1, |r, id| {
                index_python_worktree(r, id).map(Some)
            }),
            ("cpp", &all.cpp.0, &all.cpp.1, |r, id| {
                index_cpp_worktree(r, id).map(Some)
            }),
            ("gdscript", &all.gdscript.0, &all.gdscript.1, |r, id| {
                index_gdscript_worktree(r, id).map(Some)
            }),
            ("php", &all.php.0, &all.php.1, |r, id| {
                index_php_worktree(r, id).map(Some)
            }),
            (
                "scip",
                &all.scip.0,
                &all.scip.1,
                index_external_scip_worktree,
            ),
        ];
        for (lang, cfg, tree, build_fn) in specs {
            if self
                .refresh_semantic_index(
                    &ctx,
                    lang,
                    cfg,
                    tree,
                    build_fn,
                    &mut snapshots,
                    &mut prev_exports,
                )
                .await?
            {
                projected_langs.push(lang);
            }
        }
        if !projected_langs.is_empty()
            && !snapshots.is_empty()
            && (!symbols.is_empty() || !paths.is_empty())
        {
            let csr = CsrSemanticGraph::from_snapshots(snapshots.iter().map(Arc::as_ref));
            let caller_pairs = first_hop_callers(&csr, symbols, paths);
            if caller_pairs.len() > 1_024 {
                cross_language_hop_limit_reached = true;
                olem_proto::log_daemon_event(
                    "warn",
                    "impact_cross_language_hop_limit",
                    &format!(
                        "worktree={wt_id} caller_pairs={} limit=1024; cross-language second-hop lookup skipped",
                        caller_pairs.len()
                    ),
                );
            } else if !caller_pairs.is_empty() {
                for lang in projected_langs {
                    if let Some(sub) = self
                        .store
                        .query_semantic_impact_subgraph_batch(&wt_id, lang, caller_pairs.clone())
                        .await?
                    {
                        snapshots.push(Arc::new(sub));
                    }
                }
            }
        }
        Ok((snapshots, prev_exports, cross_language_hop_limit_reached))
    }

    pub async fn impact(&self, req: ImpactRequest) -> Result<ImpactResponse> {
        anyhow::ensure!(
            req.line != Some(0),
            "[E_INVALID_LINE] line starts at 1, or omit it to skip slicing"
        );
        let root = self.resolve_root(req.worktree_root.as_ref())?;
        let wt = discover_repo(&root);
        let (snapshots, prev_exports, cross_language_hop_limit_reached) = self
            .prepare_impact_semantic_inputs(&root, &req.symbols, &req.paths)
            .await?;

        let csr_key = semantic_csr_cache_key(&snapshots);
        let csr_cache = Arc::clone(&self.impact_csr_cache);

        let (symbols_c, paths_c, line_opt, var_opt, root_c) = (
            req.symbols.clone(),
            req.paths.clone(),
            req.line,
            req.var.clone(),
            root.clone(),
        );
        let mut resp = olem_proto::spawn_blocking_with_disk_io(move || {
            let csr = if let Some((key, cached)) = csr_cache.lock().as_ref()
                && *key == csr_key
            {
                Arc::clone(cached)
            } else {
                let built = Arc::new(CsrSemanticGraph::from_snapshots(
                    snapshots.iter().map(Arc::as_ref),
                ));
                *csr_cache.lock() = Some((csr_key, Arc::clone(&built)));
                built
            };
            analyze_impact_shared_with_csr(
                &root_c,
                &snapshots,
                &prev_exports,
                &symbols_c,
                &paths_c,
                line_opt,
                var_opt.as_deref(),
                &csr,
            )
        })
        .await??;
        if cross_language_hop_limit_reached {
            resp.warnings.push(
                "cross-language second-hop caller lookup skipped because more than 1024 caller pairs were found"
                    .into(),
            );
        }

        for p in &req.paths {
            match fs::metadata(root.join(p)) {
                Ok(meta) if !meta.is_file() && !meta.is_dir() => resp.warnings.push(format!(
                    "path '{p}' is not a regular file; callers/tests below are name-based matches only"
                )),
                Ok(_) => {}
                Err(_) => resp.warnings.push(format!(
                    "path '{p}' not found in workspace; callers/tests below are name-based matches only"
                )),
            }
        }
        if let Some(line) = req.line
            && resp.slice.is_none()
            && !resp
                .warnings
                .iter()
                .any(|w| w.contains("no backward slice"))
        {
            let path = req.paths.first().map_or("", String::as_str);
            resp.warnings.push(format!(
                "no backward slice for {path}:{line} (line out of range, outside a function, or unsupported language)"
            ));
        }

        if let Some(ref mut sl) = resp.slice {
            let texts: Vec<&str> = sl.lines.iter().map(|l| l.text.as_str()).collect();
            let safe = olem_firewall::redact_line_texts(&texts);
            for (line, text) in sl.lines.iter_mut().zip(safe) {
                line.text = text;
            }
            debug_assert!(
                sl.rev.is_some() && sl.total_lines.is_some(),
                "olem-graph backward_slice must populate ProgramSlice.rev and total_lines from its single read"
            );
            if sl.rev.is_none() || sl.total_lines.is_none() {
                let cand = root.join(&sl.path);
                if let Ok(canon) = fs::canonicalize(&cand)
                    && canon.starts_with(&root)
                    && !is_sensitive_path(&canon)
                    && let Ok(bytes) = olem_proto::read_regular_file(&canon)
                {
                    sl.rev
                        .get_or_insert_with(|| olem_store::blake3_hex(&bytes)[..6].to_string());
                    sl.total_lines
                        .get_or_insert_with(|| DecodedFile::decode_text(&bytes).lines().count());
                }
            }
        }

        let mut query_syms: BTreeSet<String> = req.symbols.iter().cloned().collect();
        let mut query_files: BTreeSet<String> = req.paths.iter().cloned().collect();
        if let Some(ref sl) = resp.slice {
            if let Some(ref sym) = sl.enclosing_symbol {
                query_syms.insert(sym.clone());
            }
            query_files.insert(sl.path.clone());
        }
        for e in resp.exact_edges.iter().chain(resp.inferred_edges.iter()) {
            query_syms.insert(e.to_symbol.clone());
            query_files.insert(e.to_file.clone());
        }

        let raw_hints = self
            .store
            .query_fix_clues(
                Some(wt.worktree_id.clone()),
                query_syms.into_iter().collect(),
                query_files.into_iter().collect(),
                req.error_hint.clone(),
                2,
            )
            .await
            .unwrap_or_else(|err| {
                let detail = redact_secrets(&err.to_string()).0;
                olem_proto::log_daemon_event(
                    "warn",
                    "impact_history_query_failed",
                    &format!("worktree={} error={}", wt.worktree_id, truncate_chars_engine(&detail, 200)),
                );
                resp.warnings.push("historical hints unavailable: check the local store (impact_history_query_failed)".into());
                Vec::new()
            });
        resp.historical_hints = raw_hints
            .into_iter()
            .take(2)
            .map(|h| HistoricalFixHint {
                symbol: h.symbol,
                error_sig: truncate_chars_engine(&redact_secrets(&h.error_sig).0, 80),
                hint: truncate_chars_engine(&redact_secrets(&h.hint).0, 120),
                match_basis: truncate_chars_engine(&redact_secrets(&h.match_basis).0, 120),
            })
            .collect();

        if req.run_checks {
            let mut changed: BTreeSet<String> = req.paths.iter().cloned().collect();
            for e in resp.exact_edges.iter().chain(resp.inferred_edges.iter()) {
                if !e.from_file.is_empty() && !e.from_file.ends_with(".sql") {
                    changed.insert(e.from_file.clone());
                }
            }
            let vreq = VerifyRequest {
                worktree_root: Some(root.clone()),
                scope: VerifyScope::Affected,
                changed_files: changed.into_iter().collect(),
                ..Default::default()
            };
            match self.verify(vreq).await {
                Ok(vresp) => resp.verify_report = Some(vresp),
                Err(err) => resp
                    .warnings
                    .push(format!("run_checks could not run: {err:#}")),
            }
        }

        Ok(resp)
    }

    pub async fn index_worktree(&self, worktree_root: &Path) -> Result<WorktreeIndexStats> {
        let started = Instant::now();
        let validated_root = self.validate_worktree_root(worktree_root)?;
        let engine = self.clone();
        tokio::spawn(async move {
            let wt = discover_repo(&validated_root);
            let lock = worktree_overlay_lock(&wt.worktree_root);
            let _guard = lock.lock().await;
            engine.index_worktree_locked(wt, started).await
        })
        .await?
    }

    async fn index_worktree_locked(
        &self,
        wt: RepoIdentity,
        started: Instant,
    ) -> Result<WorktreeIndexStats> {
        let canon_root = wt.worktree_root.clone();
        let base_commit = git_head_commit(&canon_root);
        let manifest_key = format!(
            "host:index-manifest:v{INDEX_MANIFEST_VERSION}:{}",
            wt.worktree_id
        );
        let previous = self
            .store
            .kv_get(&manifest_key)
            .await
            .ok()
            .flatten()
            .and_then(|raw| serde_json::from_str::<IndexManifest>(&raw).ok())
            .filter(|m| m.version == INDEX_MANIFEST_VERSION)
            .unwrap_or_default();
        let current_overlay = self.store.load_worktree_overlay(&wt.worktree_id).await?;
        let base_overlay = match current_overlay.as_ref() {
            Some(rec) => Some(rec.clone()),
            None => {
                self.store
                    .load_worktree_overlay(&self.repo.worktree_id)
                    .await?
            }
        };
        let baseline: BTreeSet<String> = base_overlay
            .into_iter()
            .flat_map(|r| r.entries)
            .filter(|e| !e.is_deleted)
            .map(|e| e.rel_path)
            .collect();

        let root_for_walk = canon_root.clone();
        let (scanned, previous) = olem_proto::spawn_blocking_with_disk_io(move || {
            (scan_index_candidates(&root_for_walk, &previous), previous)
        })
        .await?;

        let mut candidates = scanned.into_iter().peekable();
        let mut live_map = BTreeMap::new();
        let (mut cached_reused, mut newly_parsed) = (0usize, 0usize);
        while candidates.peek().is_some() {
            let (mut batch, mut batch_bytes) = (Vec::new(), 0u64);
            while let Some(c) = candidates.peek() {
                if !batch.is_empty()
                    && (batch.len() >= INDEX_BATCH_FILES
                        || batch_bytes.saturating_add(c.size) > INDEX_BATCH_BYTES as u64)
                {
                    break;
                }
                batch_bytes = batch_bytes.saturating_add(c.size);
                batch.push(candidates.next().unwrap());
            }
            let root = canon_root.clone();
            let prepared = olem_proto::spawn_blocking_with_disk_io(move || {
                prepare_index_batch(&root, batch)
            })
            .await?;
            let keys = prepared
                .iter()
                .filter(|f| f.file.grammar.is_primary_code())
                .map(|f| (f.file.hash.clone(), f.file.grammar.as_str().to_string()))
                .collect();
            let existing = self.store.ast_exists_batch(keys).await?;
            let mut misses = Vec::new();
            for file in prepared {
                if !file.file.grammar.is_primary_code() {
                    live_map.insert(file.rel, file.file);
                } else if existing.contains(&(
                    file.file.hash.clone(),
                    file.file.grammar.as_str().to_string(),
                )) {
                    cached_reused += 1;
                    live_map.insert(file.rel, file.file);
                } else {
                    misses.push(file);
                }
            }
            if !misses.is_empty() {
                let root = canon_root.clone();
                let parsed = olem_proto::spawn_blocking_with_disk_io(move || {
                    let io_bucket = olem_proto::current_disk_io_bucket();
                    misses
                        .into_par_iter()
                        .filter_map(|f| {
                            let _io_guard = olem_proto::attach_disk_io_bucket(io_bucket.clone());
                            parse_index_file(&root, f).ok()
                        })
                        .collect::<Vec<_>>()
                })
                .await?;
                let mut blobs = Vec::with_capacity(parsed.len());
                for (rel, file, blob) in parsed {
                    newly_parsed += 1;
                    blobs.push((file.hash.clone(), file.grammar.as_str().to_string(), blob));
                    live_map.insert(rel, file);
                }
                self.store.ast_put_batch(blobs).await?;
            }
        }

        let mut overlay_entries: Vec<OverlayFileEntry> = live_map
            .iter()
            .map(|(rel, f)| OverlayFileEntry {
                rel_path: rel.clone(),
                blake3_hash: f.hash.clone(),
                grammar_id: f.grammar.as_str().to_string(),
                is_deleted: false,
            })
            .collect();
        let mut deleted_masked = 0;
        for rel in baseline {
            if !live_map.contains_key(&rel) {
                deleted_masked += 1;
                overlay_entries.push(OverlayFileEntry {
                    rel_path: rel,
                    blake3_hash: String::new(),
                    grammar_id: "deleted".to_string(),
                    is_deleted: true,
                });
            }
        }
        let overlay_changed = current_overlay
            .as_ref()
            .is_none_or(|r| !overlay_matches(r, &base_commit, &overlay_entries));
        if overlay_changed {
            self.store
                .save_worktree_overlay(&wt.worktree_id, base_commit.clone(), overlay_entries)
                .await?;
        }
        let max_unref = std::env::var("OLEM_AST_UNREFERENCED_CAP")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(DEFAULT_AST_UNREFERENCED_CAP);
        let ast_stats = match self.store.ast_maintain(max_unref).await {
            Ok(stats) => stats,
            Err(err) => {
                olem_proto::log_daemon_event(
                    "warn",
                    "index_worktree_ast_maintain_failed",
                    &format!(
                        "worktree={} max_unreferenced={} error={err:#}",
                        wt.worktree_id, max_unref
                    ),
                );
                Default::default()
            }
        };

        let manifest_changed =
            previous.version != INDEX_MANIFEST_VERSION || previous.files != live_map;
        let manifest_stamp = compute_index_manifest_stamp(&base_commit, &live_map);
        let can_skip_l0 = !manifest_changed
            && !overlay_changed
            && previous.l0_manifest_stamp.as_deref() == Some(manifest_stamp.as_str())
            && previous.l0_cache_hash.is_some();
        let expected_l0_hash = previous.l0_cache_hash.clone();
        let (l0_cache_path, l0_stamp_path, root, git_dir) = (
            wt.l0_cache_path(),
            wt.l0_stamp_path(),
            canon_root.clone(),
            wt.git_dir.clone(),
        );
        let l0_rebuilds = Arc::clone(&self.l0_rebuild_count);
        let (l0_rebuilt, next_l0_hash) = olem_proto::spawn_blocking_with_disk_io(move || {
            if can_skip_l0
                && let Some(ref expected) = expected_l0_hash
                && l0_stamp_path.is_file()
                && let Ok(bytes) = fs::read(&l0_cache_path)
                && blake3::hash(&bytes).to_hex().as_str() == expected
            {
                return (false, expected_l0_hash);
            }
            l0_rebuilds.fetch_add(1, Ordering::Relaxed);
            let l0 = build_l0_map(
                &root,
                olem_graph::map::DEFAULT_L0_MAX_BYTES,
                olem_graph::map::DEFAULT_L0_BUDGET_MS,
            );
            let rendered_hash = blake3::hash(l0.rendered.as_bytes()).to_hex().to_string();
            if let Some(parent) = l0_cache_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let wrote_cache = match fs::write(&l0_cache_path, &l0.rendered) {
                Ok(()) => true,
                Err(err) => {
                    olem_proto::log_daemon_event(
                        "warn",
                        "index_worktree_l0_write_failed",
                        &format!("path={} error={err}", l0_cache_path.display()),
                    );
                    false
                }
            };
            let wrote_stamp = match compute_worktree_l0_stamp(&root, &git_dir) {
                Some(stamp) => match fs::write(&l0_stamp_path, stamp) {
                    Ok(()) => true,
                    Err(err) => {
                        olem_proto::log_daemon_event(
                            "warn",
                            "index_worktree_l0_stamp_write_failed",
                            &format!("path={} error={err}", l0_stamp_path.display()),
                        );
                        false
                    }
                },
                None => false,
            };
            (true, (wrote_cache && wrote_stamp).then_some(rendered_hash))
        })
        .await
        .unwrap_or((false, previous.l0_cache_hash.clone()));

        let total_files = live_map.len();
        if manifest_changed
            || l0_rebuilt
            || previous.l0_manifest_stamp.as_deref() != Some(manifest_stamp.as_str())
        {
            let manifest = IndexManifest {
                version: INDEX_MANIFEST_VERSION,
                files: live_map,
                l0_manifest_stamp: Some(manifest_stamp),
                l0_cache_hash: next_l0_hash,
            };
            let raw = serde_json::to_string(&manifest)
                .context("failed to serialize worktree index manifest")?;
            self.store
                .kv_put(manifest_key, raw)
                .await
                .context("failed to persist worktree index manifest")?;
        }
        let denom = cached_reused + newly_parsed;
        Ok(WorktreeIndexStats {
            worktree_id: wt.worktree_id,
            base_commit,
            total_files,
            cached_reused,
            newly_parsed,
            deleted_masked,
            reuse_ratio: if denom == 0 {
                1.0
            } else {
                cached_reused as f64 / denom as f64
            },
            ast_cache_rows: ast_stats.total_rows,
            ast_cache_bytes: ast_stats.total_bytes,
            ast_gc_evicted: ast_stats.evicted_rows,
            duration_ms: started.elapsed().as_millis() as u64,
        })
    }

    pub async fn visible_indexed_files(&self, worktree_root: &Path) -> Result<Vec<String>> {
        let wt = discover_repo(worktree_root);
        let Some(rec) = self.store.load_worktree_overlay(&wt.worktree_id).await? else {
            return Ok(vec![]);
        };
        let mut out: Vec<String> = rec
            .entries
            .into_iter()
            .filter(|e| !e.is_deleted)
            .map(|e| e.rel_path)
            .collect();
        out.sort();
        Ok(out)
    }
}
