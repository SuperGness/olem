use super::*;

const SEMANTIC_FULL_LOAD_MAX_ITEMS: usize = 200_000;
const SEMANTIC_MEM_CACHE_MAX_BYTES: usize = 64 * 1024 * 1024;
const INDEX_BATCH_BYTES: usize = 8 * 1024 * 1024;
const INDEX_BATCH_FILES: usize = 128;
const INDEX_MANIFEST_VERSION: u32 = 1;

type SemanticCacheKey = (String, String);

struct SemanticCacheEntry {
    snapshot: Arc<SemanticIndexSnapshot>,
    bytes: usize,
    last_used: u64,
    #[allow(dead_code)]
    generation: u64,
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
        Self::with_budget(SEMANTIC_MEM_CACHE_MAX_BYTES)
    }
}

impl SemanticMemoryCache {
    fn with_budget(budget: usize) -> Self {
        Self {
            entries: HashMap::new(),
            worktree_generations: HashMap::new(),
            committed_generations: HashMap::new(),
            bytes: 0,
            budget,
            clock: 0,
        }
    }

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

    fn remove_with_generation(&mut self, key: &SemanticCacheKey, generation: u64) {
        if self
            .committed_generations
            .get(key)
            .is_some_and(|&committed| generation < committed)
        {
            return;
        }
        let wt_gen = self
            .worktree_generations
            .entry(key.0.clone())
            .or_insert(0);
        *wt_gen = (*wt_gen).max(generation);
        self.committed_generations.insert(key.clone(), generation);
        self.remove(key);
    }

    fn insert(&mut self, snapshot: Arc<SemanticIndexSnapshot>, generation: u64) -> bool {
        let key = (snapshot.worktree_id.clone(), snapshot.lang.clone());
        if self
            .committed_generations
            .get(&key)
            .is_some_and(|&committed| generation < committed)
        {
            return false;
        }
        let wt_gen = self
            .worktree_generations
            .entry(key.0.clone())
            .or_insert(0);
        *wt_gen = (*wt_gen).max(generation);
        self.committed_generations.insert(key.clone(), generation);

        let bytes = semantic_snapshot_bytes(&snapshot)
            .saturating_add(key.0.capacity())
            .saturating_add(key.1.capacity())
            .saturating_add(std::mem::size_of::<(SemanticCacheKey, SemanticCacheEntry)>() * 2);
        self.remove(&key);
        if bytes > self.budget {
            return false;
        }
        while self.bytes > self.budget - bytes {
            let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(key, _)| key.clone())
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
                generation,
            },
        );
        true
    }
}

fn semantic_snapshot_bytes(snapshot: &SemanticIndexSnapshot) -> usize {
    std::mem::size_of::<SemanticIndexSnapshot>()
        + 2 * std::mem::size_of::<usize>()
        + snapshot.worktree_id.capacity()
        + snapshot.lang.capacity()
        + snapshot.config_hash.capacity()
        + snapshot.tree_stamp.capacity()
        + snapshot.edges.capacity() * std::mem::size_of::<olem_proto::SemanticEdge>()
        + snapshot.exports.capacity() * std::mem::size_of::<ExportedSymbolSig>()
        + snapshot
            .edges
            .iter()
            .map(|edge| {
                edge.from_file.capacity()
                    + edge.from_symbol.capacity()
                    + edge.to_file.capacity()
                    + edge.to_symbol.capacity()
                    + edge.detail.capacity()
            })
            .sum::<usize>()
        + snapshot
            .exports
            .iter()
            .map(|export| {
                export.file.capacity()
                    + export.symbol.capacity()
                    + export.kind.capacity()
                    + export.signature.capacity()
                    + export.sig_hash.capacity()
            })
            .sum::<usize>()
}

type WorktreeLockMap = HashMap<PathBuf, std::sync::Weak<tokio::sync::Mutex<()>>>;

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

// A file touched within the timestamp granularity may change again without changing its identity.
fn settled_identity(
    identity: Option<IndexFileIdentity>,
    now_secs: i64,
) -> Option<IndexFileIdentity> {
    identity.filter(|id| id.mtime_secs.max(id.ctime_secs).saturating_add(2) <= now_secs)
}

fn index_file_identity(meta: &fs::Metadata) -> Option<IndexFileIdentity> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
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
    #[cfg(not(unix))]
    {
        let _ = meta;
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
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"l0-manifest-v1\0");
    if let Some(commit) = base_commit {
        hasher.update(commit.as_bytes());
    }
    hasher.update(b"\0");
    for (rel, file) in files {
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        hasher.update(file.hash.as_bytes());
        hasher.update(b"\0");
        hasher.update(file.grammar.as_str().as_bytes());
        hasher.update(b"\0");
    }
    hasher.finalize().to_hex().to_string()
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
    let mut walker = WalkBuilder::new(root);
    configure_repo_walker(&mut walker, root, root);
    walker.filter_entry(|entry| {
        !matches!(
            entry.file_name().to_str(),
            Some(".git" | "target" | "node_modules" | ".agents" | ".claude" | ".olem-data")
        )
    });
    let mut files = Vec::new();
    for entry in walker.build().flatten() {
        if !entry.file_type().is_some_and(|ty| ty.is_file()) || is_sensitive_path(entry.path()) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(path) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let identity = index_file_identity(&meta);
        let rel = path
            .strip_prefix(root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        let grammar = GrammarId::from_path(path);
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
    let before = index_file_identity(&input.metadata()?);
    let mut bytes = Vec::new();
    (&mut input)
        .take(retain_bytes.saturating_add(1) as u64)
        .read_to_end(&mut bytes)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(&bytes);
    let bytes = if bytes.len() > retain_bytes {
        let mut buffer = [0u8; 64 * 1024];
        loop {
            let count = input.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            hasher.update(&buffer[..count]);
        }
        None
    } else {
        Some(bytes)
    };
    let after = index_file_identity(&input.metadata()?);
    let path_after = fs::symlink_metadata(&path)?;
    let identity = before.filter(|id| {
        path_after.is_file()
            && Some(id) == after.as_ref()
            && Some(id) == index_file_identity(&path_before).as_ref()
            && Some(id) == index_file_identity(&path_after).as_ref()
    });
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64);
    let identity = settled_identity(identity, now_secs);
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
        .filter_map(|candidate| {
            if let Some(hash) = candidate.cached_hash {
                Some(PreparedIndexFile {
                    rel: candidate.rel,
                    file: IndexedFile {
                        identity: candidate.identity,
                        hash,
                        grammar: candidate.grammar,
                    },
                    bytes: None,
                })
            } else {
                let prepared =
                    read_index_file(root, candidate.rel, candidate.grammar, remaining).ok()?;
                remaining = remaining.saturating_sub(prepared.bytes.as_ref().map_or(0, Vec::len));
                Some(prepared)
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
        let note = format!(
            "verify scope={:?} passed={} tests={:?} snapshot={}",
            vresp.scope, vresp.passed, vresp.executed_test_count, vresp.input_snapshot_id
        );
        append_continuity_entry(&wt_repo, &note);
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
        let syms = extract_failure_symbols(root, changed_files, &vresp.output);
        for (sym, file) in syms.into_iter().take(8) {
            let _ = self
                .store
                .record_pending_failure(&wt.worktree_id, sym, file, err_sig.clone())
                .await;
        }
    }

    /// Loads or refreshes cached Rust & TypeScript cross-file semantic snapshots for a worktree,
    /// returning `(current_snapshots, previous_exports_for_diff)`.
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
        self.prepare_impact_semantic_inputs(root, &[], &[]).await
    }

    /// Brings the persisted Rust semantic index up to date for `(wt_id, rs_cfg, rs_tree)` using the
    /// cheapest viable path: memory cache hit, stored header match, incremental per-file delta,
    /// and only as a last resort a full index build + save.
    #[allow(clippy::too_many_arguments)]
    async fn refresh_rust_semantic_index(
        &self,
        canon_root: &Path,
        wt_id: &str,
        generation: u64,
        rs_cfg: &str,
        rs_tree: &str,
        empty_hash: &str,
        symbols: &[String],
        paths: &[String],
        snapshots: &mut Vec<Arc<SemanticIndexSnapshot>>,
        prev_exports: &mut Vec<ExportedSymbolSig>,
    ) -> Result<()> {
        let canon_root = canon_root.to_path_buf();
        let wt_id = wt_id.to_string();
        let rs_cfg = rs_cfg.to_string();
        let rs_tree = rs_tree.to_string();
        let empty_hash = empty_hash.to_string();
        if rs_tree != empty_hash {
            let mem_hit = {
                self.semantic_mem_cache.lock().get(
                    &(wt_id.clone(), "rust".to_string()),
                    &rs_cfg,
                    &rs_tree,
                )
            };
            if let Some(cached) = mem_hit {
                snapshots.push(cached);
            } else {
                let header = self
                    .store
                    .semantic_snapshot_header(&wt_id, "rust")
                    .await
                    .ok()
                    .flatten();
                let mut resolved_rs = false;

                if let Some((ref saved_cfg, ref saved_tree, total_items)) = header
                    && *saved_cfg == rs_cfg
                {
                    if *saved_tree == rs_tree {
                        if total_items <= SEMANTIC_FULL_LOAD_MAX_ITEMS {
                            if let Some(cached) = self
                                .store
                                .load_semantic_index(&wt_id, "rust", &rs_cfg, &rs_tree)
                                .await?
                            {
                                let arc = Arc::new(cached);
                                self.semantic_mem_cache
                                    .lock()
                                    .insert(Arc::clone(&arc), generation);
                                snapshots.push(arc);
                                resolved_rs = true;
                            }
                        } else if let Some(sub) = self
                            .store
                            .query_semantic_impact_subgraph(
                                &wt_id,
                                "rust",
                                symbols.to_vec(),
                                paths.to_vec(),
                                Vec::new(),
                            )
                            .await?
                        {
                            snapshots.push(Arc::new(sub));
                            resolved_rs = true;
                        }
                    } else {
                        // Try fast incremental per-file delta update without rebuilding all 60k files!
                        let d_root = canon_root.clone();
                        let d_wt = wt_id.clone();
                        let d_cfg = rs_cfg.clone();
                        let d_prev = saved_tree.clone();
                        let d_new = rs_tree.clone();
                        let delta_opt = tokio::task::spawn_blocking(move || {
                            olem_graph::try_index_rust_worktree_delta(
                                &d_root, &d_wt, &d_cfg, &d_prev, &d_new,
                            )
                        })
                        .await??;

                        if let Some(delta) = delta_opt {
                            let dirty_for_exports = delta.dirty_files.clone();
                            if let Some(prior_dirty_exports) =
                                self.store.apply_semantic_delta(delta).await?
                            {
                                prev_exports.extend(prior_dirty_exports);
                                self.semantic_mem_cache.lock().remove_with_generation(
                                    &(wt_id.clone(), "rust".to_string()),
                                    generation,
                                );
                                if let Some(sub) = self
                                    .store
                                    .query_semantic_impact_subgraph(
                                        &wt_id,
                                        "rust",
                                        symbols.to_vec(),
                                        paths.to_vec(),
                                        dirty_for_exports,
                                    )
                                    .await?
                                {
                                    snapshots.push(Arc::new(sub));
                                    resolved_rs = true;
                                }
                            }
                        }
                    }
                }

                if !resolved_rs {
                    if header
                        .as_ref()
                        .is_some_and(|(_, _, total)| *total <= SEMANTIC_FULL_LOAD_MAX_ITEMS)
                    {
                        let prior = self
                            .store
                            .load_latest_semantic_exports(&wt_id, "rust")
                            .await
                            .unwrap_or_default();
                        prev_exports.extend(prior);
                    }
                    let r_root2 = canon_root.clone();
                    let wt_id2 = wt_id.clone();
                    let fresh =
                        tokio::task::spawn_blocking(move || index_rust_worktree(&r_root2, &wt_id2))
                            .await??;
                    let arc = Arc::new(fresh);
                    let saved = self
                        .store
                        .save_semantic_index_shared(Arc::clone(&arc))
                        .await;
                    if arc.edges.len() + arc.exports.len() <= SEMANTIC_FULL_LOAD_MAX_ITEMS {
                        self.semantic_mem_cache
                            .lock()
                            .insert(Arc::clone(&arc), generation);
                        snapshots.push(arc);
                    } else {
                        saved?;
                        // Mega-repo memory bound: drop the full multi-million-row snapshot immediately
                        // after persisting to SQLite, return freed pages to the OS, and query only the focused subgraph!
                        self.semantic_mem_cache.lock().remove_with_generation(
                            &(wt_id.clone(), "rust".to_string()),
                            generation,
                        );
                        drop(arc);
                        olem_proto::release_process_freed_memory();
                        if let Some(sub) = self
                            .store
                            .query_semantic_impact_subgraph(
                                &wt_id,
                                "rust",
                                symbols.to_vec(),
                                paths.to_vec(),
                                Vec::new(),
                            )
                            .await?
                        {
                            snapshots.push(Arc::new(sub));
                        }
                    }
                }
            }
        }

        Ok(())
    }

    async fn prepare_impact_semantic_inputs(
        &self,
        root: &Path,
        symbols: &[String],
        paths: &[String],
    ) -> Result<(Vec<Arc<SemanticIndexSnapshot>>, Vec<ExportedSymbolSig>)> {
        let engine = self.clone();
        let root = root.to_path_buf();
        let symbols = symbols.to_vec();
        let paths = paths.to_vec();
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

    /// Generic cached semantic index refresh for non-Rust languages and standalone SCIP overlays,
    /// sharing the exact same in-memory cache, SQLite persistence, and mega-repo subgraph bounds.
    #[allow(clippy::too_many_arguments)]
    async fn refresh_generic_semantic_index<F>(
        &self,
        lang: &'static str,
        canon_root: &Path,
        wt_id: &str,
        generation: u64,
        cfg_hash: &str,
        tree_stamp: &str,
        empty_hash: &str,
        symbols: &[String],
        paths: &[String],
        snapshots: &mut Vec<Arc<SemanticIndexSnapshot>>,
        prev_exports: &mut Vec<ExportedSymbolSig>,
        build_fn: F,
    ) -> Result<()>
    where
        F: FnOnce(PathBuf, String) -> Result<Option<SemanticIndexSnapshot>> + Send + 'static,
    {
        if tree_stamp == empty_hash {
            return Ok(());
        }
        let mem_hit = {
            self.semantic_mem_cache.lock().get(
                &(wt_id.to_string(), lang.to_string()),
                cfg_hash,
                tree_stamp,
            )
        };
        if let Some(cached) = mem_hit {
            snapshots.push(cached);
            return Ok(());
        }

        let header = self
            .store
            .semantic_snapshot_header(wt_id, lang)
            .await
            .ok()
            .flatten();
        let mut resolved = false;

        if let Some((ref saved_cfg, ref saved_tree, total_items)) = header
            && saved_cfg == cfg_hash
            && saved_tree == tree_stamp
        {
            if total_items <= SEMANTIC_FULL_LOAD_MAX_ITEMS {
                if let Some(cached) = self
                    .store
                    .load_semantic_index(wt_id, lang, cfg_hash, tree_stamp)
                    .await?
                {
                    let arc = Arc::new(cached);
                    self.semantic_mem_cache
                        .lock()
                        .insert(Arc::clone(&arc), generation);
                    snapshots.push(arc);
                    resolved = true;
                }
            } else if let Some(sub) = self
                .store
                .query_semantic_impact_subgraph(
                    wt_id,
                    lang,
                    symbols.to_vec(),
                    paths.to_vec(),
                    Vec::new(),
                )
                .await?
            {
                snapshots.push(Arc::new(sub));
                resolved = true;
            }
        }

        if !resolved {
            if header
                .as_ref()
                .is_some_and(|(_, _, total)| *total <= SEMANTIC_FULL_LOAD_MAX_ITEMS)
            {
                let prior = self
                    .store
                    .load_latest_semantic_exports(wt_id, lang)
                    .await
                    .unwrap_or_default();
                prev_exports.extend(prior);
            }
            let r_root = canon_root.to_path_buf();
            let wt_owned = wt_id.to_string();
            let Some(fresh) =
                tokio::task::spawn_blocking(move || build_fn(r_root, wt_owned)).await??
            else {
                return Ok(());
            };
            let arc = Arc::new(fresh);
            let saved = self
                .store
                .save_semantic_index_shared(Arc::clone(&arc))
                .await;
            if arc.edges.len() + arc.exports.len() <= SEMANTIC_FULL_LOAD_MAX_ITEMS {
                self.semantic_mem_cache
                    .lock()
                    .insert(Arc::clone(&arc), generation);
                snapshots.push(arc);
            } else {
                saved?;
                self.semantic_mem_cache
                    .lock()
                    .remove_with_generation(&(wt_id.to_string(), lang.to_string()), generation);
                drop(arc);
                olem_proto::release_process_freed_memory();
                if let Some(sub) = self
                    .store
                    .query_semantic_impact_subgraph(
                        wt_id,
                        lang,
                        symbols.to_vec(),
                        paths.to_vec(),
                        Vec::new(),
                    )
                    .await?
                {
                    snapshots.push(Arc::new(sub));
                }
            }
        }
        Ok(())
    }

    async fn prepare_impact_semantic_inputs_locked(
        &self,
        wt: RepoIdentity,
        symbols: &[String],
        paths: &[String],
    ) -> Result<(Vec<Arc<SemanticIndexSnapshot>>, Vec<ExportedSymbolSig>)> {
        let canon_root = wt.worktree_root.clone();
        let wt_id = wt.worktree_id.clone();
        let generation = self.semantic_mem_cache.lock().next_generation(&wt_id);

        let mut snapshots: Vec<Arc<SemanticIndexSnapshot>> = Vec::new();
        let mut prev_exports = Vec::new();

        let stamp_root = canon_root.clone();
        let (
            (rs_cfg, rs_tree),
            (ts_cfg, ts_tree),
            (go_cfg, go_tree),
            (java_cfg, java_tree),
            (py_cfg, py_tree),
            (cpp_cfg, cpp_tree),
            (scip_cfg, scip_tree),
        ) = tokio::task::spawn_blocking(move || {
            (
                compute_rust_stamps(&stamp_root),
                compute_ts_stamps(&stamp_root),
                compute_go_stamps(&stamp_root),
                compute_java_stamps(&stamp_root),
                compute_python_stamps(&stamp_root),
                compute_cpp_stamps(&stamp_root),
                compute_scip_stamps(&stamp_root),
            )
        })
        .await?;
        let empty_hash = blake3::hash(b"").to_hex().to_string();

        // 1. Rust semantic graph (in-memory for small/medium repos, incremental delta + SQLite subgraph for mega-repos)
        self.refresh_rust_semantic_index(
            &canon_root,
            &wt_id,
            generation,
            &rs_cfg,
            &rs_tree,
            &empty_hash,
            symbols,
            paths,
            &mut snapshots,
            &mut prev_exports,
        )
        .await?;

        // 2. TypeScript / JavaScript semantic graph
        self.refresh_generic_semantic_index(
            "typescript",
            &canon_root,
            &wt_id,
            generation,
            &ts_cfg,
            &ts_tree,
            &empty_hash,
            symbols,
            paths,
            &mut snapshots,
            &mut prev_exports,
            |r, id| index_typescript_worktree(&r, &id).map(Some),
        )
        .await?;

        // 3. Go semantic graph
        self.refresh_generic_semantic_index(
            "go",
            &canon_root,
            &wt_id,
            generation,
            &go_cfg,
            &go_tree,
            &empty_hash,
            symbols,
            paths,
            &mut snapshots,
            &mut prev_exports,
            |r, id| index_go_worktree(&r, &id).map(Some),
        )
        .await?;

        // 4. Java semantic graph
        self.refresh_generic_semantic_index(
            "java",
            &canon_root,
            &wt_id,
            generation,
            &java_cfg,
            &java_tree,
            &empty_hash,
            symbols,
            paths,
            &mut snapshots,
            &mut prev_exports,
            |r, id| index_java_worktree(&r, &id).map(Some),
        )
        .await?;

        // 5. Python semantic graph
        self.refresh_generic_semantic_index(
            "python",
            &canon_root,
            &wt_id,
            generation,
            &py_cfg,
            &py_tree,
            &empty_hash,
            symbols,
            paths,
            &mut snapshots,
            &mut prev_exports,
            |r, id| index_python_worktree(&r, &id).map(Some),
        )
        .await?;

        // 6. C / C++ semantic graph
        self.refresh_generic_semantic_index(
            "cpp",
            &canon_root,
            &wt_id,
            generation,
            &cpp_cfg,
            &cpp_tree,
            &empty_hash,
            symbols,
            paths,
            &mut snapshots,
            &mut prev_exports,
            |r, id| index_cpp_worktree(&r, &id).map(Some),
        )
        .await?;

        // 7. Standalone multi-language SCIP overlay (`OLEM_SCIP_PATH` or `<root>/index.scip`)
        self.refresh_generic_semantic_index(
            "scip",
            &canon_root,
            &wt_id,
            generation,
            &scip_cfg,
            &scip_tree,
            &empty_hash,
            symbols,
            paths,
            &mut snapshots,
            &mut prev_exports,
            |r, id| index_external_scip_worktree(&r, &id),
        )
        .await?;

        Ok((snapshots, prev_exports))
    }

    /// Combined impact surface analysis: merges 2-hop static callers,
    /// dynamic candidates, Git co-change coupling, signature diffs, optional intra-procedural
    /// backward slice, affected tests, suggested checks, redacted historical fix clues (<= 2,
    /// <= 120 chars each), and optional execution of affected checks via `olem_verify`.
    pub async fn impact(&self, req: ImpactRequest) -> Result<ImpactResponse> {
        let root = self.resolve_root(req.worktree_root.as_ref())?;
        let wt = discover_repo(&root);
        let (snapshots, prev_exports) = self
            .prepare_impact_semantic_inputs(&root, &req.symbols, &req.paths)
            .await?;

        let symbols_clone = req.symbols.clone();
        let paths_clone = req.paths.clone();
        let line_opt = req.line;
        let var_opt = req.var.clone();
        let root_clone = root.clone();

        let mut resp = tokio::task::spawn_blocking(move || {
            analyze_impact_shared(
                &root_clone,
                &snapshots,
                &prev_exports,
                &symbols_clone,
                &paths_clone,
                line_opt,
                var_opt.as_deref(),
            )
        })
        .await??;

        if let Some(ref mut sl) = resp.slice {
            let texts: Vec<&str> = sl.lines.iter().map(|l| l.text.as_str()).collect();
            let safe = olem_firewall::redact_line_texts(&texts);
            for (line, text) in sl.lines.iter_mut().zip(safe) {
                line.text = text;
            }
        }

        // Collect query symbols & files for historical fix-clue recall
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
            .unwrap_or_default();

        // Defense-in-depth redaction + strict 120-char budget on every historical fix hint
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
                commands: vec![],
                expected_post_apply_hashes: Default::default(),
                ..Default::default()
            };
            if let Ok(vresp) = self.verify(vreq).await {
                resp.verify_report = Some(vresp);
            }
        }

        Ok(resp)
    }

    /// Indexes a worktree into the shared `ast_blobs(blake3_hash, grammar_id)` cache + per-worktree
    /// `branch_snapshots` overlay, warming the L0 cache and reporting exact reuse ratio.
    /// Ensures AST cache keys and overlay hashes always derive from the exact bytes parsed!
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
            .filter(|manifest| manifest.version == INDEX_MANIFEST_VERSION)
            .unwrap_or_default();
        let current_overlay = self.store.load_worktree_overlay(&wt.worktree_id).await?;
        let baseline = match current_overlay.as_ref() {
            Some(rec) => rec
                .entries
                .iter()
                .filter(|entry| !entry.is_deleted)
                .map(|entry| entry.rel_path.clone())
                .collect::<BTreeSet<_>>(),
            None => self
                .store
                .load_worktree_overlay(&self.repo.worktree_id)
                .await?
                .map(|rec| {
                    rec.entries
                        .into_iter()
                        .filter(|entry| !entry.is_deleted)
                        .map(|entry| entry.rel_path)
                        .collect()
                })
                .unwrap_or_default(),
        };
        let root_for_walk = canon_root.clone();
        let (scanned, previous) = tokio::task::spawn_blocking(move || {
            (scan_index_candidates(&root_for_walk, &previous), previous)
        })
        .await?;
        let mut candidates = scanned.into_iter().peekable();
        let mut live_map = BTreeMap::new();
        let mut cached_reused = 0;
        let mut newly_parsed = 0;
        while candidates.peek().is_some() {
            let mut batch = Vec::new();
            let mut batch_bytes = 0u64;
            while let Some(candidate) = candidates.peek() {
                if !batch.is_empty()
                    && (batch.len() >= INDEX_BATCH_FILES
                        || batch_bytes.saturating_add(candidate.size) > INDEX_BATCH_BYTES as u64)
                {
                    break;
                }
                batch_bytes = batch_bytes.saturating_add(candidate.size);
                batch.push(candidates.next().unwrap());
            }
            let root = canon_root.clone();
            let prepared =
                tokio::task::spawn_blocking(move || prepare_index_batch(&root, batch)).await?;
            let keys = prepared
                .iter()
                .filter(|file| file.file.grammar != GrammarId::PlainText)
                .map(|file| {
                    (
                        file.file.hash.clone(),
                        file.file.grammar.as_str().to_string(),
                    )
                })
                .collect();
            let existing = self.store.ast_exists_batch(keys).await?;
            let mut misses = Vec::new();
            for file in prepared {
                if file.file.grammar == GrammarId::PlainText {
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
                let parsed = tokio::task::spawn_blocking(move || {
                    misses
                        .into_par_iter()
                        .filter_map(|file| parse_index_file(&root, file).ok())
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
            .map(|(rel, file)| OverlayFileEntry {
                rel_path: rel.clone(),
                blake3_hash: file.hash.clone(),
                grammar_id: file.grammar.as_str().to_string(),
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
            .is_none_or(|record| !overlay_matches(record, &base_commit, &overlay_entries));
        if overlay_changed {
            self.store
                .save_worktree_overlay(&wt.worktree_id, base_commit.clone(), overlay_entries)
                .await?;
        }
        let max_unref = std::env::var("OLEM_AST_UNREFERENCED_CAP")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(DEFAULT_AST_UNREFERENCED_CAP);
        let ast_stats = self.store.ast_maintain(max_unref).await.unwrap_or_default();
        let manifest_changed =
            previous.version != INDEX_MANIFEST_VERSION || previous.files != live_map;
        let manifest_stamp = compute_index_manifest_stamp(&base_commit, &live_map);
        let can_skip_l0 = !manifest_changed
            && !overlay_changed
            && previous.l0_manifest_stamp.as_deref() == Some(manifest_stamp.as_str())
            && previous.l0_cache_hash.is_some();
        let expected_l0_hash = previous.l0_cache_hash.clone();
        let l0_cache_path = wt.l0_cache_path();
        let l0_stamp_path = wt.l0_stamp_path();
        let root = canon_root.clone();
        let git_dir = wt.git_dir.clone();
        let l0_rebuilds = Arc::clone(&self.l0_rebuild_count);
        let (l0_rebuilt, next_l0_hash) = tokio::task::spawn_blocking(move || {
            if can_skip_l0
                && let Some(ref expected_hash) = expected_l0_hash
                && l0_stamp_path.is_file()
                && let Ok(existing_bytes) = fs::read(&l0_cache_path)
                && blake3::hash(&existing_bytes).to_hex().as_str() == expected_hash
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
            let wrote_cache = fs::write(&l0_cache_path, &l0.rendered).is_ok();
            let wrote_stamp = if let Some(stamp) = compute_worktree_l0_stamp(&root, &git_dir) {
                fs::write(&l0_stamp_path, stamp).is_ok()
            } else {
                false
            };
            let stored_hash = (wrote_cache && wrote_stamp).then_some(rendered_hash);
            (true, stored_hash)
        })
        .await
        .unwrap_or((false, previous.l0_cache_hash.clone()));
        let total_files = live_map.len();
        let should_save_manifest = manifest_changed
            || l0_rebuilt
            || previous.l0_manifest_stamp.as_deref() != Some(manifest_stamp.as_str());
        if should_save_manifest {
            // The manifest is only a hash cache; losing it costs a rehash, never correctness.
            let manifest = IndexManifest {
                version: INDEX_MANIFEST_VERSION,
                files: live_map,
                l0_manifest_stamp: Some(manifest_stamp),
                l0_cache_hash: next_l0_hash,
            };
            if let Ok(raw) = serde_json::to_string(&manifest) {
                let _ = self.store.kv_put(manifest_key, raw).await;
            }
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

    /// Returns the active (non-deleted) indexed file list for a worktree from its overlay.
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

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(worktree: &str, tree: &str) -> Arc<SemanticIndexSnapshot> {
        Arc::new(SemanticIndexSnapshot {
            worktree_id: worktree.to_string(),
            lang: "rust".to_string(),
            config_hash: "cfg".to_string(),
            tree_stamp: tree.to_string(),
            edges: Vec::new(),
            exports: Vec::new(),
        })
    }

    fn key(worktree: &str) -> SemanticCacheKey {
        (worktree.to_string(), "rust".to_string())
    }

    fn entry_cost() -> usize {
        let mut probe = SemanticMemoryCache::with_budget(usize::MAX);
        assert!(probe.insert(snapshot("a", "t1"), 1));
        probe.bytes
    }

    #[test]
    fn semantic_cache_never_serves_a_snapshot_for_another_tree_or_config() {
        let mut cache = SemanticMemoryCache::with_budget(usize::MAX);
        assert!(cache.insert(snapshot("a", "t1"), 1));
        assert!(cache.get(&key("a"), "cfg", "t1").is_some());
        assert!(cache.get(&key("a"), "cfg", "t2").is_none());
        assert!(cache.get(&key("a"), "other", "t1").is_none());
        assert!(cache.get(&key("b"), "cfg", "t1").is_none());
    }

    #[test]
    fn semantic_cache_evicts_least_recently_used_to_stay_within_budget() {
        let cost = entry_cost();
        let mut cache = SemanticMemoryCache::with_budget(cost * 2);
        assert!(cache.insert(snapshot("a", "t1"), 1));
        assert!(cache.insert(snapshot("b", "t1"), 1));
        assert!(cache.get(&key("a"), "cfg", "t1").is_some());
        assert!(cache.insert(snapshot("c", "t1"), 1));
        assert!(cache.get(&key("b"), "cfg", "t1").is_none());
        assert!(cache.get(&key("a"), "cfg", "t1").is_some());
        assert!(cache.get(&key("c"), "cfg", "t1").is_some());
        assert_eq!(cache.bytes, cost * 2);
        assert!(cache.bytes <= cache.budget);
    }

    #[test]
    fn semantic_cache_replaces_same_key_and_drops_it_when_the_new_snapshot_is_over_budget() {
        let cost = entry_cost();
        let mut cache = SemanticMemoryCache::with_budget(cost);
        assert!(cache.insert(snapshot("a", "t1"), 1));
        assert!(cache.insert(snapshot("a", "t2"), 2));
        assert_eq!((cache.entries.len(), cache.bytes), (1, cost));
        assert!(cache.get(&key("a"), "cfg", "t1").is_none());
        assert!(cache.get(&key("a"), "cfg", "t2").is_some());

        assert!(!cache.insert(snapshot("a", &"t".repeat(cost)), 3));
        assert!(cache.get(&key("a"), "cfg", "t2").is_none());
        assert_eq!((cache.entries.len(), cache.bytes), (0, 0));
    }

    #[test]
    fn semantic_cache_rejects_stale_generation_inserts() {
        let mut cache = SemanticMemoryCache::with_budget(usize::MAX);
        let g1 = cache.next_generation("a");
        let g2 = cache.next_generation("a");
        assert!(g2 > g1);
        assert!(cache.insert(snapshot("a", "t2"), g2));
        assert!(!cache.insert(snapshot("a", "t1"), g1));
        assert!(cache.get(&key("a"), "cfg", "t2").is_some());
        assert!(cache.get(&key("a"), "cfg", "t1").is_none());

        let g3 = cache.next_generation("a");
        cache.remove_with_generation(&key("a"), g3);
        assert!(!cache.insert(snapshot("a", "t2"), g2));
        assert!(cache.get(&key("a"), "cfg", "t2").is_none());
    }

    #[test]
    fn identity_of_a_just_modified_file_is_not_trusted() {
        let identity = |mtime_secs, ctime_secs| {
            Some(IndexFileIdentity {
                len: 1,
                dev: 1,
                ino: 1,
                mtime_secs,
                mtime_nanos: 0,
                ctime_secs,
                ctime_nanos: 0,
                mode: 0,
            })
        };
        assert!(settled_identity(identity(90, 98), 100).is_some());
        assert!(settled_identity(identity(90, 99), 100).is_none());
        assert!(settled_identity(identity(99, 90), 100).is_none());
        assert!(settled_identity(identity(200, 90), 100).is_none());
        assert!(settled_identity(None, 100).is_none());

        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("a.rs"), "fn a() {}\n").unwrap();
        let prepared = read_index_file(
            tmp.path(),
            "a.rs".to_string(),
            GrammarId::from_path(Path::new("a.rs")),
            1024,
        )
        .unwrap();
        assert!(prepared.file.identity.is_none());
        assert_eq!(
            prepared.file.hash,
            blake3::hash(b"fn a() {}\n").to_hex().to_string()
        );
    }

    #[cfg(unix)]
    #[test]
    fn cached_hash_is_reused_only_while_the_file_identity_is_unchanged() {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        fs::write(root.join("a.rs"), "fn a() {}\n").unwrap();
        let mut manifest = IndexManifest {
            version: INDEX_MANIFEST_VERSION,
            files: BTreeMap::new(),
            ..Default::default()
        };
        let first = scan_index_candidates(&root, &manifest);
        assert_eq!(first.len(), 1);
        assert!(first[0].identity.is_some());
        assert!(first[0].cached_hash.is_none());

        let mut indexed = IndexedFile {
            identity: None,
            hash: "old".to_string(),
            grammar: first[0].grammar,
        };
        manifest.files.insert("a.rs".to_string(), indexed.clone());
        assert!(
            scan_index_candidates(&root, &manifest)[0]
                .cached_hash
                .is_none()
        );

        indexed.identity = first[0].identity.clone();
        manifest.files.insert("a.rs".to_string(), indexed);
        assert_eq!(
            scan_index_candidates(&root, &manifest)[0]
                .cached_hash
                .as_deref(),
            Some("old")
        );

        fs::write(root.join("a.rs"), "fn a() { let _ = 1; }\n").unwrap();
        let changed = scan_index_candidates(&root, &manifest);
        assert!(changed[0].cached_hash.is_none());
        let prepared = prepare_index_batch(&root, changed);
        assert_eq!(
            prepared[0].file.hash,
            blake3::hash(b"fn a() { let _ = 1; }\n")
                .to_hex()
                .to_string()
        );
    }

    #[tokio::test]
    async fn reindex_rehashes_same_size_edits_drops_stale_tombstones_and_always_refreshes_l0() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("repo");
        fs::create_dir_all(root.join("src")).unwrap();
        let git = |args: &[&str]| {
            assert!(
                Command::new("git")
                    .args(args)
                    .current_dir(&root)
                    .status()
                    .unwrap()
                    .success()
            );
        };
        git(&["init", "-q"]);
        git(&["config", "user.name", "T"]);
        git(&["config", "user.email", "t@example.com"]);
        fs::write(root.join("src/a.rs"), "pub fn a() {}\n").unwrap();
        fs::write(root.join("src/b.rs"), "pub fn b() {}\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "init"]);

        let engine = OlemEngine::open(&root).unwrap();
        let cold = engine.index_worktree(&root).await.unwrap();
        assert_eq!(
            (cold.total_files, cold.newly_parsed, cold.deleted_masked),
            (2, 2, 0)
        );
        let warm = engine.index_worktree(&root).await.unwrap();
        assert_eq!(
            (warm.total_files, warm.cached_reused, warm.newly_parsed),
            (2, 2, 0)
        );

        let l0 = discover_repo(&root).l0_cache_path();
        fs::write(&l0, "skeleton").unwrap();
        fs::write(root.join("src/a.rs"), "pub fn z() {}\n").unwrap();
        fs::remove_file(root.join("src/b.rs")).unwrap();
        let edited = engine.index_worktree(&root).await.unwrap();
        assert_eq!(
            (
                edited.total_files,
                edited.newly_parsed,
                edited.deleted_masked
            ),
            (1, 1, 1)
        );
        assert_eq!(
            engine.visible_indexed_files(&root).await.unwrap(),
            vec!["src/a.rs".to_string()]
        );
        assert_ne!(fs::read_to_string(&l0).unwrap(), "skeleton");

        fs::write(&l0, "skeleton").unwrap();
        let settled = engine.index_worktree(&root).await.unwrap();
        assert_eq!(
            (
                settled.total_files,
                settled.newly_parsed,
                settled.deleted_masked
            ),
            (1, 0, 0)
        );
        assert_ne!(fs::read_to_string(&l0).unwrap(), "skeleton");
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn l0_no_change_fast_path_skips_rebuild_until_file_or_cache_changes() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("repo");
        fs::create_dir_all(root.join("src")).unwrap();
        let git = |args: &[&str]| {
            assert!(
                Command::new("git")
                    .args(args)
                    .current_dir(&root)
                    .status()
                    .unwrap()
                    .success()
            );
        };
        git(&["init", "-q"]);
        git(&["config", "user.name", "T"]);
        git(&["config", "user.email", "t@example.com"]);
        fs::write(root.join("src/a.rs"), "pub fn alpha() {}\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "init"]);

        let engine = OlemEngine::open(&root).unwrap();
        let _cold = engine.index_worktree(&root).await.unwrap();
        let l0 = discover_repo(&root).l0_cache_path();
        let after_cold = engine.l0_rebuild_count.load(Ordering::Relaxed);
        assert_eq!(after_cold, 1);
        let cold_l0 = fs::read_to_string(&l0).unwrap();
        assert!(cold_l0.contains("alpha"));

        // No-change reindex must skip rebuilding L0 from disk.
        let warm = engine.index_worktree(&root).await.unwrap();
        assert_eq!((warm.total_files, warm.newly_parsed), (1, 0));
        assert_eq!(engine.l0_rebuild_count.load(Ordering::Relaxed), after_cold);
        assert_eq!(fs::read_to_string(&l0).unwrap(), cold_l0);

        // If the stored L0 file is externally clobbered, reindex must detect the mismatch and rebuild.
        fs::write(&l0, "skeleton").unwrap();
        let _repaired = engine.index_worktree(&root).await.unwrap();
        let after_repair = engine.l0_rebuild_count.load(Ordering::Relaxed);
        assert_eq!(after_repair, after_cold + 1);
        assert_ne!(fs::read_to_string(&l0).unwrap(), "skeleton");

        // Editing a source file must rebuild L0 to reflect the new symbol.
        fs::write(root.join("src/a.rs"), "pub fn renamed_fn() {}\n").unwrap();
        let _edited = engine.index_worktree(&root).await.unwrap();
        assert_eq!(engine.l0_rebuild_count.load(Ordering::Relaxed), after_repair + 1);
        assert!(fs::read_to_string(&l0).unwrap().contains("renamed_fn"));

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn overlay_lock_does_not_block_warm_impact() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("repo");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(root.join("src/dto.rs"), "pub fn greet() -> i32 { 1 }\n").unwrap();
        fs::write(
            root.join("src/lib.rs"),
            "pub mod dto;\nuse crate::dto::greet;\npub fn caller() -> i32 { greet() }\n",
        )
        .unwrap();

        let engine = OlemEngine::open_with_db(&root, root.join("olem.db")).unwrap();
        let _ = engine.ensure_semantic_snapshots(&root).await.unwrap();

        let wt = discover_repo(&root);
        let overlay_lock = worktree_overlay_lock(&wt.worktree_root);
        let _overlay_guard = overlay_lock.lock().await;

        let impact = tokio::time::timeout(
            Duration::from_secs(5),
            engine.impact(ImpactRequest {
                worktree_root: Some(root.clone()),
                symbols: vec!["greet".into()],
                paths: vec!["src/dto.rs".into()],
                ..Default::default()
            }),
        )
        .await
        .expect("warm impact must not block on worktree_overlay_lock")
        .unwrap();
        assert!(
            impact
                .exact_edges
                .iter()
                .chain(impact.inferred_edges.iter())
                .any(|e| e.to_symbol == "greet"),
            "exact={:?}, inferred={:?}",
            impact.exact_edges,
            impact.inferred_edges
        );
        drop(_overlay_guard);
        engine.shutdown().await;
    }
}
