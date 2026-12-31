use super::*;
use olem_proto::SegmentedSemanticGraph;
use olem_proto::file_meta::{FileMetaIdentity, extract_file_meta_identity};
use olem_proto::impact_query::first_hop_callers;
use std::sync::LazyLock;

impl olem_verify::mutation::CachedOutlines for ExploreRuntimeMetrics {
    fn visit(
        &self,
        path: &Path,
        hash: &str,
        grammar: GrammarId,
        on_hit: &mut dyn FnMut(olem_verify::mutation::CachedOutline<'_>),
    ) {
        // Take short-lived references only. Never wait for an ongoing explore,
        // load a document or populate the outline cache during verification.
        let Some(spans) = self
            .span_cache
            .try_lock()
            .and_then(|mut cache| cache.get_if(&(hash.into(), grammar), |_| true))
        else {
            return;
        };
        let digest = blake3::Hash::from_hex(hash).expect("snapshot content hash");
        let Some(doc) = self
            .doc_cache
            .try_lock()
            .and_then(|mut cache| cache.get_doc(path, *digest.as_bytes()))
        else {
            return;
        };
        on_hit(olem_verify::mutation::CachedOutline {
            text: &doc.text,
            offsets: &doc.line_offsets,
            spans: &spans,
        });
    }
}

const SEMANTIC_FULL_LOAD_MAX_ITEMS: usize = 200_000;
// Below this size the store also builds a compact recovery copy. Avoid
// scheduling a second blocking task for such small snapshots.
const PARALLEL_IMPACT_THRESHOLD: usize = 4_096;
const SEMANTIC_MEM_CACHE_MAX_BYTES: usize = 64 * 1024 * 1024;
const INDEX_BATCH_BYTES: usize = 8 * 1024 * 1024;
const INDEX_BATCH_FILES: usize = 128;
const INDEX_MANIFEST_VERSION: u32 = 1;
// Persistent AST payloads depend on the outline/parser implementation. Keep this
// version in the cache key so a release with changed parsing rules cannot reuse
// an older payload for the same source bytes.
const INDEX_AST_CACHE_VERSION: u32 = 1;

pub(super) fn index_ast_grammar_id(grammar: GrammarId) -> String {
    format!("{}@ast-v{INDEX_AST_CACHE_VERSION}", grammar.as_str())
}

// A projected snapshot can be dropped as soon as the call finishes. Weak
// references keep its allocation identity unique without retaining the edges.
pub(super) struct ImpactGraph {
    inputs: Vec<Weak<SemanticIndexSnapshot>>,
    graph: Arc<CsrSemanticGraph>,
}

impl ImpactGraph {
    fn build(snapshots: &[Arc<SemanticIndexSnapshot>]) -> Self {
        Self {
            inputs: snapshots.iter().map(Arc::downgrade).collect(),
            graph: Arc::new(CsrSemanticGraph::from_snapshots(
                snapshots.iter().map(Arc::as_ref),
            )),
        }
    }

    fn matches(&self, snapshots: &[Arc<SemanticIndexSnapshot>]) -> bool {
        self.inputs.len() == snapshots.len()
            && self
                .inputs
                .iter()
                .zip(snapshots)
                .all(|(old, new)| old.as_ptr() == Arc::as_ptr(new))
    }
}

type SemanticCacheKey = (String, String);
type SemanticBuilderFn = fn(&Path, &str) -> Result<Option<SemanticIndexSnapshot>>;

pub(super) type SemanticMemoryCache = ByteLru<SemanticCacheKey, SemanticIndexSnapshot>;

fn semantic_snapshot_bytes(s: &SemanticIndexSnapshot, key: &SemanticCacheKey) -> usize {
    key.0.capacity()
        + key.1.capacity()
        + std::mem::size_of::<(SemanticCacheKey, CacheEntry<SemanticIndexSnapshot>)>() * 2
        + std::mem::size_of::<SemanticIndexSnapshot>()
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

// Each writer holds its worktree lock through publication, even if its caller disconnects.
static OVERLAY_LOCKS: LazyLock<Mutex<KeyedAsyncLocks>> = LazyLock::new(Mutex::default);
static SEMANTIC_LOCKS: LazyLock<Mutex<KeyedAsyncLocks>> = LazyLock::new(Mutex::default);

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

// Index manifests store the OS file type bits on Unix and 0444/0644 on Windows.
// Snapshot manifests only store the permission bits or the readonly flag.
fn index_file_identity(path: &Path, meta: &fs::Metadata) -> Option<FileMetaIdentity> {
    let identity = extract_file_meta_identity(path, meta)?;
    #[cfg(unix)]
    let mode = std::os::unix::fs::MetadataExt::mode(meta);
    #[cfg(not(unix))]
    let mode = if meta.permissions().readonly() {
        0o444
    } else {
        0o644
    };
    Some(FileMetaIdentity { mode, ..identity })
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct IndexedFile {
    identity: Option<FileMetaIdentity>,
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
    size: u64,
    grammar: GrammarId,
    cached: Option<IndexedFile>,
}

struct PreparedIndexFile {
    rel: String,
    file: IndexedFile,
    bytes: Option<Vec<u8>>,
}

fn scan_index_candidates(root: &Path, manifest: &IndexManifest) -> Result<Vec<IndexCandidate>> {
    let mut files = Vec::new();
    for entry in olem_graph::map::repo_files(root, root, None, true) {
        let (_, path) =
            entry.with_context(|| format!("stage=index_walk root={}", root.display()))?;
        if is_sensitive_path(&path) {
            continue;
        }
        let meta = fs::symlink_metadata(&path)
            .with_context(|| format!("stage=index_stat path={}", path.display()))?;
        anyhow::ensure!(
            meta.is_file(),
            "stage=index_stat path={} no longer a regular file",
            path.display()
        );
        let identity = index_file_identity(&path, &meta);
        let rel = olem_proto::git::slash_path(path.strip_prefix(root).unwrap_or(&path));
        let grammar = GrammarId::from_path(&path);
        let cached = manifest
            .files
            .get(&rel)
            .filter(|old| identity.is_some() && old.identity == identity && old.grammar == grammar)
            .cloned();
        files.push(IndexCandidate {
            rel,
            size: meta.len(),
            grammar,
            cached,
        });
    }
    files.sort_unstable_by(|a, b| a.rel.cmp(&b.rel));
    Ok(files)
}

fn read_index_file(
    path: &Path,
    rel: String,
    grammar: GrammarId,
    retain_bytes: usize,
) -> Result<PreparedIndexFile> {
    use std::io::Read as _;
    let path_before = fs::symlink_metadata(path)?;
    anyhow::ensure!(path_before.is_file(), "index input is not a regular file");
    let mut input = fs::File::open(path)?;
    let before = index_file_identity(path, &input.metadata()?);
    let mut bytes = Vec::new();
    (&mut input)
        .take(retain_bytes.saturating_add(1) as u64)
        .read_to_end(&mut bytes)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(&bytes);
    let bytes = if bytes.len() > retain_bytes {
        hasher.update_reader(input.by_ref())?;
        None
    } else {
        Some(bytes)
    };
    let after = index_file_identity(path, &input.metadata()?);
    let path_after = fs::symlink_metadata(path)?;
    let now_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    anyhow::ensure!(
        path_after.is_file()
            && before == after
            && before == index_file_identity(path, &path_before)
            && before == index_file_identity(path, &path_after),
        "file changed during indexing"
    );
    let identity = before.filter(|id| id.mtime_secs.max(id.ctime_secs).saturating_add(2) <= now_s);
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

fn prepare_index_batch(
    root: &Path,
    candidates: Vec<IndexCandidate>,
) -> Result<Vec<PreparedIndexFile>> {
    let mut remaining = INDEX_BATCH_BYTES;
    candidates
        .into_iter()
        .map(|candidate| {
            if let Some(file) = candidate.cached {
                return Ok(PreparedIndexFile {
                    rel: candidate.rel,
                    file,
                    bytes: None,
                });
            }
            let path = root.join(&candidate.rel);
            let prepared = read_index_file(&path, candidate.rel, candidate.grammar, remaining)
                .with_context(|| format!("stage=index_read path={}", path.display()))?;
            remaining -= prepared.bytes.as_ref().map_or(0, Vec::len);
            Ok(prepared)
        })
        .collect()
}

fn parse_index_file(
    root: &Path,
    mut input: PreparedIndexFile,
) -> Result<(String, IndexedFile, Vec<u8>)> {
    if input.bytes.is_none() {
        let path = root.join(&input.rel);
        input = read_index_file(&path, input.rel, input.file.grammar, usize::MAX)
            .with_context(|| format!("stage=index_read path={}", path.display()))?;
    }
    let text = DecodedFile::decode_text(input.bytes.as_ref().expect("retained index bytes"));
    let outline = extract_outline(&input.rel, input.file.grammar, &text);
    let blob = serde_json::to_vec(&outline)
        .with_context(|| format!("stage=index_outline file={}", input.rel))?;
    Ok((input.rel, input.file, blob))
}

enum IndexRead {
    Empty,
    Calls(Arc<SegmentedSemanticGraph>),
    Full(Arc<SemanticIndexSnapshot>),
    Projection(SemanticIndexSnapshot, Arc<SegmentedSemanticGraph>),
}

struct SemanticRefreshCtx<'a> {
    calls: bool,
    prebuild_csr: bool,
    headers: HashMap<String, (String, String, usize)>,
    canon_root: &'a Path,
    wt_id: &'a str,
    empty_hash: &'a str,
    symbols: &'a [String],
    paths: &'a [String],
}

struct SemanticInputs {
    freshness: olem_graph::IndexFreshness,
    source_versions: [olem_graph::SourceVersions; 2],
    snapshots: Vec<Arc<SemanticIndexSnapshot>>,
    prev_exports: Vec<ExportedSymbolSig>,
    graphs: Vec<Arc<SegmentedSemanticGraph>>,
    projected: Vec<(usize, Arc<SegmentedSemanticGraph>)>,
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
        let started_ms = olem_proto::now_epoch_ms();
        let (root, vresp) = self.verify_before_fix_clues(&req).await?;
        self.record_verify_outcome_for_fix_clues(&root, &req.changed_files, &vresp, started_ms)
            .await;
        Ok(vresp)
    }

    // For tracked operations, the receipt transaction selects the winning attempt
    // before recording fix clues. Standalone verification can record them immediately.
    pub(crate) async fn verify_before_fix_clues(
        &self,
        req: &VerifyRequest,
    ) -> Result<(PathBuf, VerifyResponse)> {
        let root = self.resolve_root(req.worktree_root.as_ref())?;
        let vresp = olem_verify::run_verify_with_outlines(
            &root,
            req,
            &self.store,
            self.explore_metrics.clone(),
        )
        .await?;
        Ok((root, vresp))
    }

    pub(super) async fn record_verify_outcome_for_fix_clues(
        &self,
        root: &Path,
        changed_files: &[String],
        vresp: &VerifyResponse,
        started_ms: u64,
    ) {
        if vresp.tainted_by_concurrent_edit
            || vresp.zero_tests_executed
            || vresp.blocked_by_requirements()
        {
            return;
        }
        // A successful command or a skipped suite is not evidence that a
        // previous failure was fixed. Free-form coverage warnings cannot be
        // mapped back to individual changed files safely.
        if vresp.passed
            && (!vresp.commands_succeeded
                || !vresp.uncovered_scope.is_empty()
                || vresp.executed_test_count.is_none_or(|count| count == 0)
                || !matches!(
                    vresp.verified_scope,
                    olem_proto::VerifiedCoverage::FullSuite
                        | olem_proto::VerifiedCoverage::AffectedTargets
                ))
        {
            return;
        }
        let wt = discover_repo(root);
        let warn = |stage: &str, err: anyhow::Error| {
            let reason = redact_secrets(&err.to_string()).0;
            olem_proto::log_daemon_event(
                "warn",
                "verify_history_write_failed",
                &format!(
                    "stage={stage} worktree={} error={}",
                    wt.worktree_id,
                    truncate_chars(&reason, 200, "…")
                ),
            );
        };
        if vresp.passed {
            if let Err(err) = self
                .store
                .resolve_pending_failures(
                    &wt.worktree_id,
                    changed_files.to_vec(),
                    vresp.executed_targets.clone(),
                    vresp.verified_scope,
                    started_ms,
                )
                .await
            {
                warn("resolve_failures", err);
            }
            return;
        }
        let err_sig = extract_redacted_error_signature(&vresp.output);
        for (sym, file) in extract_failure_symbols(root, changed_files, &vresp.output)
            .into_iter()
            .take(8)
        {
            if let Err(err) = self
                .store
                .record_pending_failure(&wt.worktree_id, sym, file, err_sig.clone())
                .await
            {
                warn("record_failure", err);
            }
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
        let inputs = self
            .prepare_impact_semantic_inputs(discover_repo(root), &[], &[], false)
            .await?;
        if let Some(issue) = inputs
            .snapshots
            .iter()
            .find_map(|s| s.parse_issue.as_deref())
        {
            anyhow::bail!("{issue}");
        }
        Ok((inputs.snapshots, inputs.prev_exports))
    }

    async fn prepare_impact_semantic_inputs(
        &self,
        wt: RepoIdentity,
        symbols: &[String],
        paths: &[String],
        calls: bool,
    ) -> Result<SemanticInputs> {
        let (engine, symbols, paths) = (self.clone(), symbols.to_vec(), paths.to_vec());
        tokio::spawn(async move {
            let lock = weak_async_lock(&mut SEMANTIC_LOCKS.lock(), wt.worktree_id.as_str(), 0);
            let _guard = lock.lock().await;
            engine
                .prepare_impact_semantic_inputs_locked(wt, &symbols, &paths, calls)
                .await
        })
        .await?
    }

    async fn refresh_semantic_index(
        &self,
        ctx: &SemanticRefreshCtx<'_>,
        lang: &'static str,
        (cfg, tree): (String, String),
        build: SemanticBuilderFn,
    ) -> Result<(IndexRead, Vec<ExportedSymbolSig>)> {
        let id = ctx.wt_id;
        let key = (id.to_owned(), lang.to_owned());
        let previous = async |stage: &'static str| {
            self.store
                .load_latest_semantic_exports(id, lang)
                .await
                .with_context(|| format!("stage={stage} lang={lang} worktree={id}"))
        };
        let header = ctx.headers.get(lang).cloned();
        // A damaged graph for the same revision can be rebuilt from source. After
        // an edit, only the stored version can supply the previous signatures.
        let need_previous = !ctx.calls
            && lang != "scip"
            && header
                .as_ref()
                .is_some_and(|(saved_cfg, saved_tree, _)| saved_cfg != &cfg || saved_tree != &tree);
        if tree == ctx.empty_hash {
            let removed = if let Some((_, saved, _)) = header
                && saved != tree
            {
                let exports = if need_previous {
                    previous("previous_exports_before_clear").await?
                } else {
                    Vec::new()
                };
                self.store
                    .save_semantic_index(SemanticIndexSnapshot {
                        parse_issue: None,
                        worktree_id: id.to_owned(),
                        lang: lang.to_owned(),
                        config_hash: cfg,
                        tree_stamp: tree,
                        edges: Vec::new(),
                        exports: Vec::new(),
                    })
                    .await
                    .with_context(|| format!("saving empty {lang} index after source removal"))?;
                exports
            } else {
                Vec::new()
            };
            self.semantic_mem_cache.lock().remove(&key);
            return Ok((IndexRead::Empty, removed));
        }

        let project = |dirty| {
            self.store.query_semantic_impact_subgraph(
                id,
                lang,
                (&cfg, &tree),
                ctx.symbols.to_vec(),
                ctx.paths.to_vec(),
                dirty,
            )
        };
        let remember = |snapshot: Arc<SemanticIndexSnapshot>| {
            let bytes = semantic_snapshot_bytes(&snapshot, &key);
            self.semantic_mem_cache.lock().insert(
                key.clone(),
                Arc::clone(&snapshot),
                bytes,
                usize::MAX,
                SEMANTIC_MEM_CACHE_MAX_BYTES,
            );
            IndexRead::Full(snapshot)
        };
        let mut before_delta = None;
        let read_graph = async || {
            let graph = self
                .store
                .load_call_graph(id, lang, &cfg, &tree)
                .await?
                .with_context(|| {
                    format!("stage=call_graph lang={lang} revision changed during query")
                })?;
            anyhow::Ok((IndexRead::Calls(graph), Vec::new()))
        };
        if let Some((saved_cfg, saved_tree, size)) = header
            && saved_cfg == cfg
        {
            if saved_tree == tree {
                if size == 0 {
                    return Ok((IndexRead::Empty, Vec::new()));
                }
                if ctx.calls {
                    if let Some(graph) = semantic_read_or_miss(
                        self.store.load_call_graph(id, lang, &cfg, &tree).await,
                        lang,
                        "call_graph",
                        id,
                    ) {
                        return Ok((IndexRead::Calls(graph), Vec::new()));
                    }
                } else {
                    if let Some(hit) = self
                        .semantic_mem_cache
                        .lock()
                        .get_if(&key, |s| s.config_hash == cfg && s.tree_stamp == tree)
                    {
                        return Ok((IndexRead::Full(hit), Vec::new()));
                    }
                    let large = size > SEMANTIC_FULL_LOAD_MAX_ITEMS;
                    if (large || !ctx.symbols.is_empty() || !ctx.paths.is_empty())
                        && let Some((sub, graph)) =
                            semantic_read_or_miss(project(Vec::new()).await, lang, "subgraph", id)
                    {
                        return Ok((IndexRead::Projection(sub, graph), Vec::new()));
                    }
                    if !large
                        && let Some(hit) = semantic_read_or_miss(
                            self.store.load_semantic_index(id, lang, &cfg, &tree).await,
                            lang,
                            "load",
                            id,
                        )
                    {
                        return Ok((remember(Arc::new(hit)), Vec::new()));
                    }
                }
            } else if lang == "rust" {
                let (cfg, tree) = (cfg.clone(), tree.clone());
                let root = ctx.canon_root.to_path_buf();
                let worktree_id = id.to_owned();
                let delta = olem_proto::spawn_blocking_with_disk_io(move || {
                    olem_graph::try_index_rust_worktree_delta(
                        &root,
                        &worktree_id,
                        &cfg,
                        &saved_tree,
                        &tree,
                    )
                })
                .await??;
                if let Some(delta) = delta {
                    let touched = delta
                        .dirty_files
                        .iter()
                        .chain(&delta.removed_files)
                        .cloned()
                        .collect();
                    if let Some(exports) = semantic_read_or_miss(
                        self.store.apply_semantic_delta(delta).await,
                        lang,
                        "delta",
                        id,
                    ) {
                        self.semantic_mem_cache.lock().remove(&key);
                        if ctx.calls {
                            return read_graph().await;
                        }
                        if let Some((sub, graph)) =
                            semantic_read_or_miss(project(touched).await, lang, "subgraph", id)
                        {
                            return Ok((IndexRead::Projection(sub, graph), exports));
                        }
                        // A retry now reads the new revision. Keep the pre-commit exports.
                        before_delta = Some(exports);
                    }
                }
            }
        }

        let prior = match before_delta {
            _ if !need_previous => Vec::new(),
            Some(exports) => exports,
            None => previous("previous_exports").await?,
        };
        let root = ctx.canon_root.to_path_buf();
        let worktree_id = id.to_owned();
        let Some(fresh) =
            olem_proto::spawn_blocking_with_disk_io(move || build(&root, &worktree_id)).await??
        else {
            return Ok((IndexRead::Empty, prior));
        };
        if fresh.parse_issue.is_some() {
            // Keep positive evidence for this request. Leave the last complete
            // revision untouched and do not infer removals from missing exports.
            let partial = if ctx.calls {
                let graph = tokio::task::spawn_blocking(move || {
                    SegmentedSemanticGraph::from_indexed_snapshots(&[fresh])
                })
                .await?;
                IndexRead::Calls(Arc::new(graph))
            } else {
                IndexRead::Full(Arc::new(fresh))
            };
            return Ok((partial, Vec::new()));
        }
        let fresh = Arc::new(fresh);
        let size = fresh.edges.len() + fresh.exports.len();
        let save = self.store.save_semantic_index_shared(Arc::clone(&fresh));
        // A single full snapshot is already the complete input to impact.
        // Build its read-only CSR while the store encodes the file segments.
        // Keep both tasks inside the refresh lock and await the write as usual.
        let saved = if ctx.prebuild_csr
            && size > PARALLEL_IMPACT_THRESHOLD
            && size <= SEMANTIC_FULL_LOAD_MAX_ITEMS
        {
            let input = Arc::clone(&fresh);
            let (saved, built) = tokio::join!(
                save,
                tokio::task::spawn_blocking(move || ImpactGraph::build(&[input]))
            );
            *self.impact_csr_cache.lock() = Some(built?);
            saved
        } else {
            save.await
        };
        if !ctx.calls && size <= SEMANTIC_FULL_LOAD_MAX_ITEMS {
            if let Err(err) = saved {
                olem_proto::log_daemon_event(
                    "warn",
                    "semantic_index_persist_failed",
                    &format!("worktree={id} lang={lang} error={err:#}"),
                );
            }
            if size > 0 {
                return Ok((remember(fresh), prior));
            }
        } else {
            saved?;
        }
        self.semantic_mem_cache.lock().remove(&key);
        if size == 0 {
            return Ok((IndexRead::Empty, prior));
        }
        if ctx.calls {
            return read_graph().await;
        }
        drop(fresh);
        olem_proto::release_process_freed_memory();
        let (sub, graph) = project(Vec::new())
            .await
            .with_context(|| format!("stage=semantic_reload worktree={id} lang={lang}"))?
            .with_context(|| {
                format!(
                    "stage=semantic_reload worktree={id} lang={lang}: index missing after rebuild"
                )
            })?;
        Ok((IndexRead::Projection(sub, graph), prior))
    }

    async fn prepare_impact_semantic_inputs_locked(
        &self,
        wt: RepoIdentity,
        symbols: &[String],
        paths: &[String],
        calls: bool,
    ) -> Result<SemanticInputs> {
        let wt_id = wt.worktree_id;
        let root = wt.worktree_root.clone();
        let all = olem_proto::spawn_blocking_with_disk_io(move || AllSemanticStamps::load(&root))
            .await??;
        let empty_hash = blake3::hash(b"").to_hex();
        let prebuild_csr = !calls
            && (!symbols.is_empty() || !paths.is_empty())
            && [
                &all.rust,
                &all.ts,
                &all.go,
                &all.java,
                &all.python,
                &all.cpp,
                &all.gdscript,
                &all.php,
                &all.scip,
            ]
            .iter()
            .filter(|s| s.1 != empty_hash.as_str())
            .count()
                == 1;
        let ctx = SemanticRefreshCtx {
            calls,
            prebuild_csr,
            headers: self.store.semantic_snapshot_headers(&wt_id).await?,
            canon_root: &wt.worktree_root,
            wt_id: &wt_id,
            empty_hash: &empty_hash,
            symbols,
            paths,
        };
        // Build the two expensive indexes concurrently. Merge in language order.
        let (rust, ts) = tokio::join!(
            self.refresh_semantic_index(&ctx, "rust", all.rust, |r, id| index_rust_worktree(r, id)
                .map(Some)),
            self.refresh_semantic_index(&ctx, "typescript", all.ts, |r, id| {
                index_typescript_worktree(r, id).map(Some)
            })
        );
        let mut snapshots = Vec::new();
        let mut prev_exports = Vec::new();
        let mut projected = Vec::new();
        let mut graphs = Vec::new();
        let mut append = |(read, exports): (IndexRead, Vec<ExportedSymbolSig>)| {
            prev_exports.extend(exports);
            match read {
                IndexRead::Empty => {}
                IndexRead::Calls(graph) => graphs.push(graph),
                IndexRead::Full(data) => snapshots.push(data),
                IndexRead::Projection(sub, graph) => {
                    projected.push((snapshots.len(), graph));
                    snapshots.push(Arc::new(sub));
                }
            }
        };
        append(rust?);
        append(ts?);
        let specs: [(&str, _, SemanticBuilderFn); 7] = [
            ("go", all.go, |r, id| index_go_worktree(r, id).map(Some)),
            ("java", all.java, |r, id| {
                index_java_worktree(r, id).map(Some)
            }),
            ("python", all.python, |r, id| {
                index_python_worktree(r, id).map(Some)
            }),
            ("cpp", all.cpp, |r, id| index_cpp_worktree(r, id).map(Some)),
            ("gdscript", all.gdscript, |r, id| {
                index_gdscript_worktree(r, id).map(Some)
            }),
            ("php", all.php, |r, id| index_php_worktree(r, id).map(Some)),
            ("scip", all.scip, index_external_scip_worktree),
        ];
        for (lang, stamps, build) in specs {
            append(
                self.refresh_semantic_index(&ctx, lang, stamps, build)
                    .await?,
            );
        }
        Ok(SemanticInputs {
            freshness: all.freshness,
            source_versions: all.source_versions,
            snapshots,
            prev_exports,
            graphs,
            projected,
        })
    }

    pub async fn impact(&self, req: ImpactRequest) -> Result<ImpactResponse> {
        anyhow::ensure!(
            req.line != Some(0),
            "[E_INVALID_LINE] line starts at 1, or omit it to skip slicing"
        );
        let root = self.resolve_root(req.worktree_root.as_ref())?;
        let wt = discover_repo(&root);
        req.validate_calls()?;
        if req.cochange_only {
            return olem_proto::spawn_blocking_with_disk_io(move || {
                let mut warnings = Vec::new();
                let co_changes = olem_graph::cochange::compute_cochanges_with_warnings(
                    &root,
                    &req.paths,
                    &mut warnings,
                )?;
                Ok(ImpactResponse {
                    co_changes,
                    warnings,
                    ..Default::default()
                })
            })
            .await?;
        }
        let worktree_id = wt.worktree_id.clone();
        let SemanticInputs {
            freshness,
            source_versions,
            mut snapshots,
            prev_exports,
            graphs,
            projected,
        } = self
            .prepare_impact_semantic_inputs(
                wt,
                &req.symbols,
                &req.paths,
                req.calls.is_some() || req.changes.is_some(),
            )
            .await?;
        if let Some(scope) = req.changes {
            return olem_proto::spawn_blocking_with_disk_io(move || {
                Ok(ImpactResponse {
                    revision: Some(Box::new(olem_proto::ChangeSnapshot::collect(
                        &graphs, scope,
                    )?)),
                    ..Default::default()
                })
            })
            .await?;
        }
        if req.calls.is_some() {
            return olem_proto::spawn_blocking_with_disk_io(move || {
                olem_graph::calls::query_calls(
                    &root,
                    graphs,
                    &req,
                    &freshness,
                    olem_firewall::redact_secrets_keep_lines,
                )
            })
            .await?;
        }

        let csr_cache = Arc::clone(&self.impact_csr_cache);

        let (mut resp, req, root, cross_language_hop_limit_reached) = olem_proto::spawn_blocking_with_disk_io(move || {
            let mut hop_limit = false;
            let csr = if !projected.is_empty() || snapshots.iter().any(|s| s.parse_issue.is_some()) {
                // Projections have request-local identities. Reuse this CSR for
                // the final traversal unless a different language adds edges.
                let mut csr = CsrSemanticGraph::from_snapshots(snapshots.iter().map(Arc::as_ref));
                let count = snapshots.len();
                if !projected.is_empty()
                    && count > 1
                    && (!req.symbols.is_empty() || !req.paths.is_empty())
                {
                    let callers = first_hop_callers(&csr, &req.symbols, &req.paths);
                    if callers.len() > 1_024 {
                        hop_limit = true;
                        olem_proto::log_daemon_event(
                            "warn",
                            "impact_cross_language_hop_limit",
                            &format!(
                                "worktree={} caller_pairs={} limit=1024; cross-language second-hop lookup skipped",
                                snapshots[0].worktree_id, callers.len()
                            ),
                        );
                    } else if !callers.is_empty() {
                        for (index, graph) in projected {
                            let s = &snapshots[index];
                            if let Some(sub) = graph.query_second_hop_batch(
                                &s.worktree_id, &s.lang, &s.config_hash, &s.tree_stamp,
                                &callers, req.symbols.len() > 1,
                            ) {
                                snapshots.push(Arc::new(sub));
                            }
                        }
                    }
                    if count != snapshots.len() {
                        csr = CsrSemanticGraph::from_snapshots(snapshots.iter().map(Arc::as_ref));
                    }
                }
                Arc::new(csr)
            } else if let Some(cached) = csr_cache.lock().as_ref()
                && cached.matches(&snapshots)
            {
                Arc::clone(&cached.graph)
            } else {
                let built = ImpactGraph::build(&snapshots);
                let graph = Arc::clone(&built.graph);
                *csr_cache.lock() = Some(built);
                graph
            };
            let mut resp = analyze_impact_shared_with_csr(
                olem_graph::ImpactInput {
                    worktree_root: &root,
                    snapshots: &snapshots,
                    prev_exports: &prev_exports,
                    symbols: &req.symbols,
                    paths: &req.paths,
                    line: req.line,
                    var: req.var.as_deref(),
                },
                &csr,
                &source_versions,
            )?;
            freshness.annotate(&req, &mut resp);
            anyhow::Ok((resp, req, root, hop_limit))
        })
        .await??;
        if cross_language_hop_limit_reached {
            // A skipped batch may contain an intermediate overload boundary.
            // Direct calls between the selected definitions need no such join.
            resp.call_paths.retain(|path| path.len() == 1);
            resp.analysis
                .as_mut()
                .unwrap()
                .incomplete("cross_language_hop_limit");
            resp.warnings.push(
                "cross-language second-hop caller lookup skipped because more than 1024 caller pairs were found"
                    .into(),
            );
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
        }

        let mut query_syms = BTreeSet::new();
        let mut query_files: BTreeSet<String> = req.paths.iter().cloned().collect();
        let mut scoped_files = BTreeSet::new();
        if let Some(analysis) = resp.analysis.as_ref() {
            for target in &analysis.targets {
                if olem_proto::impact_query::ScopedSymbol::parse(&target.query).is_some() {
                    for candidate in &target.candidates {
                        query_syms.insert(candidate.symbol.clone());
                        scoped_files.insert(candidate.file.as_str());
                    }
                } else {
                    query_syms.insert(target.query.clone());
                }
            }
        }
        query_files.extend(scoped_files.iter().copied().map(str::to_owned));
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
                Some(worktree_id.clone()),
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
                    &format!("worktree={} error={}", worktree_id, truncate_chars(&detail, 200, "…")),
                );
                resp.warnings.push("historical hints unavailable: check the local store (impact_history_query_failed)".into());
                Vec::new()
            });
        resp.historical_hints = raw_hints
            .into_iter()
            .take(2)
            .map(|h| HistoricalFixHint {
                symbol: h.symbol,
                error_sig: truncate_chars(&redact_secrets(&h.error_sig).0, 80, "…"),
                hint: truncate_chars(&redact_secrets(&h.hint).0, 120, "…"),
                match_basis: truncate_chars(&redact_secrets(&h.match_basis).0, 120, "…"),
            })
            .collect();

        if req.run_checks {
            let mut changed: BTreeSet<String> = req.paths.iter().cloned().collect();
            changed.extend(scoped_files.into_iter().map(str::to_owned));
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
            let lock = weak_async_lock(&mut OVERLAY_LOCKS.lock(), wt.worktree_id.as_str(), 0);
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
        let raw = self
            .store
            .kv_get(&manifest_key)
            .await
            .with_context(|| format!("stage=index_manifest_read key={manifest_key}"))?;
        let root_for_walk = canon_root.clone();
        let (scanned, previous) = olem_proto::spawn_blocking_with_disk_io(move || {
            let previous = match raw.as_deref().map(serde_json::from_str::<IndexManifest>) {
                Some(Ok(manifest)) if manifest.version == INDEX_MANIFEST_VERSION => manifest,
                Some(Err(error)) => {
                    olem_proto::log_daemon_event(
                        "warn",
                        "index_manifest_rebuilding",
                        &format!("root={} error={error}", root_for_walk.display()),
                    );
                    IndexManifest::default()
                }
                _ => IndexManifest::default(),
            };
            scan_index_candidates(&root_for_walk, &previous).map(|scanned| (scanned, previous))
        })
        .await??;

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
            let prepared =
                olem_proto::spawn_blocking_with_disk_io(move || prepare_index_batch(&root, batch))
                    .await??;
            let keys = prepared
                .iter()
                .filter(|f| f.file.grammar.is_primary_code())
                .map(|f| (f.file.hash.clone(), index_ast_grammar_id(f.file.grammar)))
                .collect();
            let existing = self.store.ast_exists_batch(keys).await?;
            let mut misses = Vec::new();
            for file in prepared {
                if file.file.grammar.is_primary_code() {
                    let key = (
                        file.file.hash.clone(),
                        index_ast_grammar_id(file.file.grammar),
                    );
                    if !existing.contains(&key) {
                        misses.push(file);
                        continue;
                    }
                    cached_reused += 1;
                }
                live_map.insert(file.rel, file.file);
            }
            if !misses.is_empty() {
                let root = canon_root.clone();
                let parsed = olem_proto::spawn_blocking_with_disk_io(move || {
                    let io_bucket = olem_proto::current_disk_io_bucket();
                    misses
                        .into_par_iter()
                        .map(|f| {
                            let _io_guard = olem_proto::attach_disk_io_bucket(io_bucket.clone());
                            parse_index_file(&root, f)
                        })
                        .collect::<Result<Vec<_>>>()
                })
                .await??;
                let mut blobs = Vec::with_capacity(parsed.len());
                for (rel, file, blob) in parsed {
                    newly_parsed += 1;
                    blobs.push((file.hash.clone(), index_ast_grammar_id(file.grammar), blob));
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
                grammar_id: index_ast_grammar_id(f.grammar),
                is_deleted: false,
            })
            .collect();
        let current = self.store.load_worktree_overlay(&wt.worktree_id).await?;
        let base = if current.is_none() && wt.worktree_id != self.repo.worktree_id {
            self.store
                .load_worktree_overlay(&self.repo.worktree_id)
                .await?
        } else {
            None
        };
        let removed: BTreeSet<&str> = current
            .as_ref()
            .or(base.as_ref())
            .into_iter()
            .flat_map(|record| &record.entries)
            .filter(|entry| !entry.is_deleted && !live_map.contains_key(&entry.rel_path))
            .map(|entry| entry.rel_path.as_str())
            .collect();
        let deleted_masked = removed.len();
        overlay_entries.extend(removed.into_iter().map(|rel| OverlayFileEntry {
            rel_path: rel.to_owned(),
            blake3_hash: String::new(),
            grammar_id: "deleted".to_string(),
            is_deleted: true,
        }));
        let overlay_changed = current.is_none_or(|record| {
            record.base_commit != base_commit || record.entries != overlay_entries
        });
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
        let expected_l0_hash = previous.l0_cache_hash;
        let repo = wt.clone();
        let l0_rebuilds = Arc::clone(&self.l0_rebuild_count);
        let (l0_rebuilt, next_l0_hash) = olem_proto::spawn_blocking_with_disk_io(move || {
            if can_skip_l0
                && let Some(ref expected) = expected_l0_hash
                && repo.l0_stamp_path().is_file()
                && let Ok(bytes) = fs::read(repo.l0_cache_path())
                && blake3::hash(&bytes).to_hex().as_str() == expected
            {
                return (false, expected_l0_hash);
            }
            l0_rebuilds.fetch_add(1, Ordering::Relaxed);
            let root = &repo.worktree_root;
            let l0 = build_l0_map(
                root,
                olem_graph::map::DEFAULT_L0_MAX_BYTES,
                olem_graph::map::DEFAULT_L0_BUDGET_MS,
            );
            let stamp = compute_worktree_l0_stamp(root, &repo.git_dir);
            if let Err(error) = repo.write_l0_cache(&l0.rendered, stamp.as_deref()) {
                olem_proto::log_daemon_event(
                    "warn",
                    "index_worktree_l0_write_failed",
                    &format!("{error:#}"),
                );
                return (true, None);
            }
            (
                true,
                stamp.map(|_| blake3::hash(l0.rendered.as_bytes()).to_hex().to_string()),
            )
        })
        .await
        .context("stage=index_l0 worker failed")?;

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
