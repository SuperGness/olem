mod snapshot;

use super::explore_hints::{MissHint, miss_note, regex_probe, widen_query};
use super::*;
use olem_graph::outline::{
    SymbolSpan, Tree, build_bounded_line_offsets, collect_symbol_spans_with_tree,
    extract_outline_from_spans, find_import_block_span_with_tree, find_symbol_spans_in,
    leading_attributed_start_byte_with_offsets,
};
use olem_graph::parse_tree;
use olem_proto::MAX_EXPLORE_FILE_BYTES;
use olem_proto::git_snapshot::{SourceSnapshot, normalize_path};
use std::io::Read;

const MAX_EXPLORE_DOCUMENT_BYTES: usize = 128 * 1024 * 1024;
const DEFAULT_EXPLORE_DEADLINE: Duration = Duration::from_secs(30);
const MAX_EXPLORE_FALLBACK_BUDGET: Duration = Duration::from_secs(4);
const MIN_PARTIAL_HIT_LINES: usize = 8;
const OUTLINE_DIR_MAX_FILES: usize = 12;
const OUTLINE_DIR_MAX_DEPTH: usize = 3;
const OUTLINE_DIR_LISTED_NAMES: usize = 8;
const REDIRECT_MAX_FILES: usize = 12;
const REDIRECT_MAX_DEFS: usize = 5;
const AUTO_SLICE_NEAR_FULL_NUMERATOR: usize = 4;
const AUTO_SLICE_NEAR_FULL_DENOMINATOR: usize = 5;

struct DeadlineWatchdog {
    task: tokio::task::JoinHandle<()>,
    cancelled: Arc<AtomicBool>,
}

impl DeadlineWatchdog {
    fn arm(
        deadline: Instant,
        user_cancel: Option<Arc<AtomicBool>>,
        cancelled: Arc<AtomicBool>,
    ) -> Self {
        let signal = Arc::clone(&cancelled);
        let deadline = tokio::time::Instant::from_std(deadline);
        let task = tokio::spawn(async move {
            if let Some(user_cancel) = user_cancel {
                while !user_cancel.load(Ordering::Relaxed) {
                    let now = tokio::time::Instant::now();
                    if now >= deadline {
                        break;
                    }
                    tokio::time::sleep_until((now + Duration::from_millis(50)).min(deadline)).await;
                }
            } else {
                tokio::time::sleep_until(deadline).await;
            }
            signal.store(true, Ordering::Relaxed);
        });
        Self { task, cancelled }
    }
}

impl Drop for DeadlineWatchdog {
    fn drop(&mut self) {
        // Dropping a Tokio join handle does not stop a running blocking search.
        self.cancelled.store(true, Ordering::Relaxed);
        self.task.abort();
    }
}

pub(super) struct ExploreDocument {
    core: Arc<CachedDocCore>,
    trees: Mutex<HashMap<GrammarId, Option<Arc<Tree>>>>,
    symbol_spans: Mutex<HashMap<GrammarId, Arc<Vec<SymbolSpan>>>>,
    metrics: Arc<ExploreRuntimeMetrics>,
}

impl std::ops::Deref for ExploreDocument {
    type Target = CachedDocCore;

    fn deref(&self) -> &Self::Target {
        &self.core
    }
}

impl ExploreDocument {
    fn from_core(core: Arc<CachedDocCore>, metrics: Arc<ExploreRuntimeMetrics>) -> Self {
        Self {
            core,
            trees: Mutex::new(HashMap::new()),
            symbol_spans: Mutex::new(HashMap::new()),
            metrics,
        }
    }

    fn index_source(
        text: String,
        raw_hash: blake3::Hash,
        metrics: &ExploreRuntimeMetrics,
    ) -> Result<Arc<DecodedSource>> {
        let line_offsets = build_bounded_line_offsets(&text, MAX_EXPLORE_DOCUMENT_BYTES)?;
        let cr_count = text.as_bytes().iter().filter(|&&b| b == b'\r').count();
        metrics.files_decoded.fetch_add(1, Ordering::Relaxed);
        Ok(Arc::new(DecodedSource {
            text,
            hash: raw_hash.to_hex().to_string(),
            line_offsets,
            cr_count,
        }))
    }

    pub fn line_count(&self) -> usize {
        self.line_offsets.len()
    }

    /// Minified bundles and very large files give no useful line-based outline, and parsing them
    /// costs seconds and roughly 40x the file size in memory, so scope hints and the
    /// whole-file-to-outline fallback skip them. Explicit outline requests still parse.
    pub(super) fn worth_implicit_parse(&self) -> bool {
        const MAX_BYTES: usize = 8 * 1024 * 1024;
        const MIN_BYTES_FOR_LINE_CHECK: usize = 64 * 1024;
        const MAX_AVG_LINE_BYTES: usize = 1024;
        let len = self.text.len();
        len <= MAX_BYTES
            && (len <= MIN_BYTES_FOR_LINE_CHECK
                || len / self.line_count().max(1) <= MAX_AVG_LINE_BYTES)
    }

    pub fn line(&self, index: usize) -> Option<&str> {
        let start = *self.line_offsets.get(index)?;
        let end = self
            .line_offsets
            .get(index + 1)
            .copied()
            .unwrap_or(self.text.len());
        self.text[start..end].lines().next()
    }

    fn raw_bytes(&self, start: usize, end: usize) -> usize {
        let Some(&from) = self.line_offsets.get(start.saturating_sub(1)) else {
            return 0;
        };
        let to = self
            .line_offsets
            .get(end)
            .copied()
            .unwrap_or(self.text.len());
        to.saturating_sub(from)
            + usize::from(end == self.line_count() && !self.text.ends_with('\n'))
    }

    fn tree(&self, grammar: GrammarId) -> Option<Arc<Tree>> {
        self.trees
            .lock()
            .entry(grammar)
            .or_insert_with(|| {
                self.metrics.tree_parses.fetch_add(1, Ordering::Relaxed);
                parse_tree(grammar, &self.text).map(Arc::new)
            })
            .clone()
    }

    fn symbol_spans(&self, grammar: GrammarId) -> Arc<Vec<SymbolSpan>> {
        let mut spans = self.symbol_spans.lock();
        Arc::clone(spans.entry(grammar).or_insert_with(|| {
            let metrics = &self.metrics;
            if let Some(cached) = metrics
                .span_cache
                .lock()
                .get_if(&(self.hash.clone(), grammar), |_| true)
            {
                metrics.span_cache_hits.fetch_add(1, Ordering::Relaxed);
                return cached;
            }
            let parsed = Arc::new(match self.tree(grammar) {
                Some(t) => collect_symbol_spans_with_tree(grammar, &self.text, &t),
                None => olem_graph::collect_symbol_spans(grammar, &self.text),
            });
            metrics
                .span_cache
                .lock()
                .insert_spans(&self.hash, grammar, &parsed);
            parsed
        }))
    }

    fn symbol_lines(
        &self,
        grammar: GrammarId,
        symbol: &str,
    ) -> impl Iterator<Item = (usize, usize)> + '_ {
        let lines = self.line_count();
        find_symbol_spans_in(&self.symbol_spans(grammar), symbol)
            .into_iter()
            .map(move |span| {
                let (_, start) = leading_attributed_start_byte_with_offsets(
                    &self.text,
                    &self.line_offsets,
                    span.start_byte,
                );
                let start = start.clamp(1, lines);
                (start, span.end_line.clamp(start, lines))
            })
    }

    fn fallback_ranges(
        &self,
        req: &SliceRequest,
        grammar: GrammarId,
        max: usize,
    ) -> Vec<(usize, usize)> {
        let lines = self.line_count();
        let mut ranges = Vec::new();
        if let Some(symbol) = &req.symbol {
            ranges.extend(self.symbol_lines(grammar, symbol).take(2));
        }
        ranges.extend(req.fallback_ranges.iter().map(|&(s, e)| {
            let start = s.clamp(1, lines);
            (start, e.clamp(start, lines))
        }));
        if ranges.is_empty() {
            ranges.push((1, max.clamp(1, lines)));
        }
        ranges.sort_unstable();
        ranges.dedup_by(|next, prev| {
            let end = prev.1.max(next.1);
            if next.0 <= prev.1 || (next.0 <= prev.1.saturating_add(4) && end - prev.0 <= max) {
                prev.1 = end;
                true
            } else {
                false
            }
        });
        ranges
    }

    fn find_import_block_span(&self, grammar: GrammarId) -> Option<SymbolSpan> {
        let tree = self.tree(grammar)?;
        find_import_block_span_with_tree(grammar, &self.text, &tree)
    }

    fn outline(&self, path: &str, grammar: GrammarId) -> &FileOutline {
        self.outline.get_or_init(|| {
            extract_outline_from_spans(
                path,
                grammar,
                self.line_count(),
                &self.symbol_spans(grammar),
            )
        })
    }
}

#[derive(Default)]
struct RetainedDocuments {
    by_path: HashMap<PathBuf, Arc<ExploreDocument>>,
    bytes: usize,
}

struct ActiveScan<'a>(&'a AtomicUsize);

impl Drop for ActiveScan<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

pub(super) struct ExploreDocuments {
    pub(super) root: PathBuf,
    snapshot: Option<SourceSnapshot>,
    cancel: Option<Arc<AtomicBool>>,
    scan_cancel: Arc<AtomicBool>,
    deadline: Instant,
    fallback_ms: AtomicU64,
    permits: Arc<tokio::sync::Semaphore>,
    canonical_paths: Mutex<HashMap<PathBuf, PathBuf>>,
    files: Mutex<RetainedDocuments>,
    metrics: Arc<ExploreRuntimeMetrics>,
}

impl ExploreDocuments {
    #[cfg(test)]
    pub(super) fn for_test(engine: &OlemEngine, root: PathBuf) -> Self {
        Self {
            root,
            snapshot: None,
            cancel: None,
            scan_cancel: Arc::new(AtomicBool::new(false)),
            deadline: Instant::now() + DEFAULT_EXPLORE_DEADLINE,
            fallback_ms: AtomicU64::new(0),
            permits: Arc::clone(&engine.explore_compute_permits),
            canonical_paths: Mutex::default(),
            files: Mutex::default(),
            metrics: Arc::clone(&engine.explore_metrics),
        }
    }

    pub(super) async fn run<T: Send + 'static>(
        self: &Arc<Self>,
        job: impl FnOnce(&Self) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        // Keep our place in the semaphore queue while polling for cancellation.
        let acquire = Arc::clone(&self.permits).acquire_owned();
        tokio::pin!(acquire);
        let permit = loop {
            self.check_cancelled()?;
            let wait = self.remaining_budget().min(Duration::from_millis(50));
            if let Ok(permit) = tokio::time::timeout(wait, &mut acquire).await {
                break permit.context("explore compute pool closed")?;
            }
        };
        let docs = Arc::clone(self);
        olem_proto::spawn_blocking_with_disk_io(move || {
            let _permit = permit;
            docs.check_cancelled()?;
            job(&docs)
        })
        .await?
    }

    fn scan(&self, batch: &[(usize, ExploreQuery)]) -> Result<ExploreResponse> {
        self.check_cancelled()?;
        let result = match &self.snapshot {
            Some(tree) => olem_graph::search::execute_explore_snapshot_indexed(
                &self.root,
                tree,
                batch,
                Some(&self.scan_cancel),
            ),
            None => execute_explore_indexed_cancellable(&self.root, batch, Some(&self.scan_cancel)),
        };
        if result.is_err() && self.scan_cancel.load(Ordering::Relaxed) {
            self.metrics.cancelled_scans.fetch_add(1, Ordering::Relaxed);
        }
        self.check_cancelled()?;
        result
    }

    fn active_scan(&self) -> ActiveScan<'_> {
        self.metrics.active_scans.fetch_add(1, Ordering::Relaxed);
        ActiveScan(&self.metrics.active_scans)
    }

    // One pass each for token recovery, widening and missing definitions.
    fn fallback<T: Default>(&self, work: impl FnOnce() -> Result<T>) -> Result<T> {
        self.check_cancelled()?;
        if self.remaining_budget() <= Duration::from_millis(50)
            || Duration::from_millis(self.fallback_ms.load(Ordering::Relaxed))
                >= MAX_EXPLORE_FALLBACK_BUDGET
        {
            return Ok(T::default());
        }
        let started = Instant::now();
        let result = work()?;
        self.fallback_ms
            .fetch_add(started.elapsed().as_millis() as u64, Ordering::Relaxed);
        self.check_cancelled()?;
        Ok(result)
    }

    fn redact_results(
        &self,
        mut results: Vec<ExploreResultItem>,
    ) -> Result<Vec<ExploreResultItem>> {
        let mut context = olem_firewall::ContextRedactor::new();
        for item in &mut results {
            self.check_cancelled()?;
            context.redact_search_item(&self.root, item, |redactor, path| {
                self.check_cancelled()?;
                if self.snapshot.is_some() {
                    match self.get(Path::new(path)) {
                        Ok(doc) => {
                            redactor.seed_in_memory(path, &doc.text);
                            Ok(true)
                        }
                        Err(err) => {
                            olem_proto::log_daemon_event(
                                "warn",
                                "redact_search_context",
                                &format!("path={path}: {err}"),
                            );
                            Ok(false)
                        }
                    }
                } else {
                    if let Some(doc) = self.get_cached(Path::new(path)) {
                        redactor.seed_in_memory(path, &doc.text);
                    }
                    Ok(true)
                }
            })?;
        }
        Ok(results)
    }

    fn retry_miss(
        &self,
        query: ExploreQuery,
        item: &mut ExploreResultItem,
    ) -> Result<Option<(ExploreQuery, MissHint)>> {
        let ExploreResultItem::Matches {
            query_index,
            total_matches,
            matches,
            files,
            pattern: label,
            ..
        } = item
        else {
            return Ok(None);
        };
        if *total_matches != 0 || !matches.is_empty() || !files.is_empty() {
            return Ok(None);
        }
        if let Some(probe) = regex_probe(&query) {
            return Ok(Some((probe, MissHint::Regex)));
        }
        if let ExploreQuery::Lexical {
            pattern,
            path,
            glob,
            max_results,
            ..
        } = &query
            && self.snapshot.is_none()
            && pattern
                .chars()
                .any(|c| c.is_whitespace() || c == '_' || c == '-')
        {
            self.check_cancelled()?;
            let hits = olem_graph::fallback_multiword_lexical_search(
                &self.root,
                pattern,
                path.as_deref(),
                glob.as_deref(),
                max_results.unwrap_or(10).min(12),
                Some(&self.scan_cancel),
            )
            .with_context(|| format!("stage=explore_tokens query={query_index}"))?;
            if !hits.is_empty() {
                *total_matches = hits.len();
                *matches = hits;
                if !label.ends_with(" [token-fallback]") {
                    label.push_str(" [token-fallback]");
                }
                return Ok(None);
            }
        }
        Ok(widen_query(query))
    }

    pub(super) fn remaining_budget(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }

    pub fn check_cancelled(&self) -> Result<()> {
        anyhow::ensure!(
            !self
                .cancel
                .as_deref()
                .is_some_and(|c| c.load(Ordering::Relaxed)),
            "explore cancelled"
        );
        anyhow::ensure!(
            !self.scan_cancel.load(Ordering::Relaxed) && Instant::now() < self.deadline,
            "explore timed out"
        );
        Ok(())
    }

    pub(super) fn canonicalize(&self, path: &Path) -> std::io::Result<PathBuf> {
        if let Some(cached) = self.canonical_paths.lock().get(path).cloned() {
            return Ok(cached);
        }
        let canon = if self.snapshot.is_some() {
            // A historical name may be missing, a directory or a symlink on disk today.
            let rel = normalize_path(&path.to_string_lossy()).map_err(std::io::Error::other)?;
            self.root.join(rel)
        } else {
            olem_proto::try_normalize_canon_path(&self.root.join(path))?
        };
        let mut cache = self.canonical_paths.lock();
        cache.insert(path.to_path_buf(), canon.clone());
        if path != canon {
            cache.insert(canon.clone(), canon.clone());
        }
        Ok(canon)
    }

    pub(super) fn get_canonical(&self, canon: &Path) -> Result<Arc<ExploreDocument>> {
        self.check_cancelled()?;
        anyhow::ensure!(canon.starts_with(&self.root), "path escapes workspace root");
        anyhow::ensure!(!is_sensitive_path(canon), "sensitive path");
        if let Some(doc) = self.files.lock().by_path.get(canon).cloned() {
            return Ok(doc);
        }
        let core = if let Some(tree) = &self.snapshot {
            self.read_git_core(tree, canon)?
        } else {
            self.read_core(canon)?
        };
        self.retain_document(canon, core)
    }

    fn retain_document(
        &self,
        canon: &Path,
        core: Arc<CachedDocCore>,
    ) -> Result<Arc<ExploreDocument>> {
        let mut files = self.files.lock();
        if let Some(existing) = files.by_path.get(canon) {
            return Ok(Arc::clone(existing));
        }
        let size = core.text.len() + std::mem::size_of_val(core.line_offsets.as_slice());
        anyhow::ensure!(
            files.bytes + size <= MAX_EXPLORE_DOCUMENT_BYTES,
            "request exceeds explore execution byte limit"
        );
        let doc = Arc::new(ExploreDocument::from_core(core, self.metrics.clone()));
        files.bytes += size;
        files.by_path.insert(canon.to_path_buf(), Arc::clone(&doc));
        Ok(doc)
    }

    fn read_core(&self, canon: &Path) -> Result<Arc<CachedDocCore>> {
        let (file, metadata) = olem_proto::encoding::open_regular_file(canon)?;
        let metrics = &self.metrics;
        let stamp = olem_proto::file_meta::extract_file_meta_identity(canon, &metadata);
        if let Some(stamp) = stamp
            && let Some(core) = metrics.stamp_cache.lock().get_doc(canon, stamp)
        {
            return Ok(core);
        }
        anyhow::ensure!(
            metadata.len() <= MAX_EXPLORE_FILE_BYTES as u64,
            "file exceeds explore execution byte limit"
        );
        let mut bytes = Vec::new();
        file.take(MAX_EXPLORE_FILE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        anyhow::ensure!(
            bytes.len() <= MAX_EXPLORE_FILE_BYTES,
            "file exceeds explore execution byte limit"
        );
        olem_proto::record_disk_read(bytes.len() as u64);
        let core = self.decode(canon, &bytes)?;
        if let Some(stamp) = stamp {
            metrics.stamp_cache.lock().insert_doc(canon, stamp, &core);
        }
        Ok(core)
    }

    fn record_source_read(&self, bytes: &[u8]) -> Result<blake3::Hash> {
        let metrics = &self.metrics;
        metrics.files_read.fetch_add(1, Ordering::Relaxed);
        metrics
            .bytes_read
            .fetch_add(bytes.len() as u64, Ordering::Relaxed);
        self.check_cancelled()?;
        Ok(blake3::hash(bytes))
    }

    fn decode(&self, canon: &Path, bytes: &[u8]) -> Result<Arc<CachedDocCore>> {
        let metrics = &self.metrics;
        let raw_hash = self.record_source_read(bytes)?;
        let digest = *raw_hash.as_bytes();
        let cached = metrics.doc_cache.lock().get_doc(canon, digest);
        let core = if let Some(core) = cached {
            core
        } else {
            let core = CachedDocCore::new(ExploreDocument::index_source(
                DecodedFile::decode_text(bytes),
                raw_hash,
                metrics,
            )?);
            metrics.doc_cache.lock().insert_doc(canon, digest, &core);
            core
        };
        Ok(core)
    }

    pub fn get(&self, path: &Path) -> Result<Arc<ExploreDocument>> {
        self.check_cancelled()?;
        self.get_canonical(&self.canonicalize(path)?)
    }

    pub fn get_cached(&self, path: &Path) -> Option<Arc<ExploreDocument>> {
        let canon = self.canonical_paths.lock().get(path).cloned()?;
        self.files.lock().by_path.get(&canon).cloned()
    }
}

fn sum_decimal_digits_1_to(n: usize) -> usize {
    let (mut total, mut start, mut digits) = (0usize, 1usize, 1usize);
    while start <= n {
        let end = start.saturating_mul(10).saturating_sub(1).min(n);
        total = total.saturating_add((end - start + 1).saturating_mul(digits));
        let Some(next) = start.checked_mul(10) else {
            break;
        };
        start = next;
        digits += 1;
    }
    total
}

fn estimate_formatted_bytes(doc: &ExploreDocument, start: usize, end: usize) -> usize {
    let cr_count = if start == 1 && end == doc.line_count() {
        doc.cr_count
    } else {
        0
    };
    let digits = sum_decimal_digits_1_to(end) - sum_decimal_digits_1_to(start - 1);
    doc.raw_bytes(start, end).saturating_sub(cr_count) + digits + (end - start)
}

fn replace_near_full_auto_slices(
    slices: Vec<FileSliceResult>,
    budget: usize,
    documents: &ExploreDocuments,
) -> Result<Vec<FileSliceResult>> {
    let slice_cost = |s: &FileSliceResult| -> usize {
        if s.start_line == 0
            || s.content.is_empty()
            || (s.cache_hit && s.content == INTRA_BATCH_NOTICE)
        {
            0
        } else {
            crate::mcp::slice_section_len(s) + 2
        }
    };
    let mut order: Vec<String> = Vec::new();
    let mut by_path: HashMap<String, Vec<usize>> = HashMap::new();
    let mut total_used = 0usize;
    for (index, slice) in slices.iter().enumerate() {
        total_used = total_used.saturating_add(slice_cost(slice));
        if !by_path.contains_key(&slice.path) {
            order.push(slice.path.clone());
        }
        by_path.entry(slice.path.clone()).or_default().push(index);
    }
    let mut replacements = HashMap::<usize, FileSliceResult>::new();
    let mut dropped = HashSet::new();
    for path in order {
        documents.check_cancelled()?;
        let indices = &by_path[&path];
        let real_indices: Vec<usize> = indices
            .iter()
            .copied()
            .filter(|&i| {
                !slices[i].cache_hit && slices[i].total_lines > 0 && !slices[i].content.is_empty()
            })
            .collect();
        let Some(&first) = real_indices.first() else {
            continue;
        };
        let total_lines = slices[first].total_lines;
        if real_indices.len() == 1
            && indices.len() == 1
            && slices[first].start_line == 1
            && slices[first].end_line == total_lines
        {
            continue;
        }
        let mut ranges: Vec<_> = real_indices
            .iter()
            .map(|&i| (slices[i].start_line, slices[i].end_line))
            .collect();
        merge_ranges(&mut ranges, 1, usize::MAX);
        let covered = ranges.iter().fold(0usize, |sum, &(start, end)| {
            sum.saturating_add(end.saturating_sub(start).saturating_add(1))
        });
        if covered
            .min(total_lines)
            .saturating_mul(AUTO_SLICE_NEAR_FULL_DENOMINATOR)
            < total_lines.saturating_mul(AUTO_SLICE_NEAR_FULL_NUMERATOR)
        {
            continue;
        }
        let current_bytes = indices
            .iter()
            .fold(0usize, |sum, &i| sum.saturating_add(slice_cost(&slices[i])));
        let doc = documents.get(Path::new(&slices[first].path))?;
        let candidate = FileSliceResult {
            path: slices[first].path.clone(),
            start_line: 1,
            end_line: total_lines,
            total_lines,
            content: format_and_redact_slice_lines(&doc, 1, total_lines),
            rev: slices[first].rev.clone(),
            ..Default::default()
        };
        let new_bytes = crate::mcp::slice_section_len(&candidate) + 2;
        let next_total = total_used
            .saturating_sub(current_bytes)
            .saturating_add(new_bytes);
        if next_total > budget {
            continue;
        }
        total_used = next_total;
        replacements.insert(first, candidate);
        dropped.extend(indices.iter().copied().filter(|&i| i != first));
    }
    if replacements.is_empty() {
        return Ok(slices);
    }
    let mut out = Vec::with_capacity(slices.len());
    for (index, slice) in slices.into_iter().enumerate() {
        if let Some(replacement) = replacements.remove(&index) {
            out.push(replacement);
        } else if !dropped.contains(&index) {
            out.push(slice);
        }
    }
    Ok(out)
}

pub(super) fn format_and_redact_slice_lines(
    doc: &ExploreDocument,
    start_l: usize,
    end_l: usize,
) -> String {
    olem_firewall::ContextRedactor::redact_lines_in_memory(
        "",
        &doc.text,
        &doc.line_offsets,
        start_l,
        end_l,
    )
}

pub(super) fn format_and_redact_prefix(
    doc: &ExploreDocument,
    start: usize,
    end: usize,
    max_bytes: usize,
) -> String {
    let mut target = max_bytes.saturating_add(2048);
    loop {
        let (mut approx, mut end_l) = (0usize, start);
        for lineno in start..=end {
            let Some(line) = doc.line(lineno - 1) else {
                break;
            };
            end_l = lineno;
            approx = approx.saturating_add(line.len() + 12);
            if approx >= target {
                break;
            }
        }
        let formatted = format_and_redact_slice_lines(doc, start, end_l);
        if formatted.len() > max_bytes || end_l >= end {
            return formatted;
        }
        target = target.saturating_mul(2);
    }
}

fn coalesce_same_call_slices(slices: Vec<SliceRequest>) -> Vec<SliceRequest> {
    const COALESCE_MAX_GAP_LINES: usize = 5;
    const COALESCE_MAX_MERGED_SPAN_LINES: usize = 165;
    let is_whole = |sr: &SliceRequest| {
        sr.symbol.is_none()
            && sr.start_line.is_none()
            && sr.end_line.is_none()
            && sr.max_whole_file_lines.is_none()
    };
    let whole_keys: HashSet<(String, bool)> = slices
        .iter()
        .filter(|sr| is_whole(sr))
        .map(|sr| (sr.path.clone(), sr.fresh))
        .collect();

    let mut out: Vec<SliceRequest> = Vec::with_capacity(slices.len());
    let mut seen_whole: HashMap<(String, bool), usize> = HashMap::new();
    for sr in slices {
        let key = (sr.path.clone(), sr.fresh);
        if is_whole(&sr) {
            if let Some(&idx) = seen_whole.get(&key) {
                out[idx].full |= sr.full;
            } else {
                seen_whole.insert(key, out.len());
                out.push(sr);
            }
            continue;
        }
        if sr.symbol.is_none() && whole_keys.contains(&key) {
            continue;
        }
        if sr.symbol.is_none()
            && let (Some(lo), Some(hi)) = (sr.start_line, sr.end_line)
        {
            let merged = out.iter_mut().any(|prev| {
                if prev.path == sr.path
                    && prev.fresh == sr.fresh
                    && prev.symbol.is_none()
                    && let (Some(p_lo), Some(p_hi)) = (prev.start_line, prev.end_line)
                {
                    let touches = lo <= p_hi.saturating_add(COALESCE_MAX_GAP_LINES)
                        && p_lo <= hi.saturating_add(COALESCE_MAX_GAP_LINES);
                    let overlapping = lo <= p_hi && p_lo <= hi;
                    let (new_lo, new_hi) = (p_lo.min(lo), p_hi.max(hi));
                    if touches
                        && (overlapping
                            || new_hi.saturating_sub(new_lo) < COALESCE_MAX_MERGED_SPAN_LINES)
                    {
                        prev.start_line = Some(new_lo);
                        prev.end_line = Some(new_hi);
                        return true;
                    }
                }
                false
            });
            if merged {
                continue;
            }
        }
        out.push(sr);
    }
    out
}

pub(super) fn merge_ranges(ranges: &mut Vec<(usize, usize)>, distance: usize, max_span: usize) {
    ranges.sort_unstable();
    ranges.dedup_by(|next, prev| {
        let end = prev.1.max(next.1);
        if next.0 > prev.1.saturating_add(distance) || end - prev.0 > max_span {
            return false;
        }
        prev.1 = end;
        true
    });
}

// Exclusions are sorted, disjoint, and inclusive. Stop at the last line
// without constructing an exclusive upper bound for usize::MAX.
pub(super) fn for_each_gap(
    mut start: usize,
    end: usize,
    excluded: &[(usize, usize)],
    mut emit: impl FnMut(usize, usize),
) {
    let first = excluded.partition_point(|&(_, hi)| hi < start);
    for &(lo, hi) in &excluded[first..] {
        if lo > end {
            break;
        }
        if lo > start {
            emit(start, lo - 1);
        }
        if hi >= end {
            return;
        }
        start = hi + 1;
    }
    emit(start, end);
}

fn intersect_ranges(
    spans: impl Iterator<Item = (usize, usize)>,
    start: usize,
    end: usize,
) -> Vec<(usize, usize)> {
    let mut ranges: Vec<_> = spans
        .map(|(s, e)| (s.max(start), e.min(end)))
        .filter(|(lo, hi)| lo <= hi)
        .collect();
    merge_ranges(&mut ranges, 1, usize::MAX);
    ranges
}

/// A repeated request for a range that only got a notice must show source.
fn covered_ranges(
    spans: impl Iterator<Item = (usize, usize)>,
    denied: &[(usize, usize)],
    start: usize,
    end: usize,
) -> Vec<(usize, usize)> {
    let mut covered = Vec::new();
    for (lo, hi) in intersect_ranges(spans, start, end) {
        for_each_gap(lo, hi, denied, |a, b| {
            if (a == start && b == end) || b - a >= MIN_PARTIAL_HIT_LINES - 1 {
                covered.push((a, b));
            }
        });
    }
    covered
}

/// Check what was shown, including context-sensitive redaction and the actual
/// end of a budget-trimmed response. Never retain another copy of the source.
fn shown_verbatim(doc: &ExploreDocument, slice: &FileSliceResult) -> bool {
    let mut shown = slice.content.split('\n');
    (slice.start_line - 1..slice.end_line).all(|idx| {
        let line = shown.next().and_then(|line| line.split_once('|'));
        line.is_some_and(|(_, text)| doc.line(idx) == Some(text))
    })
}

struct UnchangedRun {
    old_start: usize,
    new_start: usize,
    len: usize,
}

struct PreviousRevision<'a> {
    rev: &'a str,
    spans: &'a [ReadSpanRecord],
    runs: [UnchangedRun; 2],
}

impl<'a> PreviousRevision<'a> {
    /// Compare at most one cached revision per file and request. The prefix
    /// and suffix must not overlap, even when the file contains repeated lines.
    fn find(doc: &ExploreDocument, key: &ReadKey, history: &'a ReadHistory) -> Option<Self> {
        let (previous, spans) = history
            .iter()
            .filter(|(candidate, _)| candidate.path == key.path && candidate.hash != key.hash)
            .max_by_key(|(_, spans)| spans.iter().map(|s| s.loaded_at_call).max())?;
        if !spans.iter().any(|s| s.verbatim) {
            return None;
        }
        let digest = blake3::Hash::from_hex(&previous.hash)
            .expect("read history contains full BLAKE3 hashes");
        let old = doc
            .metrics
            .doc_cache
            .lock()
            .get_doc(&previous.path, *digest.as_bytes())?;
        let (old_len, new_len) = (old.line_offsets.len(), doc.line_count());
        let prefix = old
            .text
            .lines()
            .zip(doc.text.lines())
            .take_while(|(a, b)| a == b)
            .count();
        let suffix = old
            .text
            .lines()
            .rev()
            .zip(doc.text.lines().rev())
            .take(old_len.min(new_len) - prefix)
            .take_while(|(a, b)| a == b)
            .count();
        Some(Self {
            rev: &previous.hash[..6],
            spans,
            runs: [
                UnchangedRun {
                    old_start: 1,
                    new_start: 1,
                    len: prefix,
                },
                UnchangedRun {
                    old_start: old_len - suffix + 1,
                    new_start: new_len - suffix + 1,
                    len: suffix,
                },
            ],
        })
    }

    fn candidates(
        &self,
        start: usize,
        end: usize,
        denied: &[(usize, usize)],
    ) -> Vec<CacheCandidate> {
        let mut result = Vec::new();
        for run in &self.runs {
            let mapped = self.spans.iter().filter(|s| s.verbatim).filter_map(|s| {
                let lo = s.start_line.max(run.old_start);
                let hi = s.end_line.min(run.old_start + run.len - 1);
                (lo <= hi).then(|| {
                    (
                        run.new_start + lo - run.old_start,
                        run.new_start + hi - run.old_start,
                    )
                })
            });
            for (lo, hi) in covered_ranges(mapped, denied, start, end) {
                let old_lo = run.old_start + lo - run.new_start;
                let old_hi = run.old_start + hi - run.new_start;
                result.push((
                    lo,
                    hi,
                    format!("[Cache Hit] from rev {} L{old_lo}-L{old_hi}", self.rev),
                ));
            }
        }
        result
    }
}

fn expand_outline_dirs(docs: &ExploreDocuments, paths: Vec<String>) -> (Vec<String>, Vec<String>) {
    let mut out = Vec::with_capacity(paths.len());
    let mut notes = Vec::new();
    for p in paths {
        let Some(dir) = docs.directory(&p) else {
            out.push(p);
            continue;
        };
        let mut found: Vec<(usize, String)> = Vec::new();
        if let Some(tree) = &docs.snapshot {
            let Ok(base) = dir.strip_prefix(&docs.root) else {
                out.push(p);
                continue;
            };
            for entry in tree.under(&olem_proto::git::slash_path(base)) {
                let path = Path::new(&entry.path);
                let Ok(rel) = path.strip_prefix(base) else {
                    continue;
                };
                let depth = rel.components().count();
                if depth <= OUTLINE_DIR_MAX_DEPTH
                    && !entry.sensitive
                    && GrammarId::from_path(path).is_primary_code()
                {
                    found.push((depth, entry.path.clone()));
                }
            }
        } else {
            for (depth, path) in
                olem_graph::walk_repo_files(&docs.root, &dir, Some(OUTLINE_DIR_MAX_DEPTH), true)
            {
                if !GrammarId::from_path(&path).is_primary_code() || is_sensitive_path(&path) {
                    continue;
                }
                if let Ok(rel) = path.strip_prefix(&docs.root) {
                    found.push((depth, olem_proto::git::slash_path(rel)));
                }
            }
        }
        found.sort();
        if found.is_empty() {
            notes.push(format!("[dir {p}: no source files]"));
            continue;
        }
        let total = found.len();
        for (_, rel) in found.iter().take(OUTLINE_DIR_MAX_FILES) {
            if !out.contains(rel) {
                out.push(rel.clone());
            }
        }
        if total > OUTLINE_DIR_MAX_FILES {
            let rest = &found[OUTLINE_DIR_MAX_FILES..];
            let mut listed = rest
                .iter()
                .take(OUTLINE_DIR_LISTED_NAMES)
                .map(|(_, r)| r.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            if rest.len() > OUTLINE_DIR_LISTED_NAMES {
                listed.push_str(&format!(
                    " (+{} more)",
                    rest.len() - OUTLINE_DIR_LISTED_NAMES
                ));
            }
            notes.push(format!(
                "[dir {p}: outlined {OUTLINE_DIR_MAX_FILES}/{total} source files; not outlined: {listed}]"
            ));
        }
    }
    (out, notes)
}

struct SymbolDefLocation {
    canon: PathBuf,
    path: String,
    doc: Arc<ExploreDocument>,
    range: (usize, usize),
}

impl std::fmt::Display for SymbolDefLocation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:L{}-L{}", self.path, self.range.0, self.range.1)
    }
}

fn find_definitions_elsewhere_batch(
    syms: &[String],
    documents: &ExploreDocuments,
) -> Result<HashMap<String, Vec<SymbolDefLocation>>> {
    documents.check_cancelled()?;
    let batch: Vec<(usize, ExploreQuery)> = syms
        .iter()
        .enumerate()
        .filter_map(|(idx, sym)| {
            let name = sym.rsplit("::").next().unwrap_or(sym);
            (!name.is_empty()).then(|| {
                (
                    idx,
                    ExploreQuery::Lexical {
                        pattern: name.to_string(),
                        path: None,
                        glob: None,
                        case_sensitive: Some(true),
                        word: Some(true),
                        output_mode: Some(olem_proto::SearchOutputMode::FilesWithMatches),
                        max_results: Some(24),
                    },
                )
            })
        })
        .collect();
    if batch.is_empty() {
        return Ok(HashMap::new());
    }
    let resp = documents.fallback(|| {
        let _active = documents.active_scan();
        documents.scan(&batch)
    })?;

    let mut by_sym = HashMap::new();
    for item in resp.results {
        let ExploreResultItem::Matches {
            query_index, files, ..
        } = item
        else {
            continue;
        };
        let Some(sym) = syms.get(query_index) else {
            continue;
        };
        let mut found = Vec::new();
        for rel in files.iter().take(REDIRECT_MAX_FILES) {
            documents.check_cancelled()?;
            let Ok(canon) = documents.canonicalize(Path::new(rel)) else {
                continue;
            };
            let Ok(doc) = documents.get_canonical(&canon) else {
                continue;
            };
            let total_lines = doc.line_count();
            if total_lines == 0 {
                continue;
            }
            if let Some((start, end)) = doc.symbol_lines(GrammarId::from_path(&canon), sym).next() {
                found.push(SymbolDefLocation {
                    canon,
                    path: rel.clone(),
                    doc: Arc::clone(&doc),
                    range: (start, end),
                });
                if found.len() > REDIRECT_MAX_DEFS {
                    break;
                }
            }
        }
        by_sym.insert(sym.clone(), found);
    }
    Ok(by_sym)
}

pub(super) fn immediate_slice(
    path: String,
    total_lines: usize,
    content: String,
) -> FileSliceResult {
    FileSliceResult {
        path,
        total_lines,
        content,
        ..Default::default()
    }
}

enum StagedSlice<'a> {
    Immediate(FileSliceResult),
    Redacted(&'a str),
    Loaded {
        req: &'a SliceRequest,
        canon: PathBuf,
        doc: Arc<ExploreDocument>,
        // Only whole-file requests may turn into outlines under a tight budget.
        range: Option<(usize, usize)>,
    },
    Missing {
        req: &'a SliceRequest,
        symbol: &'a str,
        canon: PathBuf,
        doc: Arc<ExploreDocument>,
    },
}

fn stage_slices<'a>(
    requests: &'a [SliceRequest],
    docs: &ExploreDocuments,
) -> Result<Vec<StagedSlice<'a>>> {
    use StagedSlice::*;
    let mut staged = Vec::with_capacity(requests.len());
    for req in requests {
        docs.check_cancelled()?;
        let path = &req.path;
        let error = |lines, reason: String| {
            Immediate(immediate_slice(
                path.clone(),
                lines,
                format!("[Error] {reason}"),
            ))
        };
        let canon = match docs.canonicalize(Path::new(path)) {
            Ok(canon) => canon,
            Err(e) => {
                let reason = if e.kind() == std::io::ErrorKind::NotFound {
                    if path.trim() != path {
                        format!(
                            "File '{path}' not found. Check the leading or trailing whitespace in the path."
                        )
                    } else {
                        format!("File '{path}' not found")
                    }
                } else {
                    format!("stage=slice_resolve path={path} {e}")
                };
                staged.push(error(0, reason));
                continue;
            }
        };
        if !canon.starts_with(&docs.root) {
            staged.push(error(0, format!("Path '{path}' escapes workspace root")));
            continue;
        }
        if docs.sensitive(&canon) {
            staged.push(Redacted(path));
            continue;
        }
        let doc = match docs.get_canonical(&canon) {
            Ok(doc) => doc,
            Err(e) => {
                docs.check_cancelled()?;
                staged.push(error(0, format!("stage=slice_read path={path} {e}")));
                continue;
            }
        };
        let lines = doc.line_count();
        if let Err(e) = req.check_start_line(lines) {
            staged.push(error(lines, e.to_string()));
            continue;
        }
        if lines == 0 {
            staged.push(Immediate(immediate_slice(path.clone(), 0, String::new())));
            continue;
        }
        let range = if let Some(max) = req.max_whole_file_lines {
            if lines > max {
                let grammar = GrammarId::from_path(&canon);
                for range in doc.fallback_ranges(req, grammar, max) {
                    staged.push(Loaded {
                        req,
                        canon: canon.clone(),
                        doc: Arc::clone(&doc),
                        range: Some(range),
                    });
                }
                continue;
            }
            None
        } else if let Some(symbol) = req.symbol.as_deref() {
            let grammar = GrammarId::from_path(&canon);
            if matches!(symbol, "imports" | "__imports__") {
                Some(
                    doc.find_import_block_span(grammar)
                        .map_or((1, lines.min(15)), |sp| {
                            (sp.start_line.clamp(1, lines), sp.end_line.clamp(1, lines))
                        }),
                )
            } else {
                let range = doc.symbol_lines(grammar, symbol).next();
                if range.is_none() {
                    staged.push(Missing {
                        req,
                        symbol,
                        canon,
                        doc,
                    });
                    continue;
                }
                range
            }
        } else if req.start_line.is_some() || req.end_line.is_some() {
            Some((
                req.start_line.unwrap_or(1),
                req.end_line.unwrap_or(lines).min(lines),
            ))
        } else {
            None
        };
        staged.push(Loaded {
            req,
            canon,
            doc,
            range,
        });
    }
    Ok(staged)
}

fn symbol_miss<'a>(
    source: &ExploreDocument,
    path: &str,
    canon: &Path,
    sym: &str,
    definitions: &'a HashMap<String, Vec<SymbolDefLocation>>,
    out: &mut Vec<FileSliceResult>,
) -> Option<&'a SymbolDefLocation> {
    let elsewhere: Vec<_> = definitions
        .get(sym)
        .into_iter()
        .flatten()
        .filter(|candidate| candidate.canon != canon)
        .take(REDIRECT_MAX_DEFS)
        .collect();
    let mut target = None;
    let message = match elsewhere.as_slice() {
        [location] => {
            target = Some(*location);
            format!(
                "[Redirect] Symbol '{sym}' is not in '{path}'; defined at {location} (shown below)"
            )
        }
        [] => {
            let names: Vec<_> = source
                .outline(path, GrammarId::from_path(canon))
                .symbols
                .iter()
                .take(15)
                .map(|s| format!("{} (L{}-L{})", s.name, s.start_line, s.end_line))
                .collect();
            format!(
                "[Error] Symbol '{sym}' not found in '{path}'. Available symbols: [{}]",
                names.join(", ")
            )
        }
        many => {
            let list: Vec<_> = many.iter().map(ToString::to_string).collect();
            format!(
                "[Error] Symbol '{sym}' not found in '{path}'. Defined elsewhere: {} — read e.g. \"{}#{sym}\"",
                list.join(", "),
                many[0].path
            )
        }
    };
    out.push(immediate_slice(
        path.to_owned(),
        source.line_count(),
        message,
    ));
    target
}

pub(super) const INTRA_BATCH_NOTICE: &str = "[Cache Hit] see above";

impl SessionReadPlan {
    /// Derive both kinds of history from the final result, after every budget
    /// decision. A discarded preview cannot register an invisible range.
    fn delivered(
        self,
        resp: &ExploreResponse,
        documents: &ExploreDocuments,
        peek: bool,
    ) -> PendingSliceCommit {
        let mut pending = PendingSliceCommit {
            shard: self.shard,
            observed_clear_epoch: self.observed_clear_epoch,
            loaded: Vec::new(),
            hits: ReadRanges::new(),
            peek,
            saved_bytes: 0,
        };
        for item in &resp.results {
            let ExploreResultItem::Slices { slices } = item else {
                continue;
            };
            for slice in slices {
                if slice.start_line == 0 || slice.content.is_empty() {
                    continue;
                }
                pending.saved_bytes += slice.saved_bytes;
                if slice.cache_hit && slice.content == INTRA_BATCH_NOTICE {
                    continue;
                }
                let path = Path::new(&slice.path);
                let Some(canon) = documents.canonical_paths.lock().get(path).cloned() else {
                    continue;
                };
                let Some(doc) = documents.files.lock().by_path.get(&canon).cloned() else {
                    continue;
                };
                let key = documents.read_key(canon, &doc);
                let (start_line, end_line) = (slice.start_line, slice.end_line);
                if slice.cache_hit {
                    pending
                        .hits
                        .entry(key)
                        .or_default()
                        .push((start_line, end_line));
                } else {
                    let rendered_size = self
                        .single_request
                        .filter(|&(start, end, _)| (start, end) == (start_line, end_line))
                        .map(|(_, _, include_micro_defs)| RenderedSize {
                            excluding_path: crate::mcp::slice_section_len(slice) - slice.path.len(),
                            include_micro_defs,
                        });
                    pending.loaded.push((
                        slice.path.clone(),
                        key,
                        ReadSpanRecord {
                            start_line,
                            end_line,
                            loaded_at_call: 0,
                            verbatim: shown_verbatim(&doc, slice),
                            rendered_size,
                        },
                    ));
                }
            }
        }
        for hits in pending.hits.values_mut() {
            merge_ranges(hits, 1, usize::MAX);
        }
        pending
    }
}

fn source_slice(
    path: &str,
    rev: Option<&str>,
    total_lines: usize,
    start: usize,
    end: usize,
) -> FileSliceResult {
    FileSliceResult {
        path: path.to_owned(),
        rev: rev.map(str::to_owned),
        start_line: start,
        end_line: end,
        total_lines,
        ..Default::default()
    }
}

type CacheCandidate = (usize, usize, String);

struct SliceOptions {
    context: olem_proto::ReadContext,
    peek: bool,
    include_micro_defs: bool,
    inline_cap: usize,
    outlined: HashSet<String>,
}

impl SliceOptions {
    fn new(req: &ExploreRequest, inline_cap: usize, results: &[ExploreResultItem]) -> Self {
        let outlined = results
            .iter()
            .filter_map(|item| match item {
                ExploreResultItem::Outlines { outlines } => Some(outlines),
                _ => None,
            })
            .flatten()
            .map(|o| o.path.clone())
            .collect();
        Self {
            context: req.read_context,
            peek: req.internal_peek,
            include_micro_defs: req.economic_budget,
            inline_cap,
            outlined,
        }
    }
}

struct PreparedSlices {
    slices: Vec<FileSliceResult>,
    redacted: Vec<String>,
    // An entry, even an empty one, means this read allows deduplication.
    candidates: HashMap<usize, Vec<CacheCandidate>>,
    plan: SessionReadPlan,
}

impl PreparedSlices {
    fn compact(
        mut self,
        results: &[ExploreResultItem],
    ) -> (Vec<FileSliceResult>, Vec<String>, SessionReadPlan) {
        let mut out: Vec<FileSliceResult> = Vec::with_capacity(self.slices.len());
        let mut shortcuts = std::mem::take(&mut self.plan.deferred_sources);
        let whole = std::mem::take(&mut self.plan.unranged_whole_file_indices);
        let is_full_raw = |s: &FileSliceResult| {
            !s.cache_hit
                && !s.content.is_empty()
                && s.total_lines > 0
                && s.start_line == 1
                && s.end_line >= s.total_lines
        };
        let mut full_raw_counts: HashMap<String, usize> = HashMap::new();
        for (i, s) in self.slices.iter().enumerate() {
            if (shortcuts.contains_key(&i) && s.start_line == 1 && s.end_line == s.total_lines)
                || is_full_raw(s)
            {
                *full_raw_counts.entry(s.path.clone()).or_default() += 1;
            }
        }
        let mut cur_outline_bytes = crate::mcp::visible_outlines_bytes(results, |p| {
            full_raw_counts.get(p).copied().unwrap_or(0) > 0
        });
        for (idx, source) in self.slices.into_iter().enumerate() {
            let pos = out.len();
            if let Some(shortcut) = shortcuts.remove(&idx) {
                self.plan.deferred_sources.insert(pos, shortcut);
                out.push(source);
            } else if let Some(mut candidates) = self.candidates.remove(&idx) {
                if out.iter().any(|s| {
                    !s.cache_hit
                        && !s.content.is_empty()
                        && s.path == source.path
                        && s.start_line <= source.start_line
                        && s.end_line >= source.end_line
                }) {
                    candidates = vec![(
                        source.start_line,
                        source.end_line,
                        INTRA_BATCH_NOTICE.to_owned(),
                    )];
                }
                // A full source section suppresses its co-requested outline.
                // Replacing it with notices makes the outline visible again.
                let source_was_full_raw = is_full_raw(&source);
                let was_sole_full_raw =
                    source_was_full_raw && full_raw_counts.get(&source.path) == Some(&1);
                let next_outline_bytes = if !candidates.is_empty() && was_sole_full_raw {
                    crate::mcp::visible_outlines_bytes(results, |p| {
                        p != source.path && full_raw_counts.get(p).copied().unwrap_or(0) > 0
                    })
                } else {
                    cur_outline_bytes
                };
                let outline_cost = next_outline_bytes.saturating_sub(cur_outline_bytes);
                let source_path = source_was_full_raw.then(|| source.path.clone());
                compact_slices(&mut out, source, candidates, outline_cost);
                if let Some(path) = source_path
                    && !out[pos..].iter().any(&is_full_raw)
                {
                    if let Some(c) = full_raw_counts.get_mut(&path) {
                        *c = c.saturating_sub(1);
                    }
                    if was_sole_full_raw {
                        cur_outline_bytes = next_outline_bytes;
                    }
                }
            } else {
                out.push(source);
            }
            if whole.contains(&idx) && out.len() == pos + 1 && !out[pos].cache_hit {
                self.plan.unranged_whole_file_indices.insert(pos);
            }
        }
        (out, self.redacted, self.plan)
    }
}

/// Price each substitution against the original numbered, redacted section,
/// including its scope, optional footer, new headers and blank lines. Keep
/// the footer once, on the last remaining source fragment.
fn compact_slices(
    out: &mut Vec<FileSliceResult>,
    mut tail: FileSliceResult,
    candidates: Vec<CacheCandidate>,
    mut outline_cost: usize,
) {
    use crate::mcp::slice_section_len;
    if candidates.is_empty() {
        out.push(tail);
        return;
    }
    let mut was = slice_section_len(&tail);
    let content = std::mem::take(&mut tail.content);
    let (body, footer) = content.split_at(content.find("\n[same-file ").unwrap_or(content.len()));
    let mut newlines = body.match_indices('\n');
    let (mut line, mut offset) = (tail.start_line, 0);
    let mut line_start = |target: usize| {
        if target > line {
            offset = newlines
                .nth(target - line - 1)
                .map_or(body.len(), |(pos, _)| pos + 1);
            line = target;
        }
        offset
    };
    let mut tail_offset = 0;
    for (start, end, notice) in candidates {
        let mut hit = source_slice(
            &tail.path,
            tail.rev.as_deref(),
            tail.total_lines,
            start,
            end,
        );
        hit.cache_hit = true;
        hit.content = notice;
        let begin = line_start(start);
        let after = if end == tail.end_line {
            body.len()
        } else {
            line_start(end + 1)
        };
        let mut cost = slice_section_len(&hit) + outline_cost;
        let mut left = None;
        if tail.start_line < start {
            let mut before = tail.clone();
            before.end_line = start - 1;
            cost += slice_section_len(&before) + (begin - tail_offset) + 2;
            if end == tail.end_line {
                cost += footer.len();
            }
            left = Some(before);
        }
        let mut next = tail.clone();
        next.start_line = end + 1;
        let next_len = if end < tail.end_line {
            slice_section_len(&next) + 1 + content.len() - after
        } else {
            0
        };
        if next_len > 0 {
            cost += next_len + 2;
        }
        if cost >= was {
            continue;
        }
        hit.saved_bytes = was - cost;
        outline_cost = 0;
        if let Some(mut before) = left {
            before.content = body[tail_offset..begin - 1].to_owned();
            if end == tail.end_line {
                before.content.push_str(footer);
            }
            out.push(before);
        }
        out.push(hit);
        tail = next;
        tail_offset = after;
        was = next_len;
    }
    if tail.start_line <= tail.end_line {
        tail.content = if tail_offset == 0 {
            content
        } else {
            content[tail_offset..].to_owned()
        };
        out.push(tail);
    }
}

impl OlemEngine {
    pub async fn explore(&self, req: ExploreRequest) -> Result<ExploreResponse> {
        self.explore_with_session_cancellable(req, None, None).await
    }

    pub async fn explore_with_session(
        &self,
        req: ExploreRequest,
        session_id: Option<&str>,
    ) -> Result<ExploreResponse> {
        self.explore_with_session_cancellable(req, session_id, None)
            .await
    }

    pub async fn explore_with_session_cancellable(
        &self,
        req: ExploreRequest,
        session_id: Option<&str>,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<ExploreResponse> {
        let (response, _) = self.prepare_explore(req, session_id, cancel).await?;
        Ok(response)
    }

    async fn read_session_slices(
        &self,
        session_id: Option<&str>,
        specs: Vec<SliceRequest>,
        options: SliceOptions,
        results: &[ExploreResultItem],
        documents: &Arc<ExploreDocuments>,
    ) -> Result<(
        tokio::sync::OwnedMutexGuard<()>,
        Vec<FileSliceResult>,
        Vec<String>,
        SessionReadPlan,
    )> {
        documents.check_cancelled()?;
        let sid = session_id.unwrap_or(DEFAULT_SESSION_ID).to_string();
        let guard = self.session_read_lock_for(&sid).lock_owned().await;
        documents.check_cancelled()?;
        let engine = self.clone();
        let include_micro_defs = options.include_micro_defs;
        let mut prepared = documents
            .run(move |docs| engine.read_slices_dedup_unlocked(&sid, &specs, options, docs))
            .await?;
        self.annotate_slice_scopes(&mut prepared.slices, documents, include_micro_defs)
            .await?;
        documents.check_cancelled()?;
        let (slices, redacted, pending) = prepared.compact(results);
        Ok((guard, slices, redacted, pending))
    }

    async fn prepare_redacted_section(
        &self,
        resp: &mut ExploreResponse,
        docs: &Arc<ExploreDocuments>,
    ) -> Result<()> {
        if !resp.redacted_paths.is_empty() && resp.redacted_section.is_none() {
            let paths = std::mem::take(&mut resp.redacted_paths);
            (resp.redacted_section, resp.redacted_paths) = docs
                .run(move |docs| {
                    Ok((
                        crate::mcp::format_redacted_paths_section(
                            &paths,
                            docs.snapshot.is_none().then_some(&docs.root),
                        ),
                        paths,
                    ))
                })
                .await?;
        }
        Ok(())
    }

    async fn explore_queries(
        &self,
        queries: Vec<ExploreQuery>,
        documents: &Arc<ExploreDocuments>,
    ) -> Result<ExploreResponse> {
        let mut ordered = Vec::with_capacity(queries.len());
        let mut batch = Vec::new();
        for (index, query) in queries.into_iter().enumerate() {
            documents.check_cancelled()?;
            match query {
                ExploreQuery::Spill {
                    spill_id,
                    query,
                    offset,
                    limit,
                } => {
                    let page = self
                        .store
                        .spill_query(&spill_id, query, offset.unwrap_or(0), limit.unwrap_or(5))
                        .await;
                    let item = match page {
                        Ok(page) => ExploreResultItem::Spill(page),
                        Err(err) => ExploreResultItem::Error {
                            query_index: index,
                            message: format!("{err:#}"),
                        },
                    };
                    ordered.push((index, item));
                }
                ExploreQuery::Outline { .. } => {}
                _ => batch.push((index, query)),
            }
        }

        let mut response = ExploreResponse::default();
        if !batch.is_empty() {
            let (results, redacted_paths, labels, wider) = documents
                .run(move |docs| {
                    let _active = docs.active_scan();
                    let mut primary = docs.scan(&batch)?;
                    let mut labels = HashMap::new();
                    let mut wider = Vec::new();
                    // The graph returns one result per non-outline, non-spill query in input order.
                    docs.fallback(|| {
                        for ((index, query), item) in batch.into_iter().zip(&mut primary.results) {
                            if let Some((query, label)) = docs.retry_miss(query, item)? {
                                labels.insert(index, label);
                                wider.push((index, query));
                            }
                        }
                        Ok(())
                    })?;
                    let hints = if wider.is_empty() {
                        Vec::new()
                    } else {
                        docs.fallback(|| Ok(docs.scan(&wider)?.results))?
                    };
                    Ok((primary.results, primary.redacted_paths, labels, hints))
                })
                .await?;
            for item in results {
                let index = item
                    .query_index()
                    .expect("graph returned a non-query result");
                ordered.push((index, item));
            }
            response.redacted_paths = redacted_paths;
            if !wider.is_empty() {
                let hints = self.annotate_match_scopes(wider, documents).await?;
                let hints = documents
                    .run(move |docs| docs.redact_results(hints))
                    .await?;
                ordered.extend(
                    hints
                        .into_iter()
                        .filter_map(|item| miss_note(item, &labels)),
                );
            }
            // Stable sorting places each hint immediately after its original result.
            ordered.sort_by_key(|(index, _)| *index);
        }
        documents.check_cancelled()?;
        if let Some(tree) = &documents.snapshot {
            tree.set_revision(&mut response);
        }
        response.results = ordered.into_iter().map(|(_, item)| item).collect();
        Ok(response)
    }

    pub(crate) async fn prepare_explore(
        &self,
        mut req: ExploreRequest,
        session_id: Option<&str>,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<(ExploreResponse, Option<PendingExploreCommit>)> {
        let mut all_outline_paths: Vec<_> = req.checked_outline_paths()?.cloned().collect();
        let mut all_slices = req.checked_slices()?;

        let root = self.resolve_root(req.worktree_root.as_ref())?;
        let snapshot = snapshot::open(&root, &mut req, &mut all_slices, &all_outline_paths).await?;
        let documents = Arc::new(ExploreDocuments {
            root: olem_proto::try_normalize_canon_path(&root)?,
            snapshot,
            cancel: cancel.clone(),
            scan_cancel: Arc::new(AtomicBool::new(false)),
            deadline: Instant::now() + DEFAULT_EXPLORE_DEADLINE,
            fallback_ms: AtomicU64::new(0),
            permits: Arc::clone(&self.explore_compute_permits),
            canonical_paths: Mutex::default(),
            files: Mutex::default(),
            metrics: Arc::clone(&self.explore_metrics),
        });
        let _watchdog = DeadlineWatchdog::arm(
            documents.deadline,
            cancel,
            Arc::clone(&documents.scan_cancel),
        );
        documents.check_cancelled()?;

        let mut dir_redirect_notes = Vec::new();
        let mut filtered_slices = Vec::with_capacity(all_slices.len());
        for sr in all_slices {
            if sr.start_line.is_none()
                && sr.end_line.is_none()
                && sr.symbol.is_none()
                && documents.directory(&sr.path).is_some()
            {
                if !all_outline_paths.contains(&sr.path)
                    && all_outline_paths.len() < MAX_EXPLORE_OUTLINES
                {
                    all_outline_paths.push(sr.path.clone());
                }
                dir_redirect_notes.push(format!("[{}: directory — outlines shown]", sr.path));
                continue;
            }
            filtered_slices.push(sr);
        }
        let all_slices = if req.economic_budget {
            coalesce_same_call_slices(filtered_slices)
        } else {
            filtered_slices
        };
        let had_explicit_slices = !all_slices.is_empty();
        let total_cap = req
            .max_inline_bytes
            .unwrap_or(DEFAULT_TOTAL_INLINE_CAP_BYTES);

        let is_pure_spill = !req.queries.is_empty()
            && req.read_slices.is_empty()
            && req.read_files.is_empty()
            && all_outline_paths.is_empty()
            && req
                .queries
                .iter()
                .all(|q| matches!(q, ExploreQuery::Spill { .. }));
        let mut resp = self
            .explore_queries(std::mem::take(&mut req.queries), &documents)
            .await?;

        if !all_outline_paths.is_empty() {
            let (mut expanded, dir_notes) = documents
                .run(move |docs| Ok(expand_outline_dirs(docs, all_outline_paths)))
                .await?;
            documents.check_cancelled()?;
            expanded.truncate(MAX_EXPLORE_OUTLINES);
            let (outlines, mut outline_redacted, problems) = self
                .resolve_cached_outlines(&expanded, &documents, false)
                .await?;
            resp.results.push(ExploreResultItem::Outlines { outlines });
            resp.report_unavailable_outlines(&problems);
            resp.results.extend(
                dir_redirect_notes
                    .into_iter()
                    .chain(dir_notes)
                    .map(|text| ExploreResultItem::Note { text }),
            );
            resp.redacted_paths.append(&mut outline_redacted);
        }

        let mut pending_dedup: Option<SessionReadPlan> = None;
        let mut session_slice_guard = None;
        if !all_slices.is_empty() {
            let options = SliceOptions::new(&req, total_cap, &resp.results);
            let (guard, slices, mut slice_redacted, pending) = self
                .read_session_slices(session_id, all_slices, options, &resp.results, &documents)
                .await?;
            session_slice_guard = Some(guard);
            resp.results.push(ExploreResultItem::Slices { slices });
            if pending.repeated_fresh {
                resp.results.push(ExploreResultItem::Note {
                    text: "[?fresh repeated previously shown lines. Omit it to reuse unchanged ranges. Edits are detected automatically.]".into(),
                });
            }
            resp.redacted_paths.append(&mut slice_redacted);
            pending_dedup = Some(pending);
        }

        resp.redacted_paths.sort();
        resp.redacted_paths.dedup();

        if resp.results.iter().any(|item| {
            !matches!(
                item,
                ExploreResultItem::Slices { .. } | ExploreResultItem::Spill(_)
            )
        }) {
            let results = std::mem::take(&mut resp.results);
            resp.results = documents
                .run(move |docs| docs.redact_results(results))
                .await?;
        }

        if req.warp_grep
            && let Some(cfg) = olem_edit::sidecar::SidecarConfig::from_env_or_repo(&root)
        {
            let mut first_failure = None;
            for item in &mut resp.results {
                documents.check_cancelled()?;
                if let ExploreResultItem::Matches {
                    pattern,
                    total_matches,
                    matches,
                    not_shown,
                    ..
                } = item
                    && matches.len() > 1
                {
                    let (sys, usr) = build_warpgrep_prompt(pattern, matches);
                    let cfg_c = cfg.clone();
                    let deadline = documents.deadline;
                    let count = matches.len();
                    let selection = olem_proto::spawn_blocking_with_disk_io(move || {
                        let deadline =
                            deadline.min(olem_edit::sidecar::compute_request_deadline(&cfg_c)?);
                        let reply = olem_edit::sidecar::post_chat_completion_with_deadline(
                            &cfg_c, &sys, &usr, 256, deadline,
                        )?;
                        parse_warpgrep_kept_indices(&reply, count)
                            .context("invalid selection indices")
                    })
                    .await?;
                    match selection {
                        Ok(kept) => {
                            *matches = prune_matches_by_indices(std::mem::take(matches), &kept);
                            *total_matches = matches.len();
                            not_shown.clear();
                        }
                        Err(err) => {
                            first_failure.get_or_insert(err);
                        }
                    }
                }
            }
            if let Some(err) = first_failure {
                resp.results.push(ExploreResultItem::Note {
                    text: format!("WarpGrep kept unfiltered matches for failed queries: {err:#}"),
                });
            }
        }

        documents.check_cancelled()?;
        resp.results = self.annotate_match_scopes(resp.results, &documents).await?;
        documents.check_cancelled()?;

        self.prepare_redacted_section(&mut resp, &documents).await?;

        if req.economic_budget && !had_explicit_slices && !req.internal_peek {
            let decisive_specs =
                super::explore_hints::collect_decisive_match_slice_specs(&resp.results);
            if !decisive_specs.is_empty() {
                let base_bytes = crate::mcp::explore_response_text_len(&resp, None);
                let auto_cap = if total_cap <= olem_proto::DSH_TOTAL_INLINE_CAP_BYTES {
                    1_700
                } else {
                    2_400
                };
                let avail_auto = total_cap.saturating_sub(base_bytes + 256).min(auto_cap);
                let options = SliceOptions::new(&req, avail_auto, &resp.results);
                if avail_auto >= 300
                    && let Ok((guard, mut raw_slices, mut slice_redacted, pending)) = self
                        .read_session_slices(
                            session_id,
                            decisive_specs,
                            options,
                            &resp.results,
                            &documents,
                        )
                        .await
                {
                    session_slice_guard = Some(guard);
                    raw_slices = replace_near_full_auto_slices(raw_slices, avail_auto, &documents)?;
                    let (mut kept, mut used) = (Vec::<FileSliceResult>::new(), 0usize);
                    for s in raw_slices {
                        if s.start_line == 0 || s.content.is_empty() {
                            continue;
                        }
                        if s.cache_hit
                            && s.content == INTRA_BATCH_NOTICE
                            && !kept.iter().any(|prior| {
                                !prior.cache_hit
                                    && prior.path == s.path
                                    && prior.start_line <= s.start_line
                                    && prior.end_line >= s.end_line
                            })
                        {
                            continue;
                        }
                        let slen = crate::mcp::slice_section_len(&s) + 2;
                        if used + slen <= avail_auto {
                            used += slen;
                            kept.push(s);
                        }
                    }
                    if !kept.is_empty() {
                        resp.results
                            .push(ExploreResultItem::Slices { slices: kept });
                        let prev_red_len = resp.redacted_paths.len();
                        resp.redacted_paths.append(&mut slice_redacted);
                        resp.redacted_paths.sort();
                        resp.redacted_paths.dedup();
                        if resp.redacted_paths.len() != prev_red_len {
                            resp.redacted_section = None;
                        }
                        pending_dedup = Some(pending);
                    }
                }
            }
        }

        documents.check_cancelled()?;

        self.prepare_redacted_section(&mut resp, &documents).await?;

        // CLI/library calls without an output cap retain the requested page size.
        let budget_report =
            if is_pure_spill && req.max_inline_bytes.is_none() && !req.economic_budget {
                None
            } else {
                self.apply_explore_budget(
                    &root,
                    &mut resp,
                    &mut pending_dedup,
                    total_cap,
                    req.economic_budget,
                    &documents,
                )
                .await?
            };

        documents.check_cancelled()?;
        // Code Mode callbacks feed the script, not the display. Session-bound
        // follow-up attachments still need an acknowledgement for visible lines.
        if req.internal_peek && session_id.is_none() {
            return Ok((resp, None));
        }
        let slices = pending_dedup.map(|plan| plan.delivered(&resp, &documents, req.internal_peek));
        let saved_bytes = slices.as_ref().map_or(0, |p| p.saved_bytes);
        // Only pages surviving the response budget count. A spill-only acknowledgement
        // must never advance the session's source-read window.
        let spill_reads: Vec<u64> = resp
            .results
            .iter()
            .filter_map(|item| match item {
                ExploreResultItem::Spill(page) => {
                    Some(page.chunks.iter().map(|ch| ch.content.len() as u64).sum())
                }
                _ => None,
            })
            .collect();
        let needs_ack = slices.is_some() || !spill_reads.is_empty();
        let telemetry = (saved_bytes > 0
            || budget_report.is_some()
            || !resp.redacted_paths.is_empty()
            || !spill_reads.is_empty())
        .then(|| ExploreTelemetry {
            worktree_id: discover_repo(&root).worktree_id,
            budget: budget_report,
            redacted_paths: resp.redacted_paths.len(),
            spill_reads,
        });
        let commit = if req.defer_session_commit && needs_ack {
            Some(PendingExploreCommit { slices, telemetry })
        } else {
            self.commit_explore(PendingExploreCommit { slices, telemetry });
            None
        };
        drop(session_slice_guard);
        Ok((resp, commit))
    }

    fn record_explore_telemetry(&self, telemetry: ExploreTelemetry, saved_bytes: usize) {
        for bytes in telemetry.spill_reads {
            self.store.record_telemetry_nowait(
                &telemetry.worktree_id,
                olem_store::SPILL_READ_TOOL,
                0,
                bytes,
                bytes,
                0,
                "",
            );
        }
        if saved_bytes == 0 && telemetry.budget.is_none() && telemetry.redacted_paths == 0 {
            return;
        }
        let (raw, folded) = telemetry
            .budget
            .as_ref()
            .map_or((0, 0), |r| (r.raw_bytes, r.folded_bytes));
        self.store.record_telemetry_nowait(
            &telemetry.worktree_id,
            "olem_explore",
            saved_bytes as u64,
            raw,
            folded,
            telemetry.redacted_paths as u64,
            if telemetry.budget.is_some() {
                "budget_trim"
            } else {
                "dedup_or_redact"
            },
        );
    }

    /// `implicit` marks outlines nobody asked for (scope hints, whole-file fallback); those skip
    /// documents that fail `worth_implicit_parse`.
    pub(super) async fn resolve_cached_outlines(
        &self,
        rel_paths: &[String],
        documents: &Arc<ExploreDocuments>,
        implicit: bool,
    ) -> Result<(Vec<FileOutline>, Vec<String>, Vec<String>)> {
        let (ready, redacted, problems) = self
            .outline_documents(rel_paths, documents, implicit)
            .await?;
        let outlines = ready
            .into_iter()
            .map(|(path, doc)| {
                let outline = doc.outline.get().unwrap();
                FileOutline {
                    path,
                    grammar: outline.grammar,
                    total_lines: outline.total_lines,
                    symbols: outline.symbols.clone(),
                }
            })
            .collect();
        Ok((outlines, redacted, problems))
    }

    pub(super) async fn outline_documents(
        &self,
        rel_paths: &[String],
        documents: &Arc<ExploreDocuments>,
        implicit: bool,
    ) -> Result<(
        Vec<(String, Arc<ExploreDocument>)>,
        Vec<String>,
        Vec<String>,
    )> {
        let cached: Option<Vec<_>> = rel_paths
            .iter()
            .map(|rel| {
                let doc = documents.get_cached(Path::new(rel))?;
                doc.outline.get()?;
                Some((rel.clone(), doc))
            })
            .collect();
        if let Some(outlines) = cached {
            return Ok((outlines, Vec::new(), Vec::new()));
        }

        let paths = rel_paths.to_vec();
        let (staged, redacted, problems) = documents
            .run(move |docs| {
                enum Input {
                    File(String, Arc<ExploreDocument>, GrammarId),
                    Redacted(String),
                    Unavailable(String),
                    Skip,
                }
                let stage = |rel: String| -> Result<Input> {
                    docs.check_cancelled()?;
                    let canon = match docs.canonicalize(Path::new(&rel)) {
                        Ok(canon) if canon.starts_with(&docs.root) => canon,
                        Ok(_) => {
                            return Ok(Input::Unavailable(format!("{rel} (outside workspace)")));
                        }
                        Err(e) => return Ok(Input::Unavailable(format!("{rel} ({e})"))),
                    };
                    if docs.sensitive(&canon) {
                        return Ok(Input::Redacted(rel));
                    }
                    let doc = match docs.get_canonical(&canon) {
                        Ok(doc) => doc,
                        Err(e) => {
                            docs.check_cancelled()?;
                            return Ok(Input::Unavailable(format!("{rel} ({e})")));
                        }
                    };
                    if implicit && doc.outline.get().is_none() && !doc.worth_implicit_parse() {
                        return Ok(Input::Skip);
                    }
                    Ok(Input::File(rel, doc, GrammarId::from_path(&canon)))
                };
                docs.prefetch(paths.iter().map(String::as_str))?;
                let items: Vec<_> = if paths.len() >= 3 {
                    paths.into_par_iter().map(&stage).collect()
                } else {
                    paths.into_iter().map(&stage).collect()
                };
                let (mut staged, mut redacted, mut problems) = (Vec::new(), Vec::new(), Vec::new());
                for item in items {
                    match item? {
                        Input::File(rel, doc, grammar) => staged.push((rel, doc, grammar)),
                        Input::Redacted(path) => redacted.push(path),
                        Input::Unavailable(detail) => problems.push(detail),
                        Input::Skip => {}
                    }
                }
                Ok((staged, redacted, problems))
            })
            .await?;
        let keys: Vec<(String, String)> = staged
            .iter()
            .filter(|(_, doc, _)| doc.outline.get().is_none())
            .map(|(_, doc, g)| {
                (
                    doc.hash.clone(),
                    super::impact_verify::index_ast_grammar_id(*g),
                )
            })
            .collect();
        let cached_map = if keys.is_empty() {
            HashMap::new()
        } else {
            self.store.ast_get_batch(keys).await?
        };
        let (staged, to_store) = documents
            .run(move |docs| {
                let fill =
                    |(rel, doc, grammar): &(String, Arc<ExploreDocument>, GrammarId)| -> Result<_> {
                        docs.check_cancelled()?;
                        if doc.outline.get().is_some() {
                            return Ok(None);
                        }
                        let key = (
                            doc.hash.clone(),
                            super::impact_verify::index_ast_grammar_id(*grammar),
                        );
                        if let Some(blob) = cached_map.get(&key)
                            && let Ok(outline) = serde_json::from_slice::<FileOutline>(blob)
                        {
                            let _ = doc.outline.set(outline);
                            return Ok(None);
                        }
                        let bytes = serde_json::to_vec(doc.outline(rel, *grammar))?;
                        Ok(Some((key.0, key.1, bytes)))
                    };
                let store: Result<Vec<_>> = if staged.len() >= 3 {
                    staged
                        .par_iter()
                        .filter_map(|item| fill(item).transpose())
                        .collect()
                } else {
                    staged
                        .iter()
                        .filter_map(|item| fill(item).transpose())
                        .collect()
                };
                anyhow::Ok((staged, store?))
            })
            .await?;
        if !to_store.is_empty()
            && let Err(error) = self.store.ast_put_batch(to_store).await
        {
            olem_proto::log_daemon_event(
                "warn",
                "explore_outline_store",
                &format!("root={:?} error={error:#}", documents.root),
            );
        }
        let ready = staged
            .into_iter()
            .map(|(path, doc, _)| (path, doc))
            .collect();
        Ok((ready, redacted, problems))
    }

    fn read_slices_dedup_unlocked(
        &self,
        session_key: &str,
        requests: &[SliceRequest],
        options: SliceOptions,
        documents: &ExploreDocuments,
    ) -> Result<PreparedSlices> {
        documents.prefetch(requests.iter().map(|req| req.path.as_str()))?;
        let staged = stage_slices(requests, documents)?;
        let mut seen = HashSet::new();
        let missing: Vec<_> = staged
            .iter()
            .filter_map(|item| match item {
                StagedSlice::Missing { symbol, .. } if seen.insert(*symbol) => {
                    Some((*symbol).to_owned())
                }
                _ => None,
            })
            .collect();
        let definitions = find_definitions_elsewhere_batch(&missing, documents)?;
        let requested: HashSet<_> = staged
            .iter()
            .filter_map(|item| match item {
                StagedSlice::Loaded { req, canon, .. }
                    if !req.fresh || (options.include_micro_defs && !options.peek) =>
                {
                    Some(canon)
                }
                _ => None,
            })
            .chain(
                definitions
                    .values()
                    .flatten()
                    .map(|location| &location.canon),
            )
            .collect();

        let now = now_secs();
        let mut shard = match options.context {
            olem_proto::ReadContext::Unbound => SessionReadState::shared(now),
            _ => self.session_shard_get_or_create(session_key, now),
        };
        let (observed_clear_epoch, working_entries, last_hits) = {
            let mut sess = shard.lock();
            // Compare epochs and snapshot the read ranges under the same lock.
            // A late request and its eventual acknowledgement must stay isolated.
            if let olem_proto::ReadContext::Bound(epoch) = options.context {
                if epoch > sess.context_epoch {
                    sess.clear_reads(None);
                    sess.context_epoch = epoch;
                } else if epoch < sess.context_epoch {
                    drop(sess);
                    shard = SessionReadState::shared(now);
                    sess = shard.lock();
                }
            }
            sess.expire_reads(now);
            let min_valid_call = (sess.call_seq + 1).saturating_sub(DEDUP_SLIDING_WINDOW_CALLS);
            let mut entries = HashMap::new();
            for (key, spans) in &sess.entries {
                if key.git_commit.as_deref() == documents.commit() && requested.contains(&key.path)
                {
                    let active: Vec<_> = spans
                        .iter()
                        .filter(|s| s.loaded_at_call >= min_valid_call)
                        .cloned()
                        .collect();
                    if !active.is_empty() {
                        entries.insert(key.clone(), active);
                    }
                }
            }
            let last_hits = if options.peek {
                ReadRanges::new()
            } else {
                sess.last_hits.clone()
            };
            (sess.clear_epoch, entries, last_hits)
        };
        let mut plan = SessionReadPlan {
            shard,
            observed_clear_epoch,
            repeated_fresh: false,
            single_request: match staged.as_slice() {
                [StagedSlice::Loaded { range, doc, .. }] => {
                    let (start, end) = range.unwrap_or((1, doc.line_count()));
                    Some((start, end, options.include_micro_defs))
                }
                _ => None,
            },
            deferred_sources: HashMap::new(),
            unranged_whole_file_indices: HashSet::new(),
        };
        let mut redacted_paths = Vec::new();
        let mut candidates = HashMap::new();
        let mut previous = HashMap::new();
        let effective_cap = options
            .inline_cap
            .max(explore_budget::MIN_TOTAL_BUDGET_BYTES);
        let mut out = Vec::with_capacity(staged.len());
        for item in staged {
            documents.check_cancelled()?;
            let (req, req_path, canon_file, document, range) = match item {
                StagedSlice::Immediate(result) => {
                    out.push(result);
                    continue;
                }
                StagedSlice::Redacted(path) => {
                    redacted_paths.push(path.to_owned());
                    continue;
                }
                StagedSlice::Loaded {
                    req,
                    canon,
                    doc,
                    range,
                } => (req, &req.path, canon, doc, range),
                StagedSlice::Missing {
                    req,
                    symbol,
                    canon,
                    doc,
                } => {
                    let Some(target) =
                        symbol_miss(&doc, &req.path, &canon, symbol, &definitions, &mut out)
                    else {
                        continue;
                    };
                    (
                        req,
                        &target.path,
                        target.canon.clone(),
                        Arc::clone(&target.doc),
                        Some(target.range),
                    )
                }
            };
            let key = documents.read_key(canon_file, &document);
            let total_lines = document.line_count();
            let (start_l, end_l) = range.unwrap_or((1, total_lines));
            let rev = key.git_commit.is_none().then_some(&key.hash[..6]);
            let mut source = source_slice(req_path, rev, total_lines, start_l, end_l);
            let mut cross_revision = false;
            let spans = working_entries.get(&key).map_or(&[][..], Vec::as_slice);
            if req.fresh {
                // Always return requested source. A repeat is a chance to explain
                // how to avoid forcing the same source into the next response.
                plan.repeated_fresh |= options.include_micro_defs
                    && !options.peek
                    && end_l.saturating_sub(start_l) >= MIN_PARTIAL_HIT_LINES - 1
                    && spans
                        .iter()
                        .any(|s| s.start_line <= start_l && s.end_line >= end_l);
            } else {
                let denied = last_hits.get(&key).map_or(&[][..], Vec::as_slice);
                // The same single range has identical annotations and
                // redaction at this hash. Reuse its measured size, not
                // an estimate based on the unredacted bytes on disk.
                if plan.single_request.is_some()
                    && !(start_l == 1
                        && end_l == total_lines
                        && options.outlined.contains(req_path))
                    && !denied.iter().any(|&(s, e)| s <= end_l && e >= start_l)
                    && let Some(size) = spans
                        .iter()
                        .find(|s| (s.start_line, s.end_line) == (start_l, end_l))
                        .and_then(|s| s.rendered_size)
                        .filter(|size| size.include_micro_defs == options.include_micro_defs)
                {
                    let mut hit = source.clone();
                    hit.cache_hit = true;
                    hit.content = "[Cache Hit]".into();
                    let original = size.excluding_path + hit.path.len();
                    let cost = crate::mcp::slice_section_len(&hit);
                    if cost < original {
                        hit.saved_bytes = original - cost;
                        out.push(hit);
                        continue;
                    }
                }
                let same = spans.iter().map(|s| (s.start_line, s.end_line));
                let mut ranges: Vec<_> = covered_ranges(same, denied, start_l, end_l)
                    .into_iter()
                    .map(|(s, e)| {
                        let notice = if (s, e) == (start_l, end_l) {
                            "[Cache Hit]".to_owned()
                        } else {
                            format!("[Cache Hit] L{s}-L{e}")
                        };
                        (s, e, notice)
                    })
                    .collect();
                if ranges.is_empty()
                    && !denied.iter().any(|&(s, e)| s <= start_l && e >= end_l)
                    && key.git_commit.is_none()
                    && let Some(revision) = previous.entry(key.path.clone()).or_insert_with(|| {
                        PreviousRevision::find(&document, &key, &working_entries)
                    })
                {
                    ranges = revision.candidates(start_l, end_l, denied);
                    cross_revision = !ranges.is_empty();
                }
                candidates.insert(out.len(), ranges);
            }
            if range.is_none() && !req.full && documents.snapshot.is_none() {
                plan.unranged_whole_file_indices.insert(out.len());
            }
            // Continuations can cover the entire rest of a large file. Format only the
            // page being delivered instead of redacting that tail again on each read.
            if range.is_none() || documents.snapshot.is_some() {
                let estimated_content_bytes = estimate_formatted_bytes(&document, start_l, end_l);
                if candidates.get(&out.len()).is_none_or(Vec::is_empty)
                    && crate::mcp::slice_section_len(&source) + 1 + estimated_content_bytes
                        > effective_cap
                {
                    plan.deferred_sources.insert(
                        out.len(),
                        DeferredSource {
                            document,
                            estimated_content_bytes,
                        },
                    );
                    out.push(source);
                    continue;
                }
            }
            source.content = format_and_redact_slice_lines(&document, start_l, end_l);
            if cross_revision && !shown_verbatim(&document, &source) {
                candidates.remove(&out.len());
            }
            out.push(source);
        }
        Ok(PreparedSlices {
            slices: out,
            redacted: redacted_paths,
            candidates,
            plan,
        })
    }

    /// Attached source goes through another renderer. Only allow it to
    /// confirm subsets of this exact response, never new paths or ranges.
    pub(crate) fn commit_attached_slices(
        &self,
        mut commit: PendingExploreCommit,
        delivered: &[(String, usize, usize)],
    ) {
        let Some(pending) = &mut commit.slices else {
            return;
        };
        let mut selected = Vec::new();
        for (path, key, span) in std::mem::take(&mut pending.loaded) {
            let visible = delivered
                .iter()
                .filter(|(p, _, _)| *p == path)
                .map(|&(_, s, e)| (s, e));
            for (start_line, end_line) in intersect_ranges(visible, span.start_line, span.end_line)
            {
                selected.push((
                    path.clone(),
                    key.clone(),
                    ReadSpanRecord {
                        start_line,
                        end_line,
                        rendered_size: None,
                        ..span
                    },
                ));
            }
        }
        if selected.is_empty() {
            return;
        }
        pending.loaded = selected;
        // The attachment renderer discards notices and only shows source.
        pending.peek = true;
        pending.hits.clear();
        pending.saved_bytes = 0;
        if let Some(telemetry) = &mut commit.telemetry {
            telemetry.spill_reads.clear();
        }
        self.commit_explore(commit);
    }

    pub(crate) fn commit_explore(&self, commit: PendingExploreCommit) {
        let mut saved_bytes = 0;
        if let Some(pending) = commit.slices {
            let now = now_secs();
            let mut sess = pending.shard.lock();
            if sess.clear_epoch == pending.observed_clear_epoch {
                sess.last_active_secs = now;
                sess.call_seq += 1;
                let call = sess.call_seq;
                let min_valid_call = call.saturating_sub(DEDUP_SLIDING_WINDOW_CALLS);
                sess.entries.retain(|_, spans| {
                    spans.retain(|s| s.loaded_at_call >= min_valid_call);
                    !spans.is_empty()
                });
                if !pending.peek {
                    sess.last_hits = pending.hits;
                }
                for (_, key, mut range) in pending.loaded {
                    let spans = sess.entries.entry(key).or_default();
                    spans
                        .retain(|r| r.start_line < range.start_line || r.end_line > range.end_line);
                    range.loaded_at_call = call;
                    spans.push(range);
                }
            }
            saved_bytes = pending.saved_bytes;
            self.total_dedup_saved_bytes
                .fetch_add(saved_bytes, Ordering::Relaxed);
        }
        if let Some(telemetry) = commit.telemetry {
            self.record_explore_telemetry(telemetry, saved_bytes);
        }
    }

    /// Computes `(path, start_line, end_line)` intervals fetched from `explore_session` that were
    /// subsequently dropped or truncated during post-hoc MCP response capping.
    pub fn compute_dropped_slice_spans(
        fetched: &[FileSliceResult],
        delivered: &[(String, usize, usize)],
    ) -> Vec<(String, usize, usize)> {
        let mut dropped = Vec::new();
        for f in fetched {
            if f.cache_hit || f.start_line == 0 || f.end_line < f.start_line {
                continue;
            }
            let actual = delivered
                .iter()
                .filter(|(p, _, _)| *p == f.path)
                .map(|&(_, s, e)| (s, e));
            let visible = intersect_ranges(actual, f.start_line, f.end_line);
            for_each_gap(f.start_line, f.end_line, &visible, |start, end| {
                dropped.push((f.path.clone(), start, end));
            });
        }
        dropped
    }

    /// Subtracts `drop_spans` (`(rel_path, start_line, end_line)`) from `SessionReadMap` so lines
    /// dropped or truncated after `explore_session` do not falsely return `[Cache Hit]` later.
    pub fn drop_session_read_spans(
        &self,
        root: &Path,
        session_id: &str,
        drop_spans: &[(String, usize, usize)],
    ) {
        if drop_spans.is_empty() {
            return;
        }
        let Some(shard) = self.session_shard_get(session_id) else {
            return;
        };
        // A file can be replaced while its response is in transit. Resolve
        // each name once, outside the session lock, retaining absent paths.
        let root = olem_proto::normalize_canon_path(root);
        let mut files = HashMap::new();
        let mut dropped: HashMap<_, Vec<_>> = HashMap::new();
        for (path, start, end) in drop_spans {
            if *start == 0 || end < start {
                continue;
            }
            let file = files
                .entry(path)
                .or_insert_with(|| olem_proto::normalize_canon_path(&root.join(path)));
            if file.starts_with(&root) {
                dropped
                    .entry(file.clone())
                    .or_default()
                    .push((*start, *end));
            }
        }
        for ranges in dropped.values_mut() {
            merge_ranges(ranges, 1, usize::MAX);
        }
        shard.lock().entries.retain(|key, spans| {
            if key.git_commit.is_some() {
                return true;
            }
            let file = &key.path;
            #[cfg(windows)]
            let file = &olem_proto::strip_windows_verbatim_prefix(file.clone());
            if let Some(excluded) = dropped.get(file) {
                for span in std::mem::take(spans) {
                    for_each_gap(
                        span.start_line,
                        span.end_line,
                        excluded,
                        |start_line, end_line| {
                            let unchanged =
                                start_line == span.start_line && end_line == span.end_line;
                            spans.push(ReadSpanRecord {
                                start_line,
                                end_line,
                                rendered_size: span.rendered_size.filter(|_| unchanged),
                                ..span
                            });
                        },
                    );
                }
            }
            !spans.is_empty()
        });
    }

    /// Reconciles `SessionReadMap` after post-hoc MCP response capping so any slice lines dropped
    /// or truncated after `explore_session` do not count as already-delivered context.
    pub fn reconcile_delivered_slice_spans(
        &self,
        root: &Path,
        session_id: &str,
        fetched: &[FileSliceResult],
        delivered: &[(String, usize, usize)],
    ) {
        let drop_spans = Self::compute_dropped_slice_spans(fetched, delivered);
        self.drop_session_read_spans(root, session_id, &drop_spans);
    }
}

#[tokio::test]
async fn dropping_a_request_cancels_its_background_search() {
    let cancelled = Arc::new(AtomicBool::new(false));
    let search = Arc::clone(&cancelled);
    let (ready, started) = tokio::sync::oneshot::channel();
    let request = tokio::spawn(async move {
        let _watchdog =
            DeadlineWatchdog::arm(Instant::now() + DEFAULT_EXPLORE_DEADLINE, None, cancelled);
        ready.send(()).unwrap();
        std::future::pending::<()>().await;
    });
    started.await.unwrap();
    request.abort();
    assert!(request.await.unwrap_err().is_cancelled());
    assert!(search.load(Ordering::Relaxed));
}

#[tokio::test]
async fn near_full_auto_slice_replacement_respects_combined_batch_budget() {
    let dir = tempfile::tempdir().unwrap();
    let root = olem_proto::normalize_canon_path(dir.path());
    let mk_file = |name: &str| {
        let mut src = String::new();
        for i in 1..=20 {
            src.push_str(&format!("pub fn f{i}() {{ let _v = \"{name}-{i:02}\"; }}\n"));
        }
        std::fs::write(root.join(name), src).unwrap();
    };
    mk_file("a.rs");
    mk_file("b.rs");

    let engine = OlemEngine::open(&root).unwrap();
    let documents = ExploreDocuments::for_test(&engine, root.clone());
    let mk_slice = |name: &str| {
        let doc = documents.get(Path::new(name)).unwrap();
        FileSliceResult {
            path: name.to_owned(),
            start_line: 1,
            end_line: 16,
            total_lines: 20,
            content: format_and_redact_slice_lines(&doc, 1, 16),
            rev: Some("abc123".into()),
            ..Default::default()
        }
    };
    let mk_full_len = |name: &str| {
        let doc = documents.get(Path::new(name)).unwrap();
        let full = FileSliceResult {
            path: name.to_owned(),
            start_line: 1,
            end_line: 20,
            total_lines: 20,
            content: format_and_redact_slice_lines(&doc, 1, 20),
            rev: Some("abc123".into()),
            ..Default::default()
        };
        crate::mcp::slice_section_len(&full) + 2
    };
    let a = mk_slice("a.rs");
    let b = mk_slice("b.rs");
    let orig_a = crate::mcp::slice_section_len(&a) + 2;
    let orig_b = crate::mcp::slice_section_len(&b) + 2;
    let full_a = mk_full_len("a.rs");
    let full_b = mk_full_len("b.rs");
    // Budget fits (full_a + orig_b), but cannot fit (full_a + full_b).
    let budget = full_a + orig_b;
    assert!(orig_a + orig_b <= budget && full_a + full_b > budget);

    let out = replace_near_full_auto_slices(vec![a, b], budget, &documents).unwrap();
    assert_eq!(out.len(), 2);
    assert_eq!((out[0].path.as_str(), out[0].end_line), ("a.rs", 20));
    assert_eq!((out[1].path.as_str(), out[1].end_line), ("b.rs", 16));
    engine.shutdown().await;
}
