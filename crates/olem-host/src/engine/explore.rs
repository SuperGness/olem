use super::*;
use olem_graph::outline::{
    SymbolSpan, Tree, collect_symbol_spans_with_tree, extract_outline_from_spans,
    find_import_block_span_with_tree, find_symbol_spans_in,
    leading_attributed_start_byte_with_offsets,
};
use olem_graph::parse_tree;
use std::io::Read;

const MAX_EXPLORE_FILE_BYTES: usize = 64 * 1024 * 1024;
const MAX_EXPLORE_DOCUMENT_BYTES: usize = 128 * 1024 * 1024;
const DEFAULT_EXPLORE_DEADLINE: Duration = Duration::from_secs(30);
const MAX_EXPLORE_FALLBACK_SCANS: usize = 3;
const MAX_EXPLORE_FALLBACK_BUDGET: Duration = Duration::from_secs(4);
const MIN_PARTIAL_HIT_LINES: usize = 8;
const OUTLINE_DIR_MAX_FILES: usize = 12;
const OUTLINE_DIR_MAX_DEPTH: usize = 3;
const OUTLINE_DIR_LISTED_NAMES: usize = 8;
const REDIRECT_MAX_FILES: usize = 12;
const REDIRECT_MAX_DEFS: usize = 5;

pub(super) struct ExploreFallbackBudget {
    remaining_scans: AtomicUsize,
    spent_ms: AtomicU64,
    max_ms: u64,
}

impl Default for ExploreFallbackBudget {
    fn default() -> Self {
        Self::new(MAX_EXPLORE_FALLBACK_SCANS, MAX_EXPLORE_FALLBACK_BUDGET)
    }
}

impl ExploreFallbackBudget {
    pub(super) fn new(max_scans: usize, max_duration: Duration) -> Self {
        Self {
            remaining_scans: AtomicUsize::new(max_scans),
            spent_ms: AtomicU64::new(0),
            max_ms: max_duration.as_millis().min(u64::MAX as u128) as u64,
        }
    }

    pub(super) fn try_acquire(
        &self,
        documents: &ExploreDocuments,
    ) -> Option<FallbackScanGuard<'_>> {
        if documents.check_cancelled().is_err()
            || self.spent_ms.load(Ordering::Relaxed) >= self.max_ms
            || documents.remaining_budget() <= Duration::from_millis(50)
        {
            return None;
        }
        self.remaining_scans
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
            .ok()?;
        Some(FallbackScanGuard {
            budget: self,
            started: Instant::now(),
        })
    }
}

pub(super) struct FallbackScanGuard<'a> {
    budget: &'a ExploreFallbackBudget,
    started: Instant,
}

impl Drop for FallbackScanGuard<'_> {
    fn drop(&mut self) {
        let elapsed = self.started.elapsed().as_millis().min(u64::MAX as u128) as u64;
        self.budget.spent_ms.fetch_add(elapsed, Ordering::Relaxed);
    }
}

struct DeadlineWatchdog(Option<tokio::task::JoinHandle<()>>);

impl DeadlineWatchdog {
    fn arm(
        deadline: Instant,
        user_cancel: Option<Arc<AtomicBool>>,
        effective_cancel: Arc<AtomicBool>,
    ) -> Self {
        let deadline_tokio = tokio::time::Instant::from_std(deadline);
        let handle = tokio::spawn(async move {
            if let Some(uc) = user_cancel {
                loop {
                    let now = tokio::time::Instant::now();
                    if uc.load(Ordering::Relaxed) || now >= deadline_tokio {
                        effective_cancel.store(true, Ordering::Relaxed);
                        return;
                    }
                    tokio::time::sleep_until((now + Duration::from_millis(50)).min(deadline_tokio))
                        .await;
                }
            } else {
                tokio::time::sleep_until(deadline_tokio).await;
                effective_cancel.store(true, Ordering::Relaxed);
            }
        });
        Self(Some(handle))
    }
}

impl Drop for DeadlineWatchdog {
    fn drop(&mut self) {
        if let Some(h) = self.0.take() {
            h.abort();
        }
    }
}

pub(super) fn build_bounded_line_offsets(text: &str, max_doc_bytes: usize) -> Result<Vec<usize>> {
    anyhow::ensure!(
        text.len() <= max_doc_bytes,
        "file line index exceeds explore execution byte limit"
    );
    if text.is_empty() {
        return Ok(Vec::new());
    }
    let max_lines = (max_doc_bytes - text.len()) / std::mem::size_of::<usize>();
    anyhow::ensure!(
        max_lines >= 1,
        "file line index exceeds explore execution byte limit"
    );
    let bytes = text.as_bytes();
    let init_cap = (bytes.len() / 40 + 1).clamp(1, 65_536).min(max_lines);
    let mut offsets = Vec::with_capacity(init_cap);
    offsets.push(0);
    let scan_end = bytes.len() - 1;
    for newline in memchr::memchr_iter(b'\n', bytes) {
        if newline >= scan_end {
            break;
        }
        if offsets.len() == max_lines {
            anyhow::bail!("file line index exceeds explore execution byte limit");
        }
        offsets.push(newline + 1);
    }
    Ok(offsets)
}

pub(super) struct ExploreDocument {
    core: Arc<CachedDocCore>,
    trees: Mutex<HashMap<GrammarId, Option<Arc<Tree>>>>,
    symbol_spans: Mutex<HashMap<GrammarId, Arc<Vec<SymbolSpan>>>>,
    tree_parses: AtomicUsize,
    metrics: Option<Arc<ExploreRuntimeMetrics>>,
}

impl std::ops::Deref for ExploreDocument {
    type Target = CachedDocCore;

    fn deref(&self) -> &Self::Target {
        &self.core
    }
}

impl ExploreDocument {
    fn from_core(core: Arc<CachedDocCore>, metrics: Option<Arc<ExploreRuntimeMetrics>>) -> Self {
        Self {
            core,
            trees: Mutex::new(HashMap::new()),
            symbol_spans: Mutex::new(HashMap::new()),
            tree_parses: AtomicUsize::new(0),
            metrics,
        }
    }

    fn decode_core(
        bytes: &[u8],
        raw_hash: blake3::Hash,
        metrics: Option<&Arc<ExploreRuntimeMetrics>>,
    ) -> Result<Arc<CachedDocCore>> {
        let text = DecodedFile::decode_text(bytes);
        let line_offsets = build_bounded_line_offsets(&text, MAX_EXPLORE_DOCUMENT_BYTES)?;
        let cr_count = text.as_bytes().iter().filter(|&&b| b == b'\r').count();
        if let Some(m) = metrics {
            m.files_decoded.fetch_add(1, Ordering::Relaxed);
        }
        Ok(Arc::new(CachedDocCore {
            text,
            hash: raw_hash.to_hex().to_string(),
            line_offsets,
            cr_count,
            outline: OnceLock::new(),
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
        if let Some(cached) = self.trees.lock().get(&grammar) {
            return cached.clone();
        }
        self.tree_parses.fetch_add(1, Ordering::Relaxed);
        if let Some(ref m) = self.metrics {
            m.tree_parses.fetch_add(1, Ordering::Relaxed);
        }
        let parsed = parse_tree(grammar, &self.text).map(Arc::new);
        self.trees.lock().entry(grammar).or_insert(parsed).clone()
    }

    fn symbol_spans(&self, grammar: GrammarId) -> Arc<Vec<SymbolSpan>> {
        if let Some(cached) = self.symbol_spans.lock().get(&grammar) {
            return Arc::clone(cached);
        }
        if let Some(ref m) = self.metrics
            && let Some(cached_global) = m.span_cache.lock().get(&self.hash, grammar)
        {
            m.span_cache_hits.fetch_add(1, Ordering::Relaxed);
            return Arc::clone(
                self.symbol_spans
                    .lock()
                    .entry(grammar)
                    .or_insert(cached_global),
            );
        }
        let spans = match self.tree(grammar) {
            Some(t) => collect_symbol_spans_with_tree(grammar, &self.text, &t),
            None => olem_graph::collect_symbol_spans(grammar, &self.text),
        };
        let arc_spans = Arc::new(spans);
        if let Some(ref m) = self.metrics {
            m.span_cache
                .lock()
                .insert(self.hash.clone(), grammar, Arc::clone(&arc_spans));
        }
        Arc::clone(self.symbol_spans.lock().entry(grammar).or_insert(arc_spans))
    }

    fn find_symbol_spans(&self, grammar: GrammarId, symbol: &str) -> Vec<SymbolSpan> {
        find_symbol_spans_in(&self.symbol_spans(grammar), symbol)
    }

    fn find_import_block_span(&self, grammar: GrammarId) -> Option<SymbolSpan> {
        let tree = self.tree(grammar)?;
        find_import_block_span_with_tree(grammar, &self.text, &tree)
    }

    fn leading_attributed_start_byte(&self, sym_start_byte: usize) -> (usize, usize) {
        leading_attributed_start_byte_with_offsets(&self.text, &self.line_offsets, sym_start_byte)
    }

    fn outline(&self, path: &str, grammar: GrammarId) -> FileOutline {
        let mut outline = self
            .outline
            .get_or_init(|| {
                extract_outline_from_spans(
                    path,
                    grammar,
                    self.line_count(),
                    &self.symbol_spans(grammar),
                )
            })
            .clone();
        outline.path = path.to_string();
        outline
    }
}

pub(super) struct ExploreDocuments {
    pub(super) root: PathBuf,
    cancel: Option<Arc<AtomicBool>>,
    deadline_cancel: Option<Arc<AtomicBool>>,
    deadline: Instant,
    canonical_paths: Mutex<HashMap<PathBuf, PathBuf>>,
    files: Mutex<HashMap<PathBuf, Arc<ExploreDocument>>>,
    retained_bytes: AtomicUsize,
    metrics: Option<Arc<ExploreRuntimeMetrics>>,
}

impl ExploreDocuments {
    fn with_deadline(
        root: &Path,
        cancel: Option<Arc<AtomicBool>>,
        deadline_cancel: Option<Arc<AtomicBool>>,
        timeout: Duration,
        metrics: Option<Arc<ExploreRuntimeMetrics>>,
    ) -> Self {
        Self {
            root: fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf()),
            cancel,
            deadline_cancel,
            deadline: Instant::now() + timeout,
            canonical_paths: Mutex::new(HashMap::new()),
            files: Mutex::new(HashMap::new()),
            retained_bytes: AtomicUsize::new(0),
            metrics,
        }
    }

    pub(super) fn scan_cancel(&self) -> Option<Arc<AtomicBool>> {
        self.deadline_cancel.clone().or_else(|| self.cancel.clone())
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
            !self
                .deadline_cancel
                .as_deref()
                .is_some_and(|c| c.load(Ordering::Relaxed))
                && Instant::now() < self.deadline,
            "explore timed out"
        );
        Ok(())
    }

    pub(super) fn canonicalize(&self, path: &Path) -> std::io::Result<PathBuf> {
        if let Some(cached) = self.canonical_paths.lock().get(path).cloned() {
            return Ok(cached);
        }
        let candidate = if path.is_absolute() {
            path.to_path_buf()
        } else {
            self.root.join(path)
        };
        let canon = fs::canonicalize(&candidate)?;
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
        if let Some(doc) = self.files.lock().get(canon).cloned() {
            return Ok(doc);
        }
        let metadata = fs::metadata(canon)?;
        anyhow::ensure!(
            metadata.is_file(),
            "'{}' is not a regular file",
            canon.display()
        );
        let stamp = explore_file_stamp(&metadata);
        if let Some(ref metrics) = self.metrics
            && let Some(stamp) = stamp
            && let Some(core) = metrics.doc_cache.lock().get_by_stamp(canon, stamp)
        {
            let doc = Arc::new(ExploreDocument::from_core(core, self.metrics.clone()));
            let size = doc.text.len() + doc.line_offsets.len() * std::mem::size_of::<usize>();
            let mut files = self.files.lock();
            if let Some(existing) = files.get(canon) {
                return Ok(Arc::clone(existing));
            }
            anyhow::ensure!(
                self.retained_bytes
                    .load(Ordering::Relaxed)
                    .saturating_add(size)
                    <= MAX_EXPLORE_DOCUMENT_BYTES,
                "request exceeds explore execution byte limit"
            );
            self.retained_bytes.fetch_add(size, Ordering::Relaxed);
            files.insert(canon.to_path_buf(), Arc::clone(&doc));
            return Ok(doc);
        }
        let file = fs::File::open(canon)?;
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
        if let Some(ref m) = self.metrics {
            m.files_read.fetch_add(1, Ordering::Relaxed);
            m.bytes_read
                .fetch_add(bytes.len() as u64, Ordering::Relaxed);
        }
        self.check_cancelled()?;
        let raw_hash = blake3::hash(&bytes);
        let digest = *raw_hash.as_bytes();
        let core = if let Some(cached_core) = self
            .metrics
            .as_ref()
            .and_then(|m| m.doc_cache.lock().get(canon, digest))
        {
            cached_core
        } else {
            let built = ExploreDocument::decode_core(&bytes, raw_hash, self.metrics.as_ref())?;
            if let Some(ref m) = self.metrics {
                m.doc_cache
                    .lock()
                    .insert(canon.to_path_buf(), digest, Arc::clone(&built));
            }
            built
        };
        if let Some(ref metrics) = self.metrics
            && let Some(stamp) = stamp
        {
            metrics
                .doc_cache
                .lock()
                .insert_stamp(canon.to_path_buf(), stamp, Arc::clone(&core));
        }
        let doc = Arc::new(ExploreDocument::from_core(core, self.metrics.clone()));
        let size = doc.text.len() + doc.line_offsets.len() * std::mem::size_of::<usize>();
        let mut files = self.files.lock();
        if let Some(existing) = files.get(canon) {
            return Ok(Arc::clone(existing));
        }
        anyhow::ensure!(
            self.retained_bytes
                .load(Ordering::Relaxed)
                .saturating_add(size)
                <= MAX_EXPLORE_DOCUMENT_BYTES,
            "request exceeds explore execution byte limit"
        );
        self.retained_bytes.fetch_add(size, Ordering::Relaxed);
        files.insert(canon.to_path_buf(), Arc::clone(&doc));
        Ok(doc)
    }

    pub fn get(&self, path: &Path) -> Result<Arc<ExploreDocument>> {
        self.check_cancelled()?;
        self.get_canonical(&self.canonicalize(path)?)
    }

    pub fn get_cached(&self, path: &Path) -> Option<Arc<ExploreDocument>> {
        let canon = self.canonical_paths.lock().get(path).cloned()?;
        self.files.lock().get(&canon).cloned()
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

fn estimate_whole_file_formatted_bytes(doc: &ExploreDocument) -> usize {
    let total_lines = doc.line_count();
    if total_lines == 0 {
        return 0;
    }
    doc.raw_bytes(1, total_lines)
        .saturating_sub(doc.cr_count)
        .saturating_add(sum_decimal_digits_1_to(total_lines))
        .saturating_add(total_lines)
        .saturating_sub(1)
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

pub(super) fn format_and_redact_head_prefix(doc: &ExploreDocument, max_bytes: usize) -> String {
    let total = doc.line_count();
    if total == 0 {
        return String::new();
    }
    let mut target = max_bytes.saturating_add(2048);
    loop {
        let (mut approx, mut end_l) = (0usize, 0usize);
        for lineno in 1..=total {
            let Some(line) = doc.line(lineno - 1) else {
                break;
            };
            end_l = lineno;
            approx = approx.saturating_add(line.len() + 12);
            if approx >= target {
                break;
            }
        }
        let formatted = format_and_redact_slice_lines(doc, 1, end_l);
        if formatted.len() > max_bytes || end_l >= total {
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
    for mut sr in slices {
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
            && let (Some(s), Some(e)) = (sr.start_line, sr.end_line)
        {
            let (lo, hi) = (s.min(e), s.max(e));
            sr.start_line = Some(lo);
            sr.end_line = Some(hi);
            let merged = out.iter_mut().any(|prev| {
                if prev.path == sr.path
                    && prev.fresh == sr.fresh
                    && prev.symbol.is_none()
                    && let (Some(p_lo), Some(p_hi)) = (prev.start_line, prev.end_line)
                {
                    let touches = lo <= p_hi.saturating_add(COALESCE_MAX_GAP_LINES)
                        && p_lo <= hi.saturating_add(COALESCE_MAX_GAP_LINES);
                    let contained = (lo >= p_lo && hi <= p_hi) || (p_lo >= lo && p_hi <= hi);
                    let (new_lo, new_hi) = (p_lo.min(lo), p_hi.max(hi));
                    if touches
                        && (contained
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

fn is_base64_key_body_text(text: &str) -> bool {
    let t = text.trim();
    t.len() >= 40
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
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
    ranges.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (lo, hi) in ranges {
        match merged.last_mut() {
            Some(last) if lo <= last.1.saturating_add(1) => last.1 = last.1.max(hi),
            _ => merged.push((lo, hi)),
        }
    }
    merged
}

/// Return the already delivered portions, excluding ranges for which the last
/// response contained a notice. A repeated request for those lines gets source.
fn covered_ranges(
    spans: impl Iterator<Item = (usize, usize)>,
    denied: &[(usize, usize)],
    start: usize,
    end: usize,
) -> Vec<(usize, usize)> {
    let mut merged = intersect_ranges(spans, start, end);
    for &(ds, de) in denied {
        let mut next = Vec::new();
        for (lo, hi) in merged {
            if hi < ds || lo > de {
                next.push((lo, hi));
            } else {
                if lo < ds {
                    next.push((lo, ds - 1));
                }
                if hi > de {
                    next.push((de + 1, hi));
                }
            }
        }
        merged = next;
    }
    merged.retain(|&(lo, hi)| (lo == start && hi == end) || hi - lo + 1 >= MIN_PARTIAL_HIT_LINES);
    merged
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
        let ((path, hash), spans) = history
            .iter()
            .filter(|((path, hash), _)| path == &key.0 && hash != &key.1)
            .max_by_key(|(_, spans)| spans.iter().map(|s| s.loaded_at_call).max())?;
        if !spans.iter().any(|s| s.verbatim) {
            return None;
        }
        let digest =
            blake3::Hash::from_hex(hash).expect("read history contains full BLAKE3 hashes");
        let old = doc
            .metrics
            .as_ref()?
            .doc_cache
            .lock()
            .get(path, *digest.as_bytes())?;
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
            rev: &hash[..6],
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

fn expand_outline_dirs(canon_root: &Path, paths: Vec<String>) -> (Vec<String>, Vec<String>) {
    let mut out = Vec::with_capacity(paths.len());
    let mut notes = Vec::new();
    for p in paths {
        let cand = if Path::new(&p).is_absolute() {
            PathBuf::from(&p)
        } else {
            canon_root.join(&p)
        };
        let Ok(dir) = fs::canonicalize(&cand).and_then(|c| {
            if c.is_dir() && c.starts_with(canon_root) {
                Ok(c)
            } else {
                Err(std::io::Error::other("not dir"))
            }
        }) else {
            out.push(p);
            continue;
        };
        let mut found: Vec<(usize, String)> = Vec::new();
        for (depth, path) in
            olem_graph::walk_repo_files(canon_root, &dir, Some(OUTLINE_DIR_MAX_DEPTH), true)
        {
            if !GrammarId::from_path(&path).is_primary_code() || is_sensitive_path(&path) {
                continue;
            }
            if let Ok(rel) = path.strip_prefix(canon_root) {
                found.push((depth, rel.to_string_lossy().replace('\\', "/")));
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

type SymbolDefLocation = (PathBuf, String, usize, usize);

fn find_definitions_elsewhere_batch(
    canon_root: &Path,
    syms: &[String],
    documents: &ExploreDocuments,
    fallback_budget: &ExploreFallbackBudget,
    active_scans: &AtomicUsize,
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
    let Some(_fb_guard) = fallback_budget.try_acquire(documents) else {
        return Ok(HashMap::new());
    };
    let scan_cancel = documents.scan_cancel();
    active_scans.fetch_add(1, Ordering::Relaxed);
    let resp_res = execute_explore_indexed_cancellable(canon_root, &batch, scan_cancel.as_deref());
    active_scans.fetch_sub(1, Ordering::Relaxed);
    documents.check_cancelled()?;
    let Ok(resp) = resp_res else {
        return Ok(HashMap::new());
    };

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
            if !canon.starts_with(canon_root) || is_sensitive_path(&canon) {
                continue;
            }
            let Ok(doc) = documents.get_canonical(&canon) else {
                continue;
            };
            let total_lines = doc.line_count();
            if total_lines == 0 {
                continue;
            }
            if let Some(span) = doc
                .find_symbol_spans(GrammarId::from_path(&canon), sym)
                .first()
            {
                let (_, adj) = doc.leading_attributed_start_byte(span.start_byte);
                let sl = adj.clamp(1, total_lines);
                found.push((canon, rel.clone(), sl, span.end_line.clamp(sl, total_lines)));
                if found.len() > REDIRECT_MAX_DEFS {
                    break;
                }
            }
        }
        by_sym.insert(sym.clone(), found);
    }
    Ok(by_sym)
}

fn immediate_slice(path: String, total_lines: usize, content: String) -> FileSliceResult {
    FileSliceResult {
        rev: None,
        scope: None,
        path,
        start_line: 0,
        end_line: 0,
        total_lines,
        cache_hit: false,
        saved_bytes: 0,
        content,
    }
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
            telemetry: None,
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
                let canon = documents.canonical_paths.lock()[path].clone();
                let doc = Arc::clone(&documents.files.lock()[&canon]);
                let key = (canon, doc.hash.clone());
                let (start_line, end_line) = (slice.start_line, slice.end_line);
                if slice.cache_hit {
                    let hits = pending.hits.entry(key).or_default();
                    if !hits.contains(&(start_line, end_line)) {
                        hits.push((start_line, end_line));
                    }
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
        pending
    }
}

fn source_slice(
    path: &str,
    rev: &str,
    total_lines: usize,
    start: usize,
    end: usize,
) -> FileSliceResult {
    FileSliceResult {
        path: path.to_owned(),
        rev: Some(rev.to_owned()),
        start_line: start,
        end_line: end,
        total_lines,
        cache_hit: false,
        saved_bytes: 0,
        content: String::new(),
        scope: None,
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
        let mut shortcuts = std::mem::take(&mut self.plan.whole_file_shortcuts);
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
            if shortcuts.contains_key(&i) || is_full_raw(s) {
                *full_raw_counts.entry(s.path.clone()).or_default() += 1;
            }
        }
        let mut cur_outline_bytes = crate::mcp::visible_outlines_bytes(results, |p| {
            full_raw_counts.get(p).copied().unwrap_or(0) > 0
        });
        for (idx, source) in self.slices.into_iter().enumerate() {
            let pos = out.len();
            if let Some(shortcut) = shortcuts.remove(&idx) {
                self.plan.whole_file_shortcuts.insert(pos, shortcut);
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
            tail.rev.as_deref().unwrap(),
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
    pub(super) async fn run_explore_blocking<F, T>(
        &self,
        documents: &ExploreDocuments,
        f: F,
    ) -> Result<T>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        documents.check_cancelled()?;
        let permit = if let Ok(p) = Arc::clone(&self.explore_compute_permits).try_acquire_owned() {
            p
        } else {
            loop {
                documents.check_cancelled()?;
                let wait = documents.remaining_budget().min(Duration::from_millis(50));
                anyhow::ensure!(!wait.is_zero(), "explore timed out");
                match tokio::time::timeout(
                    wait,
                    Arc::clone(&self.explore_compute_permits).acquire_owned(),
                )
                .await
                {
                    Ok(Ok(p)) => break p,
                    Ok(Err(_)) => anyhow::bail!("explore compute pool closed"),
                    Err(_) => continue,
                }
            }
        };
        documents.check_cancelled()?;
        Ok(olem_proto::spawn_blocking_with_disk_io(move || {
            let _permit = permit;
            f()
        })
        .await?)
    }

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
        fallback_budget: &Arc<ExploreFallbackBudget>,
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
        let (eng_c, docs_c, fb_c) = (
            self.clone(),
            Arc::clone(documents),
            Arc::clone(fallback_budget),
        );
        let include_micro_defs = options.include_micro_defs;
        let mut prepared = self
            .run_explore_blocking(documents, move || {
                eng_c.read_slices_dedup_unlocked(&sid, &specs, options, &docs_c, &fb_c)
            })
            .await??;
        self.annotate_slice_scopes(
            &documents.root,
            &mut prepared.slices,
            documents,
            include_micro_defs,
        )
        .await;
        documents.check_cancelled()?;
        let (slices, redacted, pending) = prepared.compact(results);
        Ok((guard, slices, redacted, pending))
    }

    pub(crate) async fn prepare_explore(
        &self,
        req: ExploreRequest,
        session_id: Option<&str>,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<(ExploreResponse, Option<PendingSliceCommit>)> {
        let timeout = DEFAULT_EXPLORE_DEADLINE;
        let fallback_budget = Arc::new(ExploreFallbackBudget::default());
        anyhow::ensure!(
            req.queries.len() <= MAX_EXPLORE_QUERIES,
            "too many queries ({}): max supported per request is {}",
            req.queries.len(),
            MAX_EXPLORE_QUERIES
        );
        let mut all_slices = req.read_slices.clone();
        all_slices.extend(req.read_files.iter().map(|s| parse_read_file_spec(s)));
        anyhow::ensure!(
            all_slices.len() <= MAX_EXPLORE_SLICES,
            "too many read_slices/read_files ({}): max supported per request is {}",
            all_slices.len(),
            MAX_EXPLORE_SLICES
        );

        let mut all_outline_paths = req.outline_paths.clone();
        for q in &req.queries {
            if let ExploreQuery::Outline { paths } = q {
                all_outline_paths.extend(paths.iter().cloned());
            }
        }
        anyhow::ensure!(
            all_outline_paths.len() <= MAX_EXPLORE_OUTLINES,
            "too many outline paths ({}): max supported per request is {}",
            all_outline_paths.len(),
            MAX_EXPLORE_OUTLINES
        );

        let root = self.resolve_root(req.worktree_root.as_ref())?;
        let effective_cancel = Arc::new(AtomicBool::new(
            cancel.as_deref().is_some_and(|c| c.load(Ordering::Relaxed)),
        ));
        let documents = Arc::new(ExploreDocuments::with_deadline(
            &root,
            cancel.clone(),
            Some(Arc::clone(&effective_cancel)),
            timeout,
            Some(Arc::clone(&self.explore_metrics)),
        ));
        let _watchdog = DeadlineWatchdog::arm(documents.deadline, cancel.clone(), effective_cancel);
        documents.check_cancelled()?;

        let mut dir_redirect_notes = Vec::new();
        let mut filtered_slices = Vec::with_capacity(all_slices.len());
        for sr in all_slices {
            if sr.start_line.is_none() && sr.end_line.is_none() && sr.symbol.is_none() {
                let cand = if Path::new(&sr.path).is_absolute() {
                    PathBuf::from(&sr.path)
                } else {
                    documents.root.join(&sr.path)
                };
                if fs::canonicalize(&cand)
                    .ok()
                    .is_some_and(|c| c.is_dir() && c.starts_with(&documents.root))
                {
                    if !all_outline_paths.contains(&sr.path)
                        && all_outline_paths.len() < MAX_EXPLORE_OUTLINES
                    {
                        all_outline_paths.push(sr.path.clone());
                    }
                    dir_redirect_notes.push(format!("[{}: directory — outlines shown]", sr.path));
                    continue;
                }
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

        let (mut indexed_results, mut indexed_graph_queries) = (Vec::new(), Vec::new());
        for (idx, q) in req.queries.iter().enumerate() {
            documents.check_cancelled()?;
            match q {
                ExploreQuery::Spill {
                    spill_id,
                    query,
                    offset,
                    limit,
                } => {
                    match self
                        .store
                        .spill_query(
                            spill_id,
                            query.clone(),
                            offset.unwrap_or(0),
                            limit.unwrap_or(5),
                        )
                        .await
                    {
                        Ok(page) => indexed_results.push((idx, ExploreResultItem::Spill(page))),
                        Err(e) => indexed_results.push((
                            idx,
                            ExploreResultItem::Error {
                                query_index: idx,
                                message: e.to_string(),
                            },
                        )),
                    }
                }
                ExploreQuery::Outline { .. } => {}
                other => indexed_graph_queries.push((idx, other.clone())),
            }
        }

        let mut redacted_paths = Vec::new();
        if !indexed_graph_queries.is_empty() {
            let (root_g, cancel_g, active_r, cancelled_r) = (
                root.clone(),
                documents.scan_cancel(),
                Arc::clone(&self.active_explore_scans),
                Arc::clone(&self.cancelled_explore_scans),
            );
            let graph_resp = self
                .run_explore_blocking(&documents, move || {
                    active_r.fetch_add(1, Ordering::Relaxed);
                    let res = execute_explore_indexed_cancellable(
                        &root_g,
                        &indexed_graph_queries,
                        cancel_g.as_deref(),
                    );
                    active_r.fetch_sub(1, Ordering::Relaxed);
                    if res.is_err()
                        && cancel_g
                            .as_deref()
                            .is_some_and(|c| c.load(Ordering::Relaxed))
                    {
                        cancelled_r.fetch_add(1, Ordering::Relaxed);
                    }
                    res
                })
                .await?;
            documents.check_cancelled()?;
            let mut graph_resp = graph_resp?;
            redacted_paths.append(&mut graph_resp.redacted_paths);
            for item in graph_resp.results {
                let qi = match &item {
                    ExploreResultItem::Matches { query_index, .. }
                    | ExploreResultItem::Git { query_index, .. }
                    | ExploreResultItem::Error { query_index, .. } => *query_index,
                    _ => usize::MAX,
                };
                indexed_results.push((qi, item));
            }
        }

        indexed_results.sort_by_key(|(qi, _)| *qi);
        documents.check_cancelled()?;
        self.fallback_multiword_zero_hits(
            &root,
            &req.queries,
            &mut indexed_results,
            &documents,
            &fallback_budget,
        )
        .await;
        documents.check_cancelled()?;
        let widen_notes = self
            .widen_zero_hit_queries(
                &root,
                &req.queries,
                &indexed_results,
                &documents,
                &fallback_budget,
            )
            .await;
        documents.check_cancelled()?;
        let mut resp = ExploreResponse {
            results: indexed_results.into_iter().map(|(_, item)| item).collect(),
            unavailable_outlines: 0,
            spill_id: None,
            summary: None,
            redacted_paths,
            redacted_section: None,
            session_commit_token: None,
        };
        for (qi, text) in widen_notes {
            if let Some(pos) = resp.results.iter().position(
                |item| matches!(item, ExploreResultItem::Matches { query_index, .. } if *query_index == qi),
            ) {
                resp.results.insert(pos + 1, ExploreResultItem::Note { text });
            }
        }

        if !all_outline_paths.is_empty() {
            let (canon_r, paths) = (documents.root.clone(), all_outline_paths.clone());
            let (mut expanded, dir_notes) = self
                .run_explore_blocking(&documents, move || expand_outline_dirs(&canon_r, paths))
                .await?;
            documents.check_cancelled()?;
            expanded.truncate(MAX_EXPLORE_OUTLINES);
            let (mut outlines, mut outline_redacted) = self
                .resolve_cached_outlines(&expanded, &documents, false)
                .await?;
            for sym in outlines.iter_mut().flat_map(|o| &mut o.symbols) {
                sym.signature = redact_secrets(&sym.signature).0;
            }
            let (irregular, missing): (Vec<&String>, Vec<&String>) = expanded
                .iter()
                .filter(|p| {
                    !outlines.iter().any(|o| &o.path == *p) && !outline_redacted.contains(*p)
                })
                .partition(|p| {
                    documents
                        .canonicalize(Path::new(p.as_str()))
                        .ok()
                        .and_then(|canon| fs::metadata(canon).ok())
                        .is_some_and(|meta| !meta.is_file())
                });
            resp.results.push(ExploreResultItem::Outlines { outlines });
            if !irregular.is_empty() {
                let shown = irregular
                    .iter()
                    .map(|p| p.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                resp.results.push(ExploreResultItem::Note {
                    text: format!(
                        "[outline: not a regular file (FIFO, socket or device), skipped: {shown}]"
                    ),
                });
            }
            if !missing.is_empty() {
                let shown = missing
                    .iter()
                    .take(5)
                    .map(|p| p.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                let more = if missing.len() > 5 {
                    format!(" (+{} more)", missing.len() - 5)
                } else {
                    String::new()
                };
                resp.results.push(ExploreResultItem::Note {
                    text: format!(
                        "[outline: not found or unreadable inside the workspace: {shown}{more} — locate files with {{\"kind\":\"files\",\"pattern\":\"<name>\"}}]"
                    ),
                });
            }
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
                .read_session_slices(
                    session_id,
                    all_slices,
                    options,
                    &resp.results,
                    &documents,
                    &fallback_budget,
                )
                .await?;
            session_slice_guard = Some(guard);
            resp.results.push(ExploreResultItem::Slices { slices });
            resp.redacted_paths.append(&mut slice_redacted);
            pending_dedup = Some(pending);
        }

        resp.redacted_paths.sort();
        resp.redacted_paths.dedup();

        if resp.results.iter().any(|item| {
            matches!(
                item,
                ExploreResultItem::Matches { .. }
                    | ExploreResultItem::Git { .. }
                    | ExploreResultItem::Error { .. }
            )
        }) {
            let mut results_to_redact = std::mem::take(&mut resp.results);
            let (root_r, docs_r) = (root.clone(), Arc::clone(&documents));
            resp.results = self
                .run_explore_blocking(&documents, move || -> Result<Vec<ExploreResultItem>> {
                    let mut ctx_red = olem_firewall::ContextRedactor::new();
                    for item in &mut results_to_redact {
                        docs_r.check_cancelled()?;
                        match item {
                            ExploreResultItem::Matches { matches, .. } => {
                                for m in matches {
                                    docs_r.check_cancelled()?;
                                    let (redacted, changed) = redact_secrets(&m.text);
                                    m.text = redacted;
                                    if (changed == 0 || is_base64_key_body_text(&m.text))
                                        && let Some(doc) = docs_r.get_cached(Path::new(&m.path))
                                    {
                                        ctx_red.seed_in_memory(&m.path, &doc.text);
                                    }
                                    if changed == 0
                                        && let Some(safe) =
                                            ctx_red.redact_match(&root_r, &m.path, m.line, &m.text)
                                    {
                                        m.text = safe;
                                    }
                                    if is_base64_key_body_text(&m.text)
                                        && ctx_red
                                            .inside_private_key_block(&root_r, &m.path, m.line)
                                    {
                                        m.text = olem_firewall::REDACTED_MARKER.to_string();
                                    }
                                }
                            }
                            ExploreResultItem::Git { output, .. } => {
                                *output = redact_secrets(output).0
                            }
                            ExploreResultItem::Error { message, .. } => {
                                *message = redact_secrets(message).0
                            }
                            _ => {}
                        }
                    }
                    Ok(results_to_redact)
                })
                .await??;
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
        self.annotate_match_scopes(&root, &mut resp.results, &documents)
            .await;
        documents.check_cancelled()?;

        if !resp.redacted_paths.is_empty() && resp.redacted_section.is_none() {
            let (root_r, rpaths) = (root.clone(), resp.redacted_paths.clone());
            resp.redacted_section = self
                .run_explore_blocking(&documents, move || {
                    crate::mcp::format_redacted_paths_section(&rpaths, Some(&root_r))
                })
                .await?;
        }

        if req.economic_budget && !had_explicit_slices && !req.internal_peek {
            let decisive_specs =
                super::explore_hints::collect_decisive_match_slice_specs(&resp.results);
            if !decisive_specs.is_empty() {
                let base_bytes = crate::mcp::render_explore_mcp_text(&resp).len();
                let auto_cap = if total_cap <= olem_proto::DSH_TOTAL_INLINE_CAP_BYTES {
                    1_700
                } else {
                    2_400
                };
                let avail_auto = total_cap.saturating_sub(base_bytes + 256).min(auto_cap);
                let options = SliceOptions::new(&req, avail_auto, &resp.results);
                if avail_auto >= 300
                    && let Ok((guard, raw_slices, mut slice_redacted, pending)) = self
                        .read_session_slices(
                            session_id,
                            decisive_specs,
                            options,
                            &resp.results,
                            &documents,
                            &fallback_budget,
                        )
                        .await
                {
                    session_slice_guard = Some(guard);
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

        if !resp.redacted_paths.is_empty() && resp.redacted_section.is_none() {
            let (root_r, rpaths) = (root.clone(), resp.redacted_paths.clone());
            resp.redacted_section = self
                .run_explore_blocking(&documents, move || {
                    crate::mcp::format_redacted_paths_section(&rpaths, Some(&root_r))
                })
                .await?;
        }

        let is_pure_spill = !req.queries.is_empty()
            && req.read_slices.is_empty()
            && req.read_files.is_empty()
            && all_outline_paths.is_empty()
            && req
                .queries
                .iter()
                .all(|q| matches!(q, ExploreQuery::Spill { .. }));

        let budget_report = if is_pure_spill {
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
        let mut commit =
            pending_dedup.map(|plan| plan.delivered(&resp, &documents, req.internal_peek));
        let saved_bytes = commit.as_ref().map_or(0, |p| p.saved_bytes);
        if saved_bytes > 0 || budget_report.is_some() || !resp.redacted_paths.is_empty() {
            let telemetry = ExploreTelemetry {
                worktree_id: discover_repo(&root).worktree_id,
                budget: budget_report,
                redacted_paths: resp.redacted_paths.len(),
            };
            if let Some(pending) = commit.as_mut() {
                pending.telemetry = Some(telemetry);
            } else {
                self.record_explore_telemetry(telemetry, 0);
            }
        }
        if !req.defer_session_commit
            && let Some(pending) = commit.take()
        {
            self.commit_slice_dedup(pending);
        }
        drop(session_slice_guard);
        Ok((resp, commit))
    }

    fn record_explore_telemetry(&self, telemetry: ExploreTelemetry, saved_bytes: usize) {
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

    pub(super) async fn fallback_multiword_zero_hits(
        &self,
        root: &Path,
        req_queries: &[ExploreQuery],
        results: &mut [(usize, ExploreResultItem)],
        documents: &Arc<ExploreDocuments>,
        fallback_budget: &Arc<ExploreFallbackBudget>,
    ) {
        type ZeroHitFallbackCandidate = (usize, String, Option<String>, Option<String>, usize);
        let candidates: Vec<ZeroHitFallbackCandidate> = results
            .iter()
            .filter_map(|(_, item)| {
                let ExploreResultItem::Matches {
                    query_index,
                    total_matches: 0,
                    matches,
                    files,
                    ..
                } = item
                else {
                    return None;
                };
                if !matches.is_empty() || !files.is_empty() {
                    return None;
                }
                let Some(ExploreQuery::Lexical {
                    pattern,
                    path,
                    glob,
                    max_results,
                    ..
                }) = req_queries.get(*query_index)
                else {
                    return None;
                };
                if !pattern
                    .chars()
                    .any(|c| c.is_whitespace() || c == '_' || c == '-')
                {
                    return None;
                }
                Some((
                    *query_index,
                    pattern.clone(),
                    path.clone(),
                    glob.clone(),
                    max_results.unwrap_or(10).min(12),
                ))
            })
            .collect();

        if candidates.is_empty() {
            return;
        }
        let Some(_fb_guard) = fallback_budget.try_acquire(documents) else {
            return;
        };
        let (root_owned, active_ref, scan_cancel) = (
            root.to_path_buf(),
            Arc::clone(&self.active_explore_scans),
            documents.scan_cancel(),
        );
        let Ok(recovered) = self
            .run_explore_blocking(documents, move || {
                active_ref.fetch_add(1, Ordering::Relaxed);
                let mut out = Vec::new();
                for (qi, pat, path, glob, cap) in candidates {
                    if scan_cancel
                        .as_deref()
                        .is_some_and(|c| c.load(Ordering::Relaxed))
                    {
                        break;
                    }
                    if let Ok(hits) = olem_graph::fallback_multiword_lexical_search(
                        &root_owned,
                        &pat,
                        path.as_deref(),
                        glob.as_deref(),
                        cap,
                        scan_cancel.as_deref(),
                    ) && !hits.is_empty()
                    {
                        out.push((qi, hits));
                    }
                }
                active_ref.fetch_sub(1, Ordering::Relaxed);
                out
            })
            .await
        else {
            return;
        };

        for (qi, hits) in recovered {
            if let Some((
                _,
                ExploreResultItem::Matches {
                    pattern,
                    total_matches,
                    matches,
                    ..
                },
            )) = results.iter_mut().find(|(idx, _)| *idx == qi)
            {
                *total_matches = hits.len();
                *matches = hits;
                if !pattern.ends_with(" [token-fallback]") {
                    pattern.push_str(" [token-fallback]");
                }
            }
        }
    }

    /// `implicit` marks outlines nobody asked for (scope hints, whole-file fallback); those skip
    /// documents that fail `worth_implicit_parse`.
    pub(super) async fn resolve_cached_outlines(
        &self,
        rel_paths: &[String],
        documents: &Arc<ExploreDocuments>,
        implicit: bool,
    ) -> Result<(Vec<FileOutline>, Vec<String>)> {
        if !rel_paths.is_empty() {
            let mut fast_outlines = Vec::with_capacity(rel_paths.len());
            let mut all_ready = true;
            for rel in rel_paths {
                if let Some(doc) = documents.get_cached(Path::new(rel))
                    && let Some(cached) = doc.outline.get()
                {
                    let mut cloned = cached.clone();
                    cloned.path = rel.clone();
                    fast_outlines.push(cloned);
                } else {
                    all_ready = false;
                    break;
                }
            }
            if all_ready {
                return Ok((fast_outlines, Vec::new()));
            }
        }

        let (paths, docs) = (rel_paths.to_vec(), Arc::clone(documents));
        let (staged, redacted) = self
            .run_explore_blocking(documents, move || {
                type StagedDocTriple = (String, Arc<ExploreDocument>, GrammarId);
                let stage =
                    |rel: String| -> Result<Option<std::result::Result<StagedDocTriple, String>>> {
                        docs.check_cancelled()?;
                        let Ok(canon) = docs.canonicalize(Path::new(&rel)) else {
                            return Ok(None);
                        };
                        if !canon.starts_with(&docs.root) {
                            return Ok(None);
                        }
                        if is_sensitive_path(&canon) {
                            return Ok(Some(Err(rel)));
                        }
                        Ok(docs.get_canonical(&canon).ok().and_then(|doc| {
                            (!(implicit
                                && doc.outline.get().is_none()
                                && !doc.worth_implicit_parse()))
                            .then(|| Ok((rel, doc, GrammarId::from_path(&canon))))
                        }))
                    };
                let items: Vec<_> = if paths.len() >= 3 {
                    paths.into_par_iter().map(&stage).collect()
                } else {
                    paths.into_iter().map(&stage).collect()
                };
                let (mut staged, mut redacted) = (Vec::new(), Vec::new());
                for item in items {
                    match item? {
                        Some(Ok(triple)) => staged.push(triple),
                        Some(Err(red)) => redacted.push(red),
                        None => {}
                    }
                }
                Ok::<_, anyhow::Error>((staged, redacted))
            })
            .await??;
        let keys: Vec<(String, String)> = staged
            .iter()
            .filter(|(_, doc, _)| doc.outline.get().is_none())
            .map(|(_, doc, g)| (doc.hash.clone(), g.as_str().to_string()))
            .collect();
        let cached_map = if keys.is_empty() {
            HashMap::new()
        } else {
            self.store.ast_get_batch(keys).await?
        };
        let docs = Arc::clone(documents);
        let (outlines, to_store) = self
            .run_explore_blocking(documents, move || {
                type AstBlobItem = (String, String, Vec<u8>);
                let compute = |(rel, doc, grammar): (String, Arc<ExploreDocument>, GrammarId)| -> Result<(FileOutline, Option<AstBlobItem>)> {
                    docs.check_cancelled()?;
                    let mut store_item = None;
                    if doc.outline.get().is_none() {
                        let key = (doc.hash.clone(), grammar.as_str().to_string());
                        if let Some(blob) = cached_map.get(&key)
                            && let Ok(outline) = serde_json::from_slice::<FileOutline>(blob)
                        {
                            let _ = doc.outline.set(outline);
                        } else {
                            let outline = doc.outline(&rel, grammar);
                            if let Ok(blob) = serde_json::to_vec(&outline) {
                                store_item = Some((key.0, key.1, blob));
                            }
                        }
                    }
                    Ok((doc.outline(&rel, grammar), store_item))
                };
                let results: Vec<_> = if staged.len() >= 3 {
                    staged.into_par_iter().map(&compute).collect()
                } else {
                    staged.into_iter().map(&compute).collect()
                };
                let (mut outlines, mut to_store) = (Vec::with_capacity(results.len()), Vec::new());
                for r in results {
                    let (o, s) = r?;
                    outlines.push(o);
                    if let Some(item) = s {
                        to_store.push(item);
                    }
                }
                Ok::<_, anyhow::Error>((outlines, to_store))
            })
            .await??;
        if !to_store.is_empty() {
            let _ = self.store.ast_put_batch(to_store).await;
        }
        Ok((outlines, redacted))
    }

    fn read_slices_dedup_unlocked(
        &self,
        session_key: &str,
        requests: &[SliceRequest],
        options: SliceOptions,
        documents: &ExploreDocuments,
        fallback_budget: &ExploreFallbackBudget,
    ) -> Result<PreparedSlices> {
        enum StagedSlice {
            Immediate(FileSliceResult),
            Redacted(String),
            Loaded {
                req_path: String,
                fresh: bool,
                is_unranged_whole_file: bool,
                allow_outline_conversion: bool,
                canon_file: PathBuf,
                hash: String,
                document: Arc<ExploreDocument>,
                total_lines: usize,
                start_l: usize,
                end_l: usize,
            },
        }
        enum PreStaged {
            Ready(StagedSlice),
            SymbolMiss {
                req: SliceRequest,
                canon_file: PathBuf,
                document: Arc<ExploreDocument>,
                grammar: GrammarId,
                total_lines: usize,
                sym: String,
            },
        }

        let canon_root = &documents.root;
        let mut pre_staged = Vec::with_capacity(requests.len());
        let (mut missed_syms, mut missed_sym_set) = (Vec::new(), HashSet::new());

        for req in requests {
            documents.check_cancelled()?;
            let Ok(canon_file) = documents.canonicalize(Path::new(&req.path)) else {
                pre_staged.push(PreStaged::Ready(StagedSlice::Immediate(immediate_slice(
                    req.path.clone(),
                    0,
                    format!("[Error] File '{}' not found", req.path),
                ))));
                continue;
            };
            if !canon_file.starts_with(canon_root) {
                pre_staged.push(PreStaged::Ready(StagedSlice::Immediate(immediate_slice(
                    req.path.clone(),
                    0,
                    format!("[Error] Path '{}' escapes workspace root", req.path),
                ))));
                continue;
            }
            if is_sensitive_path(&canon_file) {
                pre_staged.push(PreStaged::Ready(StagedSlice::Redacted(req.path.clone())));
                continue;
            }
            let document = match documents.get_canonical(&canon_file) {
                Ok(doc) => doc,
                Err(error) => {
                    documents.check_cancelled()?;
                    pre_staged.push(PreStaged::Ready(StagedSlice::Immediate(immediate_slice(
                        req.path.clone(),
                        0,
                        format!("[Error] {}: {error}", req.path),
                    ))));
                    continue;
                }
            };
            let hash = document.hash.clone();
            let total_lines = document.line_count();
            if total_lines == 0 {
                pre_staged.push(PreStaged::Ready(StagedSlice::Immediate(immediate_slice(
                    req.path.clone(),
                    0,
                    String::new(),
                ))));
                continue;
            }
            if let Some(max_wl) = req.max_whole_file_lines {
                if total_lines <= max_wl {
                    pre_staged.push(PreStaged::Ready(StagedSlice::Loaded {
                        req_path: req.path.clone(),
                        fresh: req.fresh,
                        is_unranged_whole_file: true,
                        allow_outline_conversion: !req.full,
                        canon_file,
                        hash,
                        document,
                        total_lines,
                        start_l: 1,
                        end_l: total_lines,
                    }));
                } else {
                    let mut raw_ranges: Vec<(usize, usize)> = Vec::new();
                    if let Some(ref sym) = req.symbol {
                        let grammar = GrammarId::from_path(&canon_file);
                        for sp in document.find_symbol_spans(grammar, sym).into_iter().take(2) {
                            let (_, adj) = document.leading_attributed_start_byte(sp.start_byte);
                            let sl = adj.clamp(1, total_lines);
                            let el = sp.end_line.clamp(sl, total_lines);
                            raw_ranges.push((sl, el));
                        }
                    }
                    for &(s, e) in &req.fallback_ranges {
                        let sl = s.max(1).clamp(1, total_lines);
                        let el = e.max(sl).clamp(sl, total_lines);
                        raw_ranges.push((sl, el));
                    }
                    if raw_ranges.is_empty() {
                        raw_ranges.push((1, max_wl.max(1).min(total_lines)));
                    }
                    raw_ranges.sort_by_key(|&(s, e)| (s, e));
                    let mut merged_ranges: Vec<(usize, usize)> =
                        Vec::with_capacity(raw_ranges.len());
                    for (s, e) in raw_ranges {
                        if let Some((cur_s, cur_e)) = merged_ranges.last_mut()
                            && (s <= *cur_e
                                || (s <= cur_e.saturating_add(4)
                                    && e.max(*cur_e).saturating_sub(*cur_s) <= max_wl))
                        {
                            *cur_e = (*cur_e).max(e);
                        } else {
                            merged_ranges.push((s, e));
                        }
                    }
                    for (start_l, end_l) in merged_ranges {
                        pre_staged.push(PreStaged::Ready(StagedSlice::Loaded {
                            req_path: req.path.clone(),
                            fresh: req.fresh,
                            is_unranged_whole_file: false,
                            allow_outline_conversion: false,
                            canon_file: canon_file.clone(),
                            hash: hash.clone(),
                            document: Arc::clone(&document),
                            total_lines,
                            start_l,
                            end_l,
                        }));
                    }
                }
                continue;
            }
            let is_unranged_whole_file =
                req.symbol.is_none() && req.start_line.is_none() && req.end_line.is_none();
            let (start_l, end_l) = if let Some(ref sym) = req.symbol {
                let grammar = GrammarId::from_path(&canon_file);
                if sym == "imports" || sym == "__imports__" {
                    document.find_import_block_span(grammar).map_or(
                        (1, total_lines.min(15)),
                        |sp| {
                            (
                                sp.start_line.clamp(1, total_lines),
                                sp.end_line.clamp(1, total_lines),
                            )
                        },
                    )
                } else {
                    let spans = document.find_symbol_spans(grammar, sym);
                    if spans.is_empty() {
                        if missed_sym_set.insert(sym.clone()) {
                            missed_syms.push(sym.clone());
                        }
                        pre_staged.push(PreStaged::SymbolMiss {
                            req: req.clone(),
                            canon_file,
                            document,
                            grammar,
                            total_lines,
                            sym: sym.clone(),
                        });
                        continue;
                    }
                    let (_, adj) = document.leading_attributed_start_byte(spans[0].start_byte);
                    let sl = adj.clamp(1, total_lines);
                    (sl, spans[0].end_line.clamp(sl, total_lines))
                }
            } else {
                let sl = req.start_line.unwrap_or(1).clamp(1, total_lines);
                (
                    sl,
                    req.end_line.unwrap_or(total_lines).clamp(sl, total_lines),
                )
            };
            pre_staged.push(PreStaged::Ready(StagedSlice::Loaded {
                req_path: req.path.clone(),
                fresh: req.fresh,
                is_unranged_whole_file,
                allow_outline_conversion: is_unranged_whole_file && !req.full,
                canon_file,
                hash,
                document,
                total_lines,
                start_l,
                end_l,
            }));
        }

        let defs_by_sym = if missed_syms.is_empty() {
            HashMap::new()
        } else {
            find_definitions_elsewhere_batch(
                canon_root,
                &missed_syms,
                documents,
                fallback_budget,
                &self.active_explore_scans,
            )?
        };

        let mut staged = Vec::with_capacity(pre_staged.len());
        for entry in pre_staged {
            documents.check_cancelled()?;
            match entry {
                PreStaged::Ready(s) => staged.push(s),
                PreStaged::SymbolMiss {
                    req,
                    canon_file,
                    document,
                    grammar,
                    total_lines,
                    sym,
                } => {
                    let elsewhere: Vec<SymbolDefLocation> = defs_by_sym
                        .get(&sym)
                        .map(|defs| {
                            defs.iter()
                                .filter(|(c, _, _, _)| c != &canon_file)
                                .take(REDIRECT_MAX_DEFS)
                                .cloned()
                                .collect()
                        })
                        .unwrap_or_default();
                    let mut redirected_slice = None;
                    let content = match elsewhere.as_slice() {
                        [(found_canon, found_rel, s, e)] => {
                            if let Ok(target_doc) = documents.get_canonical(found_canon) {
                                let target_lines = target_doc.line_count();
                                if target_lines > 0 {
                                    let sl = (*s).clamp(1, target_lines);
                                    redirected_slice = Some(StagedSlice::Loaded {
                                        req_path: found_rel.clone(),
                                        fresh: req.fresh,
                                        is_unranged_whole_file: false,
                                        allow_outline_conversion: false,
                                        canon_file: found_canon.clone(),
                                        hash: target_doc.hash.clone(),
                                        document: target_doc,
                                        total_lines: target_lines,
                                        start_l: sl,
                                        end_l: (*e).clamp(sl, target_lines),
                                    });
                                }
                            }
                            format!(
                                "[Redirect] Symbol '{sym}' is not in '{}'; defined at {found_rel}:L{s}-L{e} (shown below)",
                                req.path
                            )
                        }
                        [] => {
                            let avail: Vec<String> = document
                                .outline(&req.path, grammar)
                                .symbols
                                .iter()
                                .take(15)
                                .map(|s| format!("{} (L{}-L{})", s.name, s.start_line, s.end_line))
                                .collect();
                            format!(
                                "[Error] Symbol '{sym}' not found in '{}'. Available symbols: [{}]",
                                req.path,
                                avail.join(", ")
                            )
                        }
                        many => {
                            let list: Vec<String> = many
                                .iter()
                                .map(|(_, f, s, e)| format!("{f}:L{s}-L{e}"))
                                .collect();
                            format!(
                                "[Error] Symbol '{sym}' not found in '{}'. Defined elsewhere: {} — read e.g. \"{}#{sym}\"",
                                req.path,
                                list.join(", "),
                                many[0].1
                            )
                        }
                    };
                    staged.push(StagedSlice::Immediate(immediate_slice(
                        req.path,
                        total_lines,
                        content,
                    )));
                    if let Some(redir) = redirected_slice {
                        staged.push(redir);
                    }
                }
            }
        }

        documents.check_cancelled()?;

        let now = now_secs();
        let mut shard = match options.context {
            olem_proto::ReadContext::Unbound => Arc::new(SessionShard::new(now)),
            _ => self.session_shard_get_or_create(session_key, now, true),
        };
        let requested: HashSet<_> = staged
            .iter()
            .filter_map(|item| match item {
                StagedSlice::Loaded {
                    canon_file,
                    fresh: false,
                    ..
                } => Some(canon_file),
                _ => None,
            })
            .collect();
        let (observed_clear_epoch, working_entries, last_hits) = {
            let mut sess = shard.state.lock();
            // Compare epochs and snapshot the read ranges under the same lock.
            // A late request and its eventual acknowledgement must stay isolated.
            if let olem_proto::ReadContext::Bound(epoch) = options.context {
                if epoch > sess.context_epoch {
                    sess.clear_reads(None);
                    sess.context_epoch = epoch;
                } else if epoch < sess.context_epoch {
                    drop(sess);
                    shard = Arc::new(SessionShard::new(now));
                    sess = shard.state.lock();
                }
            }
            sess.expire_reads(now);
            sess.worktree_root.get_or_insert_with(|| canon_root.clone());
            let min_valid_call = (sess.call_seq + 1).saturating_sub(DEDUP_SLIDING_WINDOW_CALLS);
            let mut entries = HashMap::new();
            for (key, spans) in &sess.entries {
                if requested.contains(&key.0) {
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
            single_request: match staged.as_slice() {
                [StagedSlice::Loaded { start_l, end_l, .. }] => {
                    Some((*start_l, *end_l, options.include_micro_defs))
                }
                _ => None,
            },
            whole_file_shortcuts: HashMap::new(),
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
            match item {
                StagedSlice::Immediate(r) => out.push(r),
                StagedSlice::Redacted(p) => redacted_paths.push(p),
                StagedSlice::Loaded {
                    req_path,
                    fresh,
                    is_unranged_whole_file,
                    allow_outline_conversion,
                    canon_file,
                    hash,
                    document,
                    total_lines,
                    start_l,
                    end_l,
                } => {
                    let key = (canon_file, hash);
                    let mut source =
                        source_slice(&req_path, &key.1[..6], total_lines, start_l, end_l);
                    let mut cross_revision = false;
                    if !fresh {
                        let spans = working_entries.get(&key).map_or(&[][..], Vec::as_slice);
                        let denied = last_hits.get(&key).map_or(&[][..], Vec::as_slice);
                        // The same single range has identical annotations and
                        // redaction at this hash. Reuse its measured size, not
                        // an estimate based on the unredacted bytes on disk.
                        if plan.single_request.is_some()
                            && !(start_l == 1
                                && end_l == total_lines
                                && options.outlined.contains(&req_path))
                            && !denied.iter().any(|&(s, e)| s <= end_l && e >= start_l)
                            && let Some(size) = spans
                                .iter()
                                .find(|s| (s.start_line, s.end_line) == (start_l, end_l))
                                .and_then(|s| s.rendered_size)
                                .filter(|size| {
                                    size.include_micro_defs == options.include_micro_defs
                                })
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
                            && let Some(revision) =
                                previous.entry(key.0.clone()).or_insert_with(|| {
                                    PreviousRevision::find(&document, &key, &working_entries)
                                })
                        {
                            ranges = revision.candidates(start_l, end_l, denied);
                            cross_revision = !ranges.is_empty();
                        }
                        candidates.insert(out.len(), ranges);
                    }
                    if allow_outline_conversion {
                        plan.unranged_whole_file_indices.insert(out.len());
                    }
                    if is_unranged_whole_file {
                        let estimated_content_bytes =
                            estimate_whole_file_formatted_bytes(&document);
                        if candidates.get(&out.len()).is_none_or(Vec::is_empty)
                            && crate::mcp::slice_section_len(&source) + 1 + estimated_content_bytes
                                > effective_cap
                        {
                            plan.whole_file_shortcuts.insert(
                                out.len(),
                                WholeFileShortcut {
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
            }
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
        mut pending: PendingSliceCommit,
        delivered: &[(String, usize, usize)],
    ) {
        let mut selected = Vec::new();
        for (path, key, span) in pending.loaded {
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
        self.commit_slice_dedup(pending);
    }

    pub(crate) fn commit_slice_dedup(&self, pending: PendingSliceCommit) {
        let now = now_secs();
        let shard = pending.shard;
        shard.last_active_secs.store(now, Ordering::Relaxed);
        {
            let mut sess = shard.state.lock();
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
        }
        self.total_dedup_saved_bytes
            .fetch_add(pending.saved_bytes, Ordering::Relaxed);
        if let Some(telemetry) = pending.telemetry {
            self.record_explore_telemetry(telemetry, pending.saved_bytes);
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
            let mut next = f.start_line;
            for (ds, de) in intersect_ranges(actual, f.start_line, f.end_line) {
                if ds > next {
                    dropped.push((f.path.clone(), next, ds - 1));
                }
                next = de + 1;
            }
            if next <= f.end_line {
                dropped.push((f.path.clone(), next, f.end_line));
            }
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
        let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        let mut sess = shard.state.lock();
        for (rel_path, drop_s, drop_e) in drop_spans {
            if *drop_s == 0 || drop_e < drop_s {
                continue;
            }
            let Ok(canon_file) = fs::canonicalize(canon_root.join(rel_path)) else {
                continue;
            };
            let norm_file = olem_proto::strip_windows_verbatim_prefix(canon_file.clone());
            for ((cp, _hash), spans) in sess.entries.iter_mut() {
                if cp != &canon_file
                    && olem_proto::strip_windows_verbatim_prefix(cp.clone()) != norm_file
                {
                    continue;
                }
                let mut next_spans = Vec::with_capacity(spans.len());
                for sp in spans.drain(..) {
                    if sp.end_line < *drop_s || sp.start_line > *drop_e {
                        next_spans.push(sp);
                    } else {
                        if sp.start_line < *drop_s {
                            next_spans.push(ReadSpanRecord {
                                end_line: drop_s - 1,
                                rendered_size: None,
                                ..sp
                            });
                        }
                        if sp.end_line > *drop_e {
                            next_spans.push(ReadSpanRecord {
                                start_line: drop_e + 1,
                                rendered_size: None,
                                ..sp
                            });
                        }
                    }
                }
                *spans = next_spans;
            }
        }
        sess.entries.retain(|_, spans| !spans.is_empty());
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
