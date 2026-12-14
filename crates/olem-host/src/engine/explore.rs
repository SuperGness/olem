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

    pub(super) fn try_acquire(&self, documents: &ExploreDocuments) -> Option<FallbackScanGuard<'_>> {
        if documents.check_cancelled().is_err()
            || self.spent_ms.load(Ordering::Relaxed) >= self.max_ms
            || documents.remaining_budget() <= Duration::from_millis(50)
        {
            return None;
        }
        self.remaining_scans
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
            .ok()?;
        Some(FallbackScanGuard { budget: self, started: Instant::now() })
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
                    tokio::time::sleep_until((now + Duration::from_millis(50)).min(deadline_tokio)).await;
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
    let mut pos = 0usize;
    while pos < scan_end {
        let Some(rel) = bytes[pos..scan_end].iter().position(|&b| b == b'\n') else {
            break;
        };
        if offsets.len() == max_lines {
            anyhow::bail!("file line index exceeds explore execution byte limit");
        }
        let next_line_start = pos + rel + 1;
        offsets.push(next_line_start);
        pos = next_line_start;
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

    pub fn line(&self, index: usize) -> Option<&str> {
        let start = *self.line_offsets.get(index)?;
        let end = self.line_offsets.get(index + 1).copied().unwrap_or(self.text.len());
        self.text[start..end].lines().next()
    }

    fn raw_bytes(&self, start: usize, end: usize) -> usize {
        let Some(&from) = self.line_offsets.get(start.saturating_sub(1)) else { return 0 };
        let to = self.line_offsets.get(end).copied().unwrap_or(self.text.len());
        to.saturating_sub(from) + usize::from(end == self.line_count() && !self.text.ends_with('\n'))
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
        Arc::clone(
            self.symbol_spans
                .lock()
                .entry(grammar)
                .or_insert(arc_spans),
        )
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
                extract_outline_from_spans(path, grammar, self.line_count(), &self.symbol_spans(grammar))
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
            !self.cancel.as_deref().is_some_and(|c| c.load(Ordering::Relaxed)),
            "explore cancelled"
        );
        anyhow::ensure!(
            !self.deadline_cancel.as_deref().is_some_and(|c| c.load(Ordering::Relaxed))
                && Instant::now() < self.deadline,
            "explore timed out"
        );
        Ok(())
    }

    pub(super) fn canonicalize(&self, path: &Path) -> std::io::Result<PathBuf> {
        if let Some(cached) = self.canonical_paths.lock().get(path).cloned() {
            return Ok(cached);
        }
        let candidate = if path.is_absolute() { path.to_path_buf() } else { self.root.join(path) };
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
        anyhow::ensure!(fs::metadata(canon)?.is_file(), "'{}' is not a regular file", canon.display());
        let file = fs::File::open(canon)?;
        anyhow::ensure!(
            file.metadata()?.len() <= MAX_EXPLORE_FILE_BYTES as u64,
            "file exceeds explore execution byte limit"
        );
        let mut bytes = Vec::new();
        file.take(MAX_EXPLORE_FILE_BYTES as u64 + 1).read_to_end(&mut bytes)?;
        anyhow::ensure!(bytes.len() <= MAX_EXPLORE_FILE_BYTES, "file exceeds explore execution byte limit");
        if let Some(ref m) = self.metrics {
            m.files_read.fetch_add(1, Ordering::Relaxed);
            m.bytes_read.fetch_add(bytes.len() as u64, Ordering::Relaxed);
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
        let doc = Arc::new(ExploreDocument::from_core(core, self.metrics.clone()));
        let size = doc.text.len() + doc.line_offsets.len() * std::mem::size_of::<usize>();
        let mut files = self.files.lock();
        if let Some(existing) = files.get(canon) {
            return Ok(Arc::clone(existing));
        }
        anyhow::ensure!(
            self.retained_bytes.load(Ordering::Relaxed).saturating_add(size) <= MAX_EXPLORE_DOCUMENT_BYTES,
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
        let Some(next) = start.checked_mul(10) else { break };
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

pub(super) fn format_and_redact_slice_lines(doc: &ExploreDocument, start_l: usize, end_l: usize) -> String {
    olem_firewall::ContextRedactor::redact_lines_in_memory("", &doc.text, &doc.line_offsets, start_l, end_l)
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
            let Some(line) = doc.line(lineno - 1) else { break };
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
    let whole_keys: HashSet<(String, bool)> =
        slices.iter().filter(|sr| is_whole(sr)).map(|sr| (sr.path.clone(), sr.fresh)).collect();

    let mut out: Vec<SliceRequest> = Vec::with_capacity(slices.len());
    let mut seen_whole: HashSet<(String, bool)> = HashSet::new();
    for mut sr in slices {
        let key = (sr.path.clone(), sr.fresh);
        if is_whole(&sr) {
            if seen_whole.insert(key) {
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
                    if touches && (contained || new_hi.saturating_sub(new_lo) < COALESCE_MAX_MERGED_SPAN_LINES) {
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
    t.len() >= 40 && t.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}

enum DedupSegment {
    Raw { start: usize, end: usize },
    Hit { start: usize, end: usize, loaded_at_call: u64 },
}

fn plan_overlap_dedup(
    spans: &mut [ReadSpanRecord],
    start: usize,
    end: usize,
    cur_call: u64,
    peek: bool,
) -> Option<Vec<DedupSegment>> {
    let overlapping: Vec<usize> = (0..spans.len())
        .filter(|&i| spans[i].start_line <= end && spans[i].end_line >= start)
        .collect();
    if overlapping.is_empty() {
        return None;
    }
    let snapshot: Vec<(usize, usize, u64)> = overlapping
        .iter()
        .map(|&i| (spans[i].start_line, spans[i].end_line, spans[i].loaded_at_call))
        .collect();

    let mut denied = Vec::new();
    for &i in overlapping.iter().filter(|_| !peek) {
        if let Some((call, hs, he)) = spans[i].last_hit
            && cur_call <= call + 1
        {
            let (lo, hi) = (hs.max(start), he.min(end));
            if lo <= hi {
                denied.push((lo, hi));
                spans[i].last_hit = None;
                spans[i].loaded_at_call = cur_call;
            }
        }
    }

    let merge = |mut v: Vec<(usize, usize)>| {
        v.sort_unstable();
        let mut merged: Vec<(usize, usize)> = Vec::new();
        for (s, e) in v {
            match merged.last_mut() {
                Some(last) if s <= last.1 + 1 => last.1 = last.1.max(e),
                _ => merged.push((s, e)),
            }
        }
        merged
    };
    let covered = merge(snapshot.iter().map(|&(s, e, _)| (s.max(start), e.min(end))).collect());
    let denied = merge(denied);
    let mut merged = Vec::new();
    for (mut s, e) in covered {
        for &(ds, de) in &denied {
            if de < s || ds > e {
                continue;
            }
            if ds > s {
                merged.push((s, ds - 1));
            }
            s = de + 1;
            if s > e {
                break;
            }
        }
        if s <= e {
            merged.push((s, e));
        }
    }
    if !(merged.len() == 1 && merged[0] == (start, end)) {
        merged.retain(|&(s, e)| e - s + 1 >= MIN_PARTIAL_HIT_LINES);
    }
    if merged.is_empty() {
        return None;
    }

    let (mut segments, mut cursor) = (Vec::new(), start);
    for &(s, e) in &merged {
        if s > cursor {
            segments.push(DedupSegment::Raw { start: cursor, end: s - 1 });
        }
        let loaded_at_call = snapshot
            .iter()
            .filter(|&&(rs, re, _)| rs <= e && re >= s)
            .map(|&(_, _, call)| call)
            .max()
            .unwrap_or(0);
        for rec in spans.iter_mut().filter(|r| !peek && r.start_line <= e && r.end_line >= s) {
            rec.last_hit = Some((cur_call, s, e));
        }
        segments.push(DedupSegment::Hit { start: s, end: e, loaded_at_call });
        cursor = e + 1;
    }
    if cursor <= end {
        segments.push(DedupSegment::Raw { start: cursor, end });
    }
    Some(segments)
}

fn expand_outline_dirs(canon_root: &Path, paths: Vec<String>) -> (Vec<String>, Vec<String>) {
    let mut out = Vec::with_capacity(paths.len());
    let mut notes = Vec::new();
    for p in paths {
        let cand = if Path::new(&p).is_absolute() { PathBuf::from(&p) } else { canon_root.join(&p) };
        let Ok(dir) = fs::canonicalize(&cand).and_then(|c| {
            if c.is_dir() && c.starts_with(canon_root) { Ok(c) } else { Err(std::io::Error::other("not dir")) }
        }) else {
            out.push(p);
            continue;
        };
        let mut found: Vec<(usize, String)> = Vec::new();
        for (depth, path) in olem_graph::walk_repo_files(canon_root, &dir, Some(OUTLINE_DIR_MAX_DEPTH), false) {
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
                listed.push_str(&format!(" (+{} more)", rest.len() - OUTLINE_DIR_LISTED_NAMES));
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
    let Ok(resp) = resp_res else { return Ok(HashMap::new()) };

    let mut by_sym = HashMap::new();
    for item in resp.results {
        let ExploreResultItem::Matches { query_index, files, .. } = item else { continue };
        let Some(sym) = syms.get(query_index) else { continue };
        let mut found = Vec::new();
        for rel in files.iter().take(REDIRECT_MAX_FILES) {
            documents.check_cancelled()?;
            let Ok(canon) = documents.canonicalize(Path::new(rel)) else { continue };
            if !canon.starts_with(canon_root) || is_sensitive_path(&canon) {
                continue;
            }
            let Ok(doc) = documents.get_canonical(&canon) else { continue };
            let total_lines = doc.line_count();
            if total_lines == 0 {
                continue;
            }
            if let Some(span) = doc.find_symbol_spans(GrammarId::from_path(&canon), sym).first() {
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

type AutoCacheHitMergeMap = HashMap<(String, Option<String>), (usize, Vec<(usize, usize)>)>;

fn merge_auto_attached_cache_hits(slices: Vec<FileSliceResult>) -> Vec<FileSliceResult> {
    let mut out: Vec<FileSliceResult> = Vec::with_capacity(slices.len());
    let mut hit_idx: AutoCacheHitMergeMap = HashMap::new();
    for s in slices {
        if !s.cache_hit {
            out.push(s);
            continue;
        }
        let key = (s.path.clone(), s.rev.clone());
        if let Some((idx, spans)) = hit_idx.get_mut(&key) {
            spans.push((s.start_line, s.end_line));
            let entry = &mut out[*idx];
            entry.start_line = entry.start_line.min(s.start_line);
            entry.end_line = entry.end_line.max(s.end_line);
            entry.saved_bytes = entry.saved_bytes.saturating_add(s.saved_bytes);
            let span_list = spans
                .iter()
                .map(|(a, b)| format!("L{a}-L{b}"))
                .collect::<Vec<_>>()
                .join(", ");
            entry.content = format!(
                "[Cache Hit] Verified identical on disk ({span_list}; blake3 match); reuse loaded context, or pass '?fresh' to reload raw lines."
            );
        } else {
            let idx = out.len();
            hit_idx.insert(key, (idx, vec![(s.start_line, s.end_line)]));
            out.push(s);
        }
    }
    out
}

fn cache_hit_slice(
    path: String,
    rev: Option<String>,
    start_line: usize,
    end_line: usize,
    total_lines: usize,
    saved_bytes: usize,
    content: String,
) -> FileSliceResult {
    FileSliceResult {
        rev,
        scope: None,
        path,
        start_line,
        end_line,
        total_lines,
        cache_hit: true,
        saved_bytes,
        content,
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
        Ok(tokio::task::spawn_blocking(move || {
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
        self.explore_with_session_cancellable(req, session_id, None).await
    }

    pub async fn explore_with_session_cancellable(
        &self,
        req: ExploreRequest,
        session_id: Option<&str>,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<ExploreResponse> {
        self.explore_with_session_cancellable_with_deadline(
            req,
            session_id,
            cancel,
            DEFAULT_EXPLORE_DEADLINE,
            Arc::new(ExploreFallbackBudget::default()),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn read_session_slices(
        &self,
        root: &Path,
        session_id: Option<&str>,
        specs: Vec<SliceRequest>,
        peek: bool,
        inline_cap: usize,
        documents: &Arc<ExploreDocuments>,
        fallback_budget: &Arc<ExploreFallbackBudget>,
    ) -> Result<(
        tokio::sync::OwnedMutexGuard<()>,
        Vec<FileSliceResult>,
        Vec<String>,
        PendingSliceCommit,
    )> {
        documents.check_cancelled()?;
        let sid = session_id.unwrap_or(DEFAULT_SESSION_ID).to_string();
        let guard = self.session_read_lock_for(&sid).lock_owned().await;
        documents.check_cancelled()?;
        let (root_c, eng_c, docs_c, fb_c) = (
            root.to_path_buf(),
            self.clone(),
            Arc::clone(documents),
            Arc::clone(fallback_budget),
        );
        let (slices, redacted, pending) = self
            .run_explore_blocking(documents, move || {
                eng_c.read_slices_dedup_unlocked(&root_c, &sid, &specs, peek, inline_cap, &docs_c, &fb_c)
            })
            .await??;
        documents.check_cancelled()?;
        Ok((guard, slices, redacted, pending))
    }

    pub(super) async fn explore_with_session_cancellable_with_deadline(
        &self,
        req: ExploreRequest,
        session_id: Option<&str>,
        cancel: Option<Arc<AtomicBool>>,
        timeout: Duration,
        fallback_budget: Arc<ExploreFallbackBudget>,
    ) -> Result<ExploreResponse> {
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
        let effective_cancel =
            Arc::new(AtomicBool::new(cancel.as_deref().is_some_and(|c| c.load(Ordering::Relaxed))));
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
                if fs::canonicalize(&cand).ok().is_some_and(|c| c.is_dir() && c.starts_with(&documents.root)) {
                    if !all_outline_paths.contains(&sr.path) && all_outline_paths.len() < MAX_EXPLORE_OUTLINES {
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
        let total_cap = req.max_inline_bytes.unwrap_or(DEFAULT_TOTAL_INLINE_CAP_BYTES);

        let (mut indexed_results, mut indexed_graph_queries) = (Vec::new(), Vec::new());
        for (idx, q) in req.queries.iter().enumerate() {
            documents.check_cancelled()?;
            match q {
                ExploreQuery::Spill { spill_id, query, offset, limit } => {
                    match self.store.spill_query(spill_id, query.clone(), offset.unwrap_or(0), limit.unwrap_or(5)).await {
                        Ok(page) => indexed_results.push((idx, ExploreResultItem::Spill(page))),
                        Err(e) => indexed_results.push((idx, ExploreResultItem::Error { query_index: idx, message: e.to_string() })),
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
                    let res = execute_explore_indexed_cancellable(&root_g, &indexed_graph_queries, cancel_g.as_deref());
                    active_r.fetch_sub(1, Ordering::Relaxed);
                    if res.is_err() && cancel_g.as_deref().is_some_and(|c| c.load(Ordering::Relaxed)) {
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
        self.fallback_multiword_zero_hits(&root, &req.queries, &mut indexed_results, &documents, &fallback_budget)
            .await;
        documents.check_cancelled()?;
        let widen_notes = self
            .widen_zero_hit_queries(&root, &req.queries, &indexed_results, &documents, &fallback_budget)
            .await;
        documents.check_cancelled()?;
        let mut resp = ExploreResponse {
            results: indexed_results.into_iter().map(|(_, item)| item).collect(),
            spill_id: None,
            summary: None,
            redacted_paths,
            redacted_section: None,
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
            let (mut expanded, dir_notes) =
                self.run_explore_blocking(&documents, move || expand_outline_dirs(&canon_r, paths)).await?;
            documents.check_cancelled()?;
            expanded.truncate(MAX_EXPLORE_OUTLINES);
            let (outlines, mut outline_redacted) = self.resolve_cached_outlines(&root, &expanded, &documents).await?;
            let (irregular, missing): (Vec<&String>, Vec<&String>) = expanded
                .iter()
                .filter(|p| !outlines.iter().any(|o| &o.path == *p) && !outline_redacted.contains(*p))
                .partition(|p| {
                    documents
                        .canonicalize(Path::new(p.as_str()))
                        .ok()
                        .and_then(|canon| fs::metadata(canon).ok())
                        .is_some_and(|meta| !meta.is_file())
                });
            resp.results.push(ExploreResultItem::Outlines { outlines });
            if !irregular.is_empty() {
                let shown = irregular.iter().map(|p| p.as_str()).collect::<Vec<_>>().join(", ");
                resp.results.push(ExploreResultItem::Note {
                    text: format!("[outline: not a regular file (FIFO, socket or device), skipped: {shown}]"),
                });
            }
            if !missing.is_empty() {
                let shown = missing.iter().take(5).map(|p| p.as_str()).collect::<Vec<_>>().join(", ");
                let more = if missing.len() > 5 { format!(" (+{} more)", missing.len() - 5) } else { String::new() };
                resp.results.push(ExploreResultItem::Note {
                    text: format!(
                        "[outline: not found or unreadable inside the workspace: {shown}{more} — locate files with {{\"kind\":\"files\",\"pattern\":\"<name>\"}}]"
                    ),
                });
            }
            resp.results.extend(
                dir_redirect_notes.into_iter().chain(dir_notes).map(|text| ExploreResultItem::Note { text }),
            );
            resp.redacted_paths.append(&mut outline_redacted);
        }

        let mut pending_dedup: Option<PendingSliceCommit> = None;
        let mut session_slice_guard = None;
        if !all_slices.is_empty() {
            let (guard, slices, mut slice_redacted, pending) = self
                .read_session_slices(&root, session_id, all_slices, req.internal_peek, total_cap, &documents, &fallback_budget)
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
                    | ExploreResultItem::Outlines { .. }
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
                                        && let Some(safe) = ctx_red.redact_match(&root_r, &m.path, m.line, &m.text)
                                    {
                                        m.text = safe;
                                    }
                                    if is_base64_key_body_text(&m.text)
                                        && ctx_red.inside_private_key_block(&root_r, &m.path, m.line)
                                    {
                                        m.text = olem_firewall::REDACTED_MARKER.to_string();
                                    }
                                }
                            }
                            ExploreResultItem::Outlines { outlines } => {
                                for sym in outlines.iter_mut().flat_map(|o| &mut o.symbols) {
                                    sym.signature = redact_secrets(&sym.signature).0;
                                }
                            }
                            ExploreResultItem::Git { output, .. } => *output = redact_secrets(output).0,
                            ExploreResultItem::Error { message, .. } => *message = redact_secrets(message).0,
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
                if let ExploreResultItem::Matches { pattern, total_matches, matches, not_shown, .. } = item
                    && matches.len() > 1
                {
                    let (sys, usr) = build_warpgrep_prompt(pattern, matches);
                    let cfg_c = cfg.clone();
                    let deadline = documents.deadline;
                    let count = matches.len();
                    let selection = tokio::task::spawn_blocking(move || {
                        let deadline = deadline.min(olem_edit::sidecar::compute_request_deadline(&cfg_c)?);
                        let reply = olem_edit::sidecar::post_chat_completion_with_deadline(
                            &cfg_c, &sys, &usr, 256, deadline,
                        )?;
                        parse_warpgrep_kept_indices(&reply, count).context("invalid selection indices")
                    })
                    .await?;
                    match selection {
                        Ok(kept) => {
                            *matches = prune_matches_by_indices(std::mem::take(matches), &kept);
                            *total_matches = matches.len();
                            not_shown.clear();
                        }
                        Err(err) => { first_failure.get_or_insert(err); }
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
        self.annotate_match_scopes(&root, &mut resp.results, &documents).await;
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
            let decisive_specs = super::explore_hints::collect_decisive_match_slice_specs(&resp.results);
            if !decisive_specs.is_empty() {
                let base_bytes = crate::mcp::render_explore_mcp_text(&resp).len();
                let auto_cap = if total_cap <= olem_proto::DSH_TOTAL_INLINE_CAP_BYTES { 1_700 } else { 2_400 };
                let avail_auto = total_cap.saturating_sub(base_bytes + 256).min(auto_cap);
                if avail_auto >= 300
                    && let Ok((guard, raw_slices, mut slice_redacted, mut pending)) = self
                        .read_session_slices(&root, session_id, decisive_specs, false, avail_auto, &documents, &fallback_budget)
                        .await
                {
                    session_slice_guard = Some(guard);
                    let merged_slices = merge_auto_attached_cache_hits(raw_slices);
                    let (mut kept, mut used) = (Vec::new(), 0usize);
                    for s in merged_slices {
                        if s.content.starts_with("[Error]") || s.content.starts_with("[Redirect]") {
                            continue;
                        }
                        let slen = crate::mcp::slice_section_len(&s) + 2;
                        if used + slen <= avail_auto {
                            used += slen;
                            kept.push(s);
                        } else if let Ok(canon) = documents.canonicalize(Path::new(&s.path)) {
                            pending.loaded_spans.retain(|((cp, _), sl, el)| {
                                !(cp == &canon && *sl == s.start_line && *el == s.end_line)
                            });
                        }
                    }
                    if !kept.is_empty() {
                        resp.results.push(ExploreResultItem::Slices { slices: kept });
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

        self.annotate_slice_scopes(&root, &mut resp.results, &documents, req.economic_budget).await;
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
            && req.queries.iter().all(|q| matches!(q, ExploreQuery::Spill { .. }));

        let budget_report = if is_pure_spill {
            None
        } else {
            self.apply_explore_budget(&root, &mut resp, &mut pending_dedup, total_cap, req.economic_budget, &documents)
                .await?
        };

        documents.check_cancelled()?;
        let mut telemetry_saved_read_bytes = 0u64;
        if let Some(pending) = pending_dedup {
            telemetry_saved_read_bytes = pending.saved_bytes_added as u64;
            if !req.defer_session_commit {
                self.commit_slice_dedup(pending);
            }
        }
        drop(session_slice_guard);

        let (raw_bytes, folded_bytes) = budget_report.as_ref().map_or((0, 0), |r| (r.raw_bytes, r.folded_bytes));
        if telemetry_saved_read_bytes > 0 || budget_report.is_some() || !resp.redacted_paths.is_empty() {
            let wt_repo = discover_repo(&root);
            self.store.record_telemetry_nowait(
                &wt_repo.worktree_id,
                "olem_explore",
                telemetry_saved_read_bytes,
                raw_bytes,
                folded_bytes,
                resp.redacted_paths.len() as u64,
                if budget_report.is_some() { "budget_trim" } else { "dedup_or_redact" },
            );
        }
        Ok(resp)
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
                if !pattern.chars().any(|c| c.is_whitespace() || c == '_' || c == '-') {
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
                    if scan_cancel.as_deref().is_some_and(|c| c.load(Ordering::Relaxed)) {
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
            if let Some((_, ExploreResultItem::Matches { pattern, total_matches, matches, .. })) =
                results.iter_mut().find(|(idx, _)| *idx == qi)
            {
                *total_matches = hits.len();
                *matches = hits;
                if !pattern.ends_with(" [token-fallback]") {
                    pattern.push_str(" [token-fallback]");
                }
            }
        }
    }

    pub(super) async fn resolve_cached_outlines(
        &self,
        _root: &Path,
        rel_paths: &[String],
        documents: &Arc<ExploreDocuments>,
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
                if paths.len() >= 3 {
                    type StagedDocTriple = (String, Arc<ExploreDocument>, GrammarId);
                    type StagedParOutcome = Option<std::result::Result<StagedDocTriple, String>>;
                    let items: Vec<Result<StagedParOutcome>> = paths
                        .into_par_iter()
                        .map(|rel| {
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
                            Ok(docs
                                .get_canonical(&canon)
                                .ok()
                                .map(|doc| Ok((rel, doc, GrammarId::from_path(&canon)))))
                        })
                        .collect();
                    let (mut staged, mut redacted) = (Vec::new(), Vec::new());
                    for item in items {
                        match item? {
                            Some(Ok(triple)) => staged.push(triple),
                            Some(Err(red)) => redacted.push(red),
                            None => {}
                        }
                    }
                    Ok::<_, anyhow::Error>((staged, redacted))
                } else {
                    let (mut staged, mut redacted) = (Vec::new(), Vec::new());
                    for rel in paths {
                        docs.check_cancelled()?;
                        let Ok(canon) = docs.canonicalize(Path::new(&rel)) else { continue };
                        if !canon.starts_with(&docs.root) {
                            continue;
                        }
                        if is_sensitive_path(&canon) {
                            redacted.push(rel);
                            continue;
                        }
                        if let Ok(doc) = docs.get_canonical(&canon) {
                            staged.push((rel, doc, GrammarId::from_path(&canon)));
                        }
                    }
                    Ok::<_, anyhow::Error>((staged, redacted))
                }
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
                if staged.len() >= 3 {
                    type AstBlobItem = (String, String, Vec<u8>);
                    type OutlineParItem = (FileOutline, Option<AstBlobItem>);
                    let results: Vec<Result<OutlineParItem>> = staged
                        .into_par_iter()
                        .map(|(rel, doc, grammar)| {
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
                        })
                        .collect();
                    let (mut outlines, mut to_store) = (Vec::with_capacity(results.len()), Vec::new());
                    for r in results {
                        let (o, s) = r?;
                        outlines.push(o);
                        if let Some(item) = s {
                            to_store.push(item);
                        }
                    }
                    Ok::<_, anyhow::Error>((outlines, to_store))
                } else {
                    let (mut outlines, mut to_store) = (Vec::with_capacity(staged.len()), Vec::new());
                    for (rel, doc, grammar) in staged {
                        docs.check_cancelled()?;
                        let key = (doc.hash.clone(), grammar.as_str().to_string());
                        if doc.outline.get().is_none() {
                            if let Some(blob) = cached_map.get(&key)
                                && let Ok(outline) = serde_json::from_slice::<FileOutline>(blob)
                            {
                                let _ = doc.outline.set(outline);
                            } else {
                                let outline = doc.outline(&rel, grammar);
                                if let Ok(blob) = serde_json::to_vec(&outline) {
                                    to_store.push((key.0, key.1, blob));
                                }
                            }
                        }
                        outlines.push(doc.outline(&rel, grammar));
                    }
                    Ok::<_, anyhow::Error>((outlines, to_store))
                }
            })
            .await??;
        if !to_store.is_empty() {
            let _ = self.store.ast_put_batch(to_store).await;
        }
        Ok((outlines, redacted))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn read_slices_dedup_unlocked(
        &self,
        _root: &Path,
        session_key: &str,
        requests: &[SliceRequest],
        peek: bool,
        total_inline_cap: usize,
        documents: &ExploreDocuments,
        fallback_budget: &ExploreFallbackBudget,
    ) -> Result<(Vec<FileSliceResult>, Vec<String>, PendingSliceCommit)> {
        enum StagedSlice {
            Immediate(FileSliceResult),
            Redacted(String),
            Loaded {
                req_path: String,
                fresh: bool,
                is_unranged_whole_file: bool,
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
                    let mut merged_ranges: Vec<(usize, usize)> = Vec::with_capacity(raw_ranges.len());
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
                    document
                        .find_import_block_span(grammar)
                        .map_or((1, total_lines.min(15)), |sp| {
                            (sp.start_line.clamp(1, total_lines), sp.end_line.clamp(1, total_lines))
                        })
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
                (sl, req.end_line.unwrap_or(total_lines).clamp(sl, total_lines))
            };
            pre_staged.push(PreStaged::Ready(StagedSlice::Loaded {
                req_path: req.path.clone(),
                fresh: req.fresh,
                is_unranged_whole_file,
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
                PreStaged::SymbolMiss { req, canon_file, document, grammar, total_lines, sym } => {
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
                            let list: Vec<String> = many.iter().map(|(_, f, s, e)| format!("{f}:L{s}-L{e}")).collect();
                            format!(
                                "[Error] Symbol '{sym}' not found in '{}'. Defined elsewhere: {} — read e.g. \"{}#{sym}\"",
                                req.path,
                                list.join(", "),
                                many[0].1
                            )
                        }
                    };
                    staged.push(StagedSlice::Immediate(immediate_slice(req.path, total_lines, content)));
                    if let Some(redir) = redirected_slice {
                        staged.push(redir);
                    }
                }
            }
        }

        documents.check_cancelled()?;

        enum SliceDecision {
            Emit(FileSliceResult),
            FormatRaw {
                req_path: String,
                is_unranged_whole_file: bool,
                document: Arc<ExploreDocument>,
                rev: String,
                total_lines: usize,
                start_l: usize,
                end_l: usize,
            },
        }

        let existing_shard = self.session_shard_get(session_key);
        let has_shard = existing_shard.is_some();
        let mut working_entries: HashMap<(PathBuf, String), Vec<ReadSpanRecord>> = HashMap::new();
        let (cur_call, observed_clear_epoch) = if let Some(ref shard) = existing_shard {
            let sess = shard.state.lock();
            let cur_call = sess.call_seq + 1;
            let min_valid_call = cur_call.saturating_sub(DEDUP_SLIDING_WINDOW_CALLS);
            for item in &staged {
                if let StagedSlice::Loaded { canon_file, hash, .. } = item {
                    let key = (canon_file.clone(), hash.clone());
                    if !working_entries.contains_key(&key)
                        && let Some(spans) = sess.entries.get(&key)
                    {
                        let active: Vec<ReadSpanRecord> =
                            spans.iter().filter(|s| s.loaded_at_call >= min_valid_call).cloned().collect();
                        if !active.is_empty() {
                            working_entries.insert(key, active);
                        }
                    }
                }
            }
            (cur_call, sess.clear_epoch)
        } else {
            (1u64, 0u64)
        };

        let mut decisions = Vec::with_capacity(staged.len());
        let (mut redacted_paths, mut loaded_spans) = (Vec::new(), Vec::new());
        let mut saved_bytes_added = 0usize;
        let mut intra_batch_spans: HashMap<(PathBuf, String), Vec<(usize, usize)>> = HashMap::new();

        for item in staged {
            match item {
                StagedSlice::Immediate(r) => decisions.push(SliceDecision::Emit(r)),
                StagedSlice::Redacted(p) => redacted_paths.push(p),
                StagedSlice::Loaded {
                    req_path,
                    fresh,
                    is_unranged_whole_file,
                    canon_file,
                    hash,
                    document,
                    total_lines,
                    start_l,
                    end_l,
                } => {
                    let key = (canon_file, hash);
                    let rev: String = key.1.chars().take(6).collect();
                    if !fresh
                        && let Some(b_spans) = intra_batch_spans.get(&key)
                        && b_spans.iter().any(|&(bs, be)| bs <= start_l && be >= end_l)
                    {
                        let notice = format!(
                            "[Cache Hit] Covered earlier in this batch (call #{cur_call}, blake3 match); reuse loaded lines above."
                        );
                        let saved = document.raw_bytes(start_l, end_l).saturating_sub(notice.len());
                        saved_bytes_added += saved;
                        decisions.push(SliceDecision::Emit(cache_hit_slice(
                            req_path,
                            has_shard.then_some(rev),
                            start_l,
                            end_l,
                            total_lines,
                            saved,
                            notice,
                        )));
                        continue;
                    }
                    let segments = (!fresh).then(|| {
                        working_entries
                            .get_mut(&key)
                            .and_then(|sp| plan_overlap_dedup(sp, start_l, end_l, cur_call, peek))
                    }).flatten();
                    if let Some(segments) = segments {
                        for seg in segments {
                            match seg {
                                DedupSegment::Hit { start, end, loaded_at_call } => {
                                    let notice = if start == start_l && end == end_l {
                                        format!(
                                            "[Cache Hit] Verified identical on disk to call #{loaded_at_call} (blake3 match); reuse loaded context, or pass '?fresh' to reload raw lines."
                                        )
                                    } else {
                                        format!(
                                            "[Cache Hit] L{start}-L{end} unchanged since call #{loaded_at_call} (blake3 match) — already in context; '?fresh' reloads."
                                        )
                                    };
                                    let saved = document.raw_bytes(start, end).saturating_sub(notice.len());
                                    saved_bytes_added += saved;
                                    decisions.push(SliceDecision::Emit(cache_hit_slice(
                                        req_path.clone(),
                                        Some(rev.clone()),
                                        start,
                                        end,
                                        total_lines,
                                        saved,
                                        notice,
                                    )));
                                }
                                DedupSegment::Raw { start, end } => {
                                    intra_batch_spans.entry(key.clone()).or_default().push((start, end));
                                    loaded_spans.push((key.clone(), start, end));
                                    decisions.push(SliceDecision::FormatRaw {
                                        req_path: req_path.clone(),
                                        is_unranged_whole_file: false,
                                        document: Arc::clone(&document),
                                        rev: rev.clone(),
                                        total_lines,
                                        start_l: start,
                                        end_l: end,
                                    });
                                }
                            }
                        }
                    } else {
                        intra_batch_spans.entry(key.clone()).or_default().push((start_l, end_l));
                        loaded_spans.push((key, start_l, end_l));
                        decisions.push(SliceDecision::FormatRaw {
                            req_path,
                            is_unranged_whole_file,
                            document,
                            rev,
                            total_lines,
                            start_l,
                            end_l,
                        });
                    }
                }
            }
        }

        let effective_cap = total_inline_cap.max(explore_budget::MIN_TOTAL_BUDGET_BYTES);
        let mut out = Vec::with_capacity(decisions.len());
        let (mut whole_file_shortcuts, mut unranged_whole_file_indices) = (HashMap::new(), HashSet::new());
        for dec in decisions {
            documents.check_cancelled()?;
            match dec {
                SliceDecision::Emit(r) => out.push(r),
                SliceDecision::FormatRaw {
                    req_path,
                    is_unranged_whole_file,
                    document,
                    rev,
                    total_lines,
                    start_l,
                    end_l,
                } => {
                    if is_unranged_whole_file && start_l == 1 && end_l == total_lines {
                        unranged_whole_file_indices.insert(out.len());
                        let placeholder = FileSliceResult {
                            path: req_path.clone(),
                            start_line: start_l,
                            end_line: end_l,
                            total_lines,
                            cache_hit: false,
                            saved_bytes: 0,
                            content: String::new(),
                            rev: Some(rev.clone()),
                            scope: None,
                        };
                        let estimated_content_bytes = estimate_whole_file_formatted_bytes(&document);
                        if crate::mcp::slice_section_len(&placeholder) + 1 + estimated_content_bytes > effective_cap {
                            whole_file_shortcuts.insert(
                                out.len(),
                                WholeFileShortcut { document, estimated_content_bytes },
                            );
                            out.push(placeholder);
                            continue;
                        }
                    }
                    let content = format_and_redact_slice_lines(&document, start_l, end_l);
                    out.push(FileSliceResult {
                        path: req_path,
                        start_line: start_l,
                        end_line: end_l,
                        total_lines,
                        cache_hit: false,
                        saved_bytes: 0,
                        content,
                        rev: Some(rev),
                        scope: None,
                    });
                }
            }
        }

        Ok((
            out,
            redacted_paths,
            PendingSliceCommit {
                session_key: session_key.to_string(),
                canon_root: canon_root.clone(),
                call_seq: cur_call,
                observed_clear_epoch,
                saved_bytes_added,
                updated_entries: working_entries,
                loaded_spans,
                whole_file_shortcuts,
                unranged_whole_file_indices,
            },
        ))
    }

    pub(super) fn commit_slice_dedup(&self, pending: PendingSliceCommit) {
        let now = now_secs();
        let shard = self.session_shard_get_or_create(&pending.session_key, now, true);
        shard.last_active_secs.store(now, Ordering::Relaxed);
        {
            let mut sess = shard.state.lock();
            if sess.worktree_root.is_none() {
                sess.worktree_root = Some(pending.canon_root);
            }
            sess.last_active_secs = now;
            sess.call_seq = sess.call_seq.max(pending.call_seq);
            let min_valid_call = sess.call_seq.saturating_sub(DEDUP_SLIDING_WINDOW_CALLS);
            sess.entries.retain(|_, spans| {
                spans.retain(|s| s.loaded_at_call >= min_valid_call);
                !spans.is_empty()
            });
            if sess.clear_epoch == pending.observed_clear_epoch {
                for (key, updated_spans) in pending.updated_entries {
                    if let Some(existing) = sess.entries.get_mut(&key) {
                        *existing = updated_spans;
                    }
                }
            }
            for (key, start_l, end_l) in pending.loaded_spans {
                sess.entries.entry(key).or_default().push(ReadSpanRecord {
                    start_line: start_l,
                    end_line: end_l,
                    loaded_at_call: pending.call_seq,
                    last_hit: None,
                });
            }
        }
        if pending.saved_bytes_added > 0 {
            self.total_dedup_saved_bytes.fetch_add(pending.saved_bytes_added, Ordering::Relaxed);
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
                .find(|(p, s, e)| *p == f.path && *s <= f.end_line && *e >= f.start_line);
            match actual {
                Some(&(_, ds, de)) if ds <= f.start_line && de >= f.end_line => {}
                Some(&(_, ds, de)) if de >= ds => {
                    if ds > f.start_line {
                        dropped.push((f.path.clone(), f.start_line, ds - 1));
                    }
                    if de < f.end_line {
                        dropped.push((f.path.clone(), de + 1, f.end_line));
                    }
                }
                _ => {
                    dropped.push((f.path.clone(), f.start_line, f.end_line));
                }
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
        let canon_root = olem_proto::normalize_canon_path(root);
        let mut sess = shard.state.lock();
        for (rel_path, drop_s, drop_e) in drop_spans {
            if *drop_s == 0 || drop_e < drop_s {
                continue;
            }
            let Ok(canon_file) = olem_proto::try_normalize_canon_path(&canon_root.join(rel_path)) else {
                continue;
            };
            for ((cp, _hash), spans) in sess.entries.iter_mut() {
                if cp != &canon_file {
                    continue;
                }
                let mut next_spans = Vec::with_capacity(spans.len());
                for sp in spans.drain(..) {
                    if sp.end_line < *drop_s || sp.start_line > *drop_e {
                        next_spans.push(sp);
                    } else {
                        if sp.start_line < *drop_s {
                            next_spans.push(ReadSpanRecord {
                                start_line: sp.start_line,
                                end_line: drop_s - 1,
                                loaded_at_call: sp.loaded_at_call,
                                last_hit: sp.last_hit,
                            });
                        }
                        if sp.end_line > *drop_e {
                            next_spans.push(ReadSpanRecord {
                                start_line: drop_e + 1,
                                end_line: sp.end_line,
                                loaded_at_call: sp.loaded_at_call,
                                last_hit: sp.last_hit,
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
