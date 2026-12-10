use super::*;
use olem_graph::outline::{
    SymbolSpan, Tree, collect_symbol_spans_with_tree, extract_outline_from_spans,
    find_import_block_span_with_tree, find_symbol_spans_in,
    leading_attributed_start_byte_with_offsets,
};
use olem_graph::parse_tree;
use std::fmt::Write as _;
use std::io::Read;

const MAX_EXPLORE_FILE_BYTES: usize = 64 * 1024 * 1024;
const MAX_EXPLORE_DOCUMENT_BYTES: usize = 128 * 1024 * 1024;
const DEFAULT_EXPLORE_DEADLINE: Duration = Duration::from_secs(30);
const MAX_EXPLORE_FALLBACK_SCANS: usize = 3;
const MAX_EXPLORE_FALLBACK_BUDGET: Duration = Duration::from_secs(4);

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
        if documents.check_cancelled().is_err() {
            return None;
        }
        if self.spent_ms.load(Ordering::Relaxed) >= self.max_ms {
            return None;
        }
        if documents.remaining_budget() <= Duration::from_millis(50) {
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

struct DeadlineWatchdog {
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl DeadlineWatchdog {
    fn arm(
        deadline: Instant,
        user_cancel: Option<Arc<AtomicBool>>,
        effective_cancel: Arc<AtomicBool>,
    ) -> Self {
        let handle = tokio::spawn(async move {
            if let Some(uc) = user_cancel {
                let deadline_tokio = tokio::time::Instant::from_std(deadline);
                loop {
                    if uc.load(Ordering::Relaxed) {
                        effective_cancel.store(true, Ordering::Relaxed);
                        return;
                    }
                    let now = tokio::time::Instant::now();
                    if now >= deadline_tokio {
                        effective_cancel.store(true, Ordering::Relaxed);
                        return;
                    }
                    let step = (now + Duration::from_millis(50)).min(deadline_tokio);
                    tokio::time::sleep_until(step).await;
                }
            } else {
                tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
                effective_cancel.store(true, Ordering::Relaxed);
            }
        });
        Self {
            handle: Some(handle),
        }
    }
}

impl Drop for DeadlineWatchdog {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

pub(super) struct ExploreDocument {
    pub text: String,
    pub hash: String,
    line_offsets: Vec<usize>,
    outline: OnceLock<FileOutline>,
    trees: Mutex<HashMap<GrammarId, Option<Arc<Tree>>>>,
    symbol_spans: Mutex<HashMap<GrammarId, Arc<Vec<SymbolSpan>>>>,
    tree_parses: AtomicUsize,
}

impl ExploreDocument {
    fn new(bytes: &[u8]) -> Result<Self> {
        let text = DecodedFile::decode_text(bytes);
        let line_bytes = text
            .lines()
            .count()
            .saturating_mul(std::mem::size_of::<usize>());
        anyhow::ensure!(
            text.len().saturating_add(line_bytes) <= MAX_EXPLORE_DOCUMENT_BYTES,
            "file line index exceeds explore execution byte limit"
        );
        let base = text.as_ptr() as usize;
        let line_offsets = text
            .lines()
            .map(|line| line.as_ptr() as usize - base)
            .collect();
        Ok(Self {
            text,
            hash: blake3::hash(bytes).to_hex().to_string(),
            line_offsets,
            outline: OnceLock::new(),
            trees: Mutex::new(HashMap::new()),
            symbol_spans: Mutex::new(HashMap::new()),
            tree_parses: AtomicUsize::new(0),
        })
    }

    pub fn line_count(&self) -> usize {
        self.line_offsets.len()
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
        let parsed = parse_tree(grammar, &self.text).map(Arc::new);
        let mut trees = self.trees.lock();
        trees
            .entry(grammar)
            .or_insert_with(|| parsed)
            .clone()
    }

    fn symbol_spans(&self, grammar: GrammarId) -> Arc<Vec<SymbolSpan>> {
        if let Some(cached) = self.symbol_spans.lock().get(&grammar) {
            return Arc::clone(cached);
        }
        let spans = self
            .tree(grammar)
            .map(|tree| collect_symbol_spans_with_tree(grammar, &self.text, &tree))
            .unwrap_or_default();
        let arc = Arc::new(spans);
        let mut cache = self.symbol_spans.lock();
        Arc::clone(cache.entry(grammar).or_insert(arc))
    }

    fn find_symbol_spans(&self, grammar: GrammarId, symbol: &str) -> Vec<SymbolSpan> {
        let spans = self.symbol_spans(grammar);
        find_symbol_spans_in(&spans, symbol)
    }

    fn find_import_block_span(&self, grammar: GrammarId) -> Option<SymbolSpan> {
        let tree = self.tree(grammar)?;
        find_import_block_span_with_tree(grammar, &self.text, &tree)
    }

    fn leading_attributed_start_byte(&self, sym_start_byte: usize) -> (usize, usize) {
        leading_attributed_start_byte_with_offsets(&self.text, &self.line_offsets, sym_start_byte)
    }

    #[cfg(test)]
    pub(super) fn tree_parse_count(&self) -> usize {
        self.tree_parses.load(Ordering::Relaxed)
    }

    fn outline(&self, path: &str, grammar: GrammarId) -> FileOutline {
        let mut outline = self
            .outline
            .get_or_init(|| {
                let spans = self.symbol_spans(grammar);
                extract_outline_from_spans(path, grammar, self.line_count(), &spans)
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
}

impl ExploreDocuments {
    fn with_deadline(
        root: &Path,
        cancel: Option<Arc<AtomicBool>>,
        deadline_cancel: Option<Arc<AtomicBool>>,
        timeout: Duration,
    ) -> Self {
        Self {
            root: fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf()),
            cancel,
            deadline_cancel,
            deadline: Instant::now() + timeout,
            canonical_paths: Mutex::new(HashMap::new()),
            files: Mutex::new(HashMap::new()),
            retained_bytes: AtomicUsize::new(0),
        }
    }

    pub(super) fn scan_cancel(&self) -> Option<Arc<AtomicBool>> {
        self.deadline_cancel
            .clone()
            .or_else(|| self.cancel.clone())
    }

    pub(super) fn remaining_budget(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }

    pub fn check_cancelled(&self) -> Result<()> {
        if self
            .cancel
            .as_deref()
            .is_some_and(|c| c.load(Ordering::Relaxed))
        {
            anyhow::bail!("explore cancelled");
        }
        if self
            .deadline_cancel
            .as_deref()
            .is_some_and(|c| c.load(Ordering::Relaxed))
            || Instant::now() >= self.deadline
        {
            anyhow::bail!("explore timed out");
        }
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
        let file = fs::File::open(canon)?;
        anyhow::ensure!(
            file.metadata()?.len() <= MAX_EXPLORE_FILE_BYTES as u64,
            "file exceeds explore execution byte limit"
        );
        let mut bytes = Vec::new();
        file.take(MAX_EXPLORE_FILE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        anyhow::ensure!(
            bytes.len() <= MAX_EXPLORE_FILE_BYTES,
            "file exceeds explore execution byte limit"
        );
        self.check_cancelled()?;
        let doc = Arc::new(ExploreDocument::new(&bytes)?);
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
        let canon = self.canonicalize(path)?;
        self.get_canonical(&canon)
    }
}

fn sum_decimal_digits_1_to(n: usize) -> usize {
    let mut total = 0usize;
    let mut start = 1usize;
    let mut digits = 1usize;
    while start <= n {
        let end = start.saturating_mul(10).saturating_sub(1).min(n);
        total = total.saturating_add((end - start + 1).saturating_mul(digits));
        let Some(next_start) = start.checked_mul(10) else {
            break;
        };
        start = next_start;
        digits += 1;
    }
    total
}

fn estimate_whole_file_formatted_bytes(document: &ExploreDocument) -> usize {
    let total_lines = document.line_count();
    if total_lines == 0 {
        return 0;
    }
    let raw = document.raw_bytes(1, total_lines);
    let cr_count = if document.text.as_bytes().contains(&b'\r') {
        document
            .text
            .as_bytes()
            .iter()
            .filter(|&&b| b == b'\r')
            .count()
    } else {
        0
    };
    raw.saturating_sub(cr_count)
        .saturating_add(sum_decimal_digits_1_to(total_lines))
        .saturating_add(total_lines)
        .saturating_sub(1)
}

pub(super) fn format_and_redact_slice_lines(
    document: &ExploreDocument,
    start_l: usize,
    end_l: usize,
) -> String {
    const REDACTION_CONTEXT_LINES: usize = 128;
    let win_start = (start_l - 1).saturating_sub(REDACTION_CONTEXT_LINES);
    let win_end = end_l
        .saturating_add(REDACTION_CONTEXT_LINES)
        .min(document.line_count());
    let window_text = (win_start.min(win_end)..win_end)
        .filter_map(|i| document.line(i))
        .collect::<Vec<_>>()
        .join("\n");
    let (safe_window, _) = redact_secrets_keep_lines(&window_text);
    let safe_lines: Vec<&str> = safe_window.split('\n').collect();
    let aligned = safe_lines.len() == win_end - win_start.min(win_end);
    let mut numbered = String::new();
    for lineno in start_l..=end_l {
        let Some(raw_line) = document.line(lineno - 1) else {
            break;
        };
        if aligned {
            let safe_line = safe_lines[lineno - 1 - win_start];
            let _ = writeln!(numbered, "{lineno}|{safe_line}");
        } else {
            let safe_line = redact_secrets(raw_line).0;
            let _ = writeln!(numbered, "{lineno}|{safe_line}");
        }
    }
    numbered.trim_end().to_string()
}

pub(super) fn format_and_redact_head_prefix(
    document: &ExploreDocument,
    max_bytes: usize,
) -> String {
    let total = document.line_count();
    if total == 0 {
        return String::new();
    }
    let mut target = max_bytes.saturating_add(2048);
    loop {
        let mut approx = 0usize;
        let mut end_l = 0usize;
        for lineno in 1..=total {
            let Some(line) = document.line(lineno - 1) else {
                break;
            };
            end_l = lineno;
            approx = approx.saturating_add(line.len() + 12);
            if approx >= target {
                break;
            }
        }
        let formatted = format_and_redact_slice_lines(document, 1, end_l);
        if formatted.len() > max_bytes || end_l >= total {
            return formatted;
        }
        target = target.saturating_mul(2);
    }
}

fn coalesce_same_call_slices(slices: Vec<SliceRequest>) -> Vec<SliceRequest> {
    const COALESCE_MAX_GAP_LINES: usize = 5;
    const COALESCE_MAX_MERGED_SPAN_LINES: usize = 165;

    let mut whole_keys: HashSet<(String, bool)> = HashSet::new();
    for sr in &slices {
        if sr.symbol.is_none() && sr.start_line.is_none() && sr.end_line.is_none() {
            whole_keys.insert((sr.path.clone(), sr.fresh));
        }
    }

    let mut out: Vec<SliceRequest> = Vec::with_capacity(slices.len());
    let mut seen_whole: HashSet<(String, bool)> = HashSet::new();
    for mut sr in slices {
        let key = (sr.path.clone(), sr.fresh);
        if sr.symbol.is_none() && sr.start_line.is_none() && sr.end_line.is_none() {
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
            let lo = s.min(e);
            let hi = s.max(e);
            sr.start_line = Some(lo);
            sr.end_line = Some(hi);
            let mut merged_idx = None;
            for (idx, prev) in out.iter_mut().enumerate() {
                if prev.path == sr.path
                    && prev.fresh == sr.fresh
                    && prev.symbol.is_none()
                    && let (Some(p_lo), Some(p_hi)) = (prev.start_line, prev.end_line)
                {
                    let touches = lo <= p_hi.saturating_add(COALESCE_MAX_GAP_LINES)
                        && p_lo <= hi.saturating_add(COALESCE_MAX_GAP_LINES);
                    let contained = (lo >= p_lo && hi <= p_hi) || (p_lo >= lo && p_hi <= hi);
                    let new_lo = p_lo.min(lo);
                    let new_hi = p_hi.max(hi);
                    let span_ok = new_hi.saturating_sub(new_lo) + 1 <= COALESCE_MAX_MERGED_SPAN_LINES;
                    if touches && (contained || span_ok) {
                        prev.start_line = Some(new_lo);
                        prev.end_line = Some(new_hi);
                        merged_idx = Some(idx);
                        break;
                    }
                }
            }
            if merged_idx.is_some() {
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

const MIN_PARTIAL_HIT_LINES: usize = 8;

enum DedupSegment {
    Raw {
        start: usize,
        end: usize,
    },
    Hit {
        start: usize,
        end: usize,
        loaded_at_call: u64,
    },
}

/// Splits `[start, end]` into raw and cache-hit segments using the union of earlier session spans.
/// Returns `None` when the whole request must be served raw.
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
        .map(|&i| {
            (
                spans[i].start_line,
                spans[i].end_line,
                spans[i].loaded_at_call,
            )
        })
        .collect();

    let mut denied: Vec<(usize, usize)> = Vec::new();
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

    let merge = |mut v: Vec<(usize, usize)>| -> Vec<(usize, usize)> {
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
    let covered = merge(
        snapshot
            .iter()
            .map(|&(s, e, _)| (s.max(start), e.min(end)))
            .collect(),
    );
    let denied = merge(denied);
    let mut merged: Vec<(usize, usize)> = Vec::new();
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
    let whole = merged.len() == 1 && merged[0] == (start, end);
    if !whole {
        merged.retain(|&(s, e)| e - s + 1 >= MIN_PARTIAL_HIT_LINES);
    }
    if merged.is_empty() {
        return None;
    }

    let mut segments = Vec::new();
    let mut cursor = start;
    for &(s, e) in &merged {
        if s > cursor {
            segments.push(DedupSegment::Raw {
                start: cursor,
                end: s - 1,
            });
        }
        let loaded_at_call = snapshot
            .iter()
            .filter(|&&(rs, re, _)| rs <= e && re >= s)
            .map(|&(_, _, call)| call)
            .max()
            .unwrap_or(0);
        for rec in spans
            .iter_mut()
            .filter(|r| !peek && r.start_line <= e && r.end_line >= s)
        {
            rec.last_hit = Some((cur_call, s, e));
        }
        segments.push(DedupSegment::Hit {
            start: s,
            end: e,
            loaded_at_call,
        });
        cursor = e + 1;
    }
    if cursor <= end {
        segments.push(DedupSegment::Raw { start: cursor, end });
    }
    Some(segments)
}

const OUTLINE_DIR_MAX_FILES: usize = 12;
const OUTLINE_DIR_MAX_DEPTH: usize = 3;
const OUTLINE_DIR_LISTED_NAMES: usize = 8;

/// Replaces directory entries with up to `OUTLINE_DIR_MAX_FILES` of their source files and returns
/// explanatory notes for directories that were truncated or contain no source files.
fn expand_outline_dirs(canon_root: &Path, paths: Vec<String>) -> (Vec<String>, Vec<String>) {
    let mut out: Vec<String> = Vec::with_capacity(paths.len());
    let mut notes = Vec::new();
    for p in paths {
        let cand = if Path::new(&p).is_absolute() {
            PathBuf::from(&p)
        } else {
            canon_root.join(&p)
        };
        let dir = match fs::canonicalize(&cand) {
            Ok(c) if c.is_dir() && c.starts_with(canon_root) => c,
            _ => {
                out.push(p);
                continue;
            }
        };
        let mut builder = ignore::WalkBuilder::new(&dir);
        olem_graph::map::configure_repo_walker(&mut builder, canon_root, &dir);
        builder
            .max_depth(Some(OUTLINE_DIR_MAX_DEPTH))
            .filter_entry(|e| e.file_name() != ".git");
        let mut found: Vec<(usize, String)> = Vec::new();
        for entry in builder.build().flatten() {
            let path = entry.path();
            if !entry.file_type().is_some_and(|t| t.is_file())
                || GrammarId::from_path(path) == GrammarId::PlainText
                || is_sensitive_path(path)
            {
                continue;
            }
            let Ok(rel) = path.strip_prefix(canon_root) else {
                continue;
            };
            let rel = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            found.push((entry.depth(), rel));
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
            let rest: Vec<&str> = found[OUTLINE_DIR_MAX_FILES..]
                .iter()
                .map(|(_, r)| r.as_str())
                .collect();
            let mut listed = rest
                .iter()
                .take(OUTLINE_DIR_LISTED_NAMES)
                .copied()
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

const REDIRECT_MAX_FILES: usize = 12;
const REDIRECT_MAX_DEFS: usize = 5;

type SymbolDefLocation = (PathBuf, String, usize, usize);

/// Batches distinct missed `#Symbol` lookups into one `execute_explore_indexed_cancellable`
/// pass (memoized by `sym`), returning `sym -> Vec<(canon_file, rel_path, start_line, end_line)>`.
fn find_definitions_elsewhere_batch(
    canon_root: &Path,
    syms: &[String],
    documents: &ExploreDocuments,
    fallback_budget: &ExploreFallbackBudget,
    active_scans: &AtomicUsize,
) -> Result<HashMap<String, Vec<SymbolDefLocation>>> {
    documents.check_cancelled()?;
    if syms.is_empty() {
        return Ok(HashMap::new());
    }
    let mut batch: Vec<(usize, ExploreQuery)> = Vec::with_capacity(syms.len());
    for (idx, sym) in syms.iter().enumerate() {
        let name = sym.rsplit("::").next().unwrap_or(sym);
        if name.is_empty() {
            continue;
        }
        batch.push((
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
        ));
    }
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

    let mut by_sym: HashMap<String, Vec<(PathBuf, String, usize, usize)>> = HashMap::new();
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
            let Ok(document) = documents.get_canonical(&canon) else {
                continue;
            };
            let total_lines = document.line_count();
            if total_lines == 0 {
                continue;
            }
            let spans = document.find_symbol_spans(GrammarId::from_path(&canon), sym);
            if let Some(span) = spans.first() {
                let (_, adj_start) = document.leading_attributed_start_byte(span.start_byte);
                let sl = adj_start.clamp(1, total_lines);
                let el = span.end_line.clamp(sl, total_lines);
                found.push((canon, rel.clone(), sl, el));
                if found.len() > REDIRECT_MAX_DEFS {
                    break;
                }
            }
        }
        by_sym.insert(sym.clone(), found);
    }
    Ok(by_sym)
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
                if wait.is_zero() {
                    anyhow::bail!("explore timed out");
                }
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
        let val = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            f()
        })
        .await?;
        Ok(val)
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
        self.explore_with_session_cancellable_with_deadline(
            req,
            session_id,
            cancel,
            DEFAULT_EXPLORE_DEADLINE,
            Arc::new(ExploreFallbackBudget::default()),
        )
        .await
    }

    pub(super) async fn explore_with_session_cancellable_with_deadline(
        &self,
        req: ExploreRequest,
        session_id: Option<&str>,
        cancel: Option<Arc<AtomicBool>>,
        timeout: Duration,
        fallback_budget: Arc<ExploreFallbackBudget>,
    ) -> Result<ExploreResponse> {
        if req.queries.len() > MAX_EXPLORE_QUERIES {
            anyhow::bail!(
                "too many queries ({}): max supported per request is {}",
                req.queries.len(),
                MAX_EXPLORE_QUERIES
            );
        }

        // Merge compact `read_files` shorthand ("path" or "path:start-end") into `all_slices`.
        let mut all_slices = req.read_slices.clone();
        for spec in &req.read_files {
            all_slices.push(parse_read_file_spec(spec));
        }
        if all_slices.len() > MAX_EXPLORE_SLICES {
            anyhow::bail!(
                "too many read_slices/read_files ({}): max supported per request is {}",
                all_slices.len(),
                MAX_EXPLORE_SLICES
            );
        }

        let mut all_outline_paths = req.outline_paths.clone();
        for q in &req.queries {
            if let ExploreQuery::Outline { paths } = q {
                all_outline_paths.extend(paths.iter().cloned());
            }
        }
        if all_outline_paths.len() > MAX_EXPLORE_OUTLINES {
            anyhow::bail!(
                "too many outline paths ({}): max supported per request is {}",
                all_outline_paths.len(),
                MAX_EXPLORE_OUTLINES
            );
        }

        let root = self.resolve_root(req.worktree_root.as_ref())?;
        let effective_cancel = Arc::new(AtomicBool::new(
            cancel.as_deref().is_some_and(|c| c.load(Ordering::Relaxed)),
        ));
        let documents = Arc::new(ExploreDocuments::with_deadline(
            &root,
            cancel.clone(),
            Some(Arc::clone(&effective_cancel)),
            timeout,
        ));
        let _deadline_watchdog =
            DeadlineWatchdog::arm(documents.deadline, cancel.clone(), effective_cancel);
        documents.check_cancelled()?;

        // B4-2: Redirect bare directory entries in `read_files` / `read_slices` to `outline_paths`
        // so models never get `Is a directory (os error 21)`.
        let mut dir_redirect_notes: Vec<String> = Vec::new();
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

        // 1. Separate Spill queries, Outline queries, and Graph queries while preserving ORIGINAL `idx`!
        let mut indexed_results: Vec<(usize, ExploreResultItem)> = Vec::new();
        let mut indexed_graph_queries: Vec<(usize, ExploreQuery)> = Vec::new();
        for (idx, q) in req.queries.iter().enumerate() {
            documents.check_cancelled()?;
            match q {
                ExploreQuery::Spill {
                    spill_id,
                    query,
                    offset,
                    limit,
                } => match self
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
                },
                ExploreQuery::Outline { .. } => {}
                other => indexed_graph_queries.push((idx, other.clone())),
            }
        }

        let mut redacted_paths = Vec::new();
        if !indexed_graph_queries.is_empty() {
            let root_for_graph = root.clone();
            let cancel_for_graph = documents.scan_cancel();
            let active_ref = Arc::clone(&self.active_explore_scans);
            let cancelled_ref = Arc::clone(&self.cancelled_explore_scans);
            let graph_res = self
                .run_explore_blocking(&documents, move || {
                    active_ref.fetch_add(1, Ordering::Relaxed);
                    let res = execute_explore_indexed_cancellable(
                        &root_for_graph,
                        &indexed_graph_queries,
                        cancel_for_graph.as_deref(),
                    );
                    active_ref.fetch_sub(1, Ordering::Relaxed);
                    if res.is_err()
                        && cancel_for_graph
                            .as_deref()
                            .is_some_and(|c| c.load(Ordering::Relaxed))
                    {
                        cancelled_ref.fetch_add(1, Ordering::Relaxed);
                    }
                    res
                })
                .await?;
            documents.check_cancelled()?;
            let mut graph_resp = graph_res?;
            redacted_paths.append(&mut graph_resp.redacted_paths);
            for item in graph_resp.results {
                let qi = match &item {
                    ExploreResultItem::Matches { query_index, .. } => *query_index,
                    ExploreResultItem::Git { query_index, .. } => *query_index,
                    ExploreResultItem::Error { query_index, .. } => *query_index,
                    _ => usize::MAX,
                };
                indexed_results.push((qi, item));
            }
        }

        indexed_results.sort_by_key(|(qi, _)| *qi);
        let (effective_queries, relax_notes) = self
            .relax_zero_hit_lexical(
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
                &effective_queries,
                &indexed_results,
                &documents,
                &fallback_budget,
            )
            .await;
        documents.check_cancelled()?;
        let mut resp = ExploreResponse {
            results: indexed_results.into_iter().map(|(_, item)| item).collect(),
            spill_id: None,
            summary: None,
            redacted_paths,
        };
        for (qi, text) in relax_notes {
            if let Some(pos) = resp.results.iter().position(
                |item| matches!(item, ExploreResultItem::Matches { query_index, .. } if *query_index == qi),
            ) {
                resp.results.insert(pos + 1, ExploreResultItem::Note { text });
            }
        }
        for (qi, text, widened_matches, widened_total) in widen_notes {
            if let Some(pos) = resp.results.iter().position(
                |item| matches!(item, ExploreResultItem::Matches { query_index, .. } if *query_index == qi),
            ) {
                if let ExploreResultItem::Matches {
                    matches,
                    total_matches,
                    ..
                } = &mut resp.results[pos]
                {
                    *matches = widened_matches;
                    *total_matches = widened_total;
                }
                resp.results.insert(pos + 1, ExploreResultItem::Note { text });
            }
        }

        // 2. Serve `outline_paths` backed by dual-key `ast_blobs(blake3_hash, grammar_id)` cache!
        if !all_outline_paths.is_empty() {
            let canon_root_for_dirs = documents.root.clone();
            let paths = all_outline_paths.clone();
            let (mut expanded, dir_notes) = self
                .run_explore_blocking(&documents, move || {
                    expand_outline_dirs(&canon_root_for_dirs, paths)
                })
                .await?;
            documents.check_cancelled()?;
            expanded.truncate(MAX_EXPLORE_OUTLINES);
            let (outlines, mut outline_redacted) = self
                .resolve_cached_outlines(&root, &expanded, &documents)
                .await?;
            resp.results.push(ExploreResultItem::Outlines { outlines });
            resp.results.extend(
                dir_redirect_notes
                    .into_iter()
                    .map(|text| ExploreResultItem::Note { text }),
            );
            resp.results.extend(
                dir_notes
                    .into_iter()
                    .map(|text| ExploreResultItem::Note { text }),
            );
            resp.redacted_paths.append(&mut outline_redacted);
        }

        // 3. Execute batched `read_slices` / `read_files` with per-session deduplication & unlocked I/O.
        // Serialize concurrent slice reads within the SAME session so parallel/pipelined MCP requests
        // deterministically coalesce against `SessionReadMap` instead of racing to re-read identical files.
        let mut pending_dedup: Option<PendingSliceCommit> = None;
        let mut session_slice_guard = None;
        if !all_slices.is_empty() {
            documents.check_cancelled()?;
            let sid_owned = session_id.unwrap_or(DEFAULT_SESSION_ID).to_string();
            let lock = self.session_read_lock_for(&sid_owned);
            session_slice_guard = Some(lock.lock_owned().await);
            documents.check_cancelled()?;
            let peek = req.internal_peek;
            let root_for_slices = root.clone();
            let eng_clone = self.clone();
            let slice_documents = Arc::clone(&documents);
            let slice_fb = Arc::clone(&fallback_budget);
            let (slices, mut slice_redacted, pending) = self
                .run_explore_blocking(&documents, move || {
                    eng_clone.read_slices_dedup_unlocked(
                        &root_for_slices,
                        &sid_owned,
                        &all_slices,
                        peek,
                        total_cap,
                        &slice_documents,
                        &slice_fb,
                    )
                })
                .await??;
            documents.check_cancelled()?;
            resp.results.push(ExploreResultItem::Slices { slices });
            resp.redacted_paths.append(&mut slice_redacted);
            pending_dedup = Some(pending);
        }

        resp.redacted_paths.sort();
        resp.redacted_paths.dedup();

        // Defense-in-depth: redact any secret literals in matches/outlines off the async worker.
        let needs_redaction = resp.results.iter().any(|item| {
            matches!(
                item,
                ExploreResultItem::Matches { .. }
                    | ExploreResultItem::Outlines { .. }
                    | ExploreResultItem::Git { .. }
                    | ExploreResultItem::Error { .. }
            )
        });
        if needs_redaction {
            let mut results_to_redact = std::mem::take(&mut resp.results);
            let root_for_redact = root.clone();
            let docs_for_redact = Arc::clone(&documents);
            resp.results = self
                .run_explore_blocking(&documents, move || -> Result<Vec<ExploreResultItem>> {
                    let mut context_redactor = olem_firewall::ContextRedactor::new();
                    for item in &mut results_to_redact {
                        docs_for_redact.check_cancelled()?;
                        match item {
                            ExploreResultItem::Matches { matches, .. } => {
                                for m in matches {
                                    docs_for_redact.check_cancelled()?;
                                    let (redacted, changed) = redact_secrets(&m.text);
                                    m.text = redacted;
                                    if changed == 0
                                        && let Some(safe) = context_redactor.redact_match(
                                            &root_for_redact,
                                            &m.path,
                                            m.line,
                                            &m.text,
                                        )
                                    {
                                        m.text = safe;
                                    }
                                    if is_base64_key_body_text(&m.text)
                                        && context_redactor.inside_private_key_block(
                                            &root_for_redact,
                                            &m.path,
                                            m.line,
                                        )
                                    {
                                        m.text = olem_firewall::REDACTED_MARKER.to_string();
                                    }
                                }
                            }
                            ExploreResultItem::Outlines { outlines } => {
                                for o in outlines {
                                    for sym in &mut o.symbols {
                                        let (redacted, _) = redact_secrets(&sym.signature);
                                        sym.signature = redacted;
                                    }
                                }
                            }
                            ExploreResultItem::Git { output, .. } => {
                                let (redacted, _) = redact_secrets(output);
                                *output = redacted;
                            }
                            ExploreResultItem::Error { message, .. } => {
                                let (redacted, _) = redact_secrets(message);
                                *message = redacted;
                            }
                            _ => {}
                        }
                    }
                    Ok(results_to_redact)
                })
                .await??;
        }

        // Optional WarpGrep search pruning when requested and sidecar is configured & reachable.
        // Inputs are already secret-redacted above; any sidecar unavailability falls back gracefully.
        if req.warp_grep
            && let Some(cfg) = olem_edit::sidecar::SidecarConfig::from_env_or_repo(&root)
        {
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
                    let pruned_opt = tokio::task::spawn_blocking(move || {
                        olem_edit::sidecar::post_chat_completion(&cfg_c, &sys, &usr, 256).ok()
                    })
                    .await
                    .ok()
                    .flatten();
                    if let Some(reply) = pruned_opt
                        && let Some(kept) = parse_warpgrep_kept_indices(&reply, matches.len())
                    {
                        let old = std::mem::take(matches);
                        *matches = prune_matches_by_indices(old, &kept);
                        *total_matches = matches.len();
                        not_shown.clear();
                    }
                }
            }
        }

        documents.check_cancelled()?;
        self.annotate_match_scopes(&root, &mut resp.results, &documents)
            .await;
        documents.check_cancelled()?;

        // A1-b: Auto-expand decisive symbol hits (7..=60L definitions + ±2L callsites) for MCP
        // `olem_explore` calls (`economic_budget`) when the caller did not request explicit slices,
        // keeping programmatic `code_mode` SDK `results.length` deterministic.
        if req.economic_budget && !had_explicit_slices && !req.internal_peek {
            let decisive_specs = super::explore_hints::collect_decisive_match_slice_specs(&resp.results);
            if !decisive_specs.is_empty() {
                let base_bytes = crate::mcp::render_explore_mcp_text(&resp).len();
                let auto_cap = if total_cap <= olem_proto::DSH_TOTAL_INLINE_CAP_BYTES {
                    1_700usize
                } else {
                    2_400usize
                };
                let avail_auto = total_cap
                    .saturating_sub(base_bytes + 256)
                    .min(auto_cap);
                if avail_auto >= 300 {
                    let sid_owned = session_id.unwrap_or(DEFAULT_SESSION_ID).to_string();
                    let lock = self.session_read_lock_for(&sid_owned);
                    session_slice_guard = Some(lock.lock_owned().await);
                    documents.check_cancelled()?;
                    let root_for_slices = root.clone();
                    let eng_clone = self.clone();
                    let slice_documents = Arc::clone(&documents);
                    let slice_fb = Arc::clone(&fallback_budget);
                    if let Ok(Ok((raw_slices, mut slice_redacted, mut pending))) = self
                        .run_explore_blocking(&documents, move || {
                            eng_clone.read_slices_dedup_unlocked(
                                &root_for_slices,
                                &sid_owned,
                                &decisive_specs,
                                false,
                                avail_auto,
                                &slice_documents,
                                &slice_fb,
                            )
                        })
                        .await
                    {
                        let mut kept_slices: Vec<FileSliceResult> = Vec::new();
                        let mut used = 0usize;
                        for s in raw_slices {
                            if s.content.starts_with("[Error]")
                                || s.content.starts_with("[Redirect]")
                            {
                                continue;
                            }
                            let slen = crate::mcp::slice_section_len(&s) + 2;
                            if used + slen <= avail_auto {
                                used += slen;
                                kept_slices.push(s);
                            } else {
                                if let Ok(canon) = documents.canonicalize(Path::new(&s.path)) {
                                    pending.loaded_spans.retain(|((cp, _), sl, el)| {
                                        !(cp == &canon && *sl == s.start_line && *el == s.end_line)
                                    });
                                }
                            }
                        }
                        if !kept_slices.is_empty() {
                            resp.results.push(ExploreResultItem::Slices {
                                slices: kept_slices,
                            });
                            resp.redacted_paths.append(&mut slice_redacted);
                            resp.redacted_paths.sort();
                            resp.redacted_paths.dedup();
                            pending_dedup = Some(pending);
                        }
                    }
                }
            }
        }

        self.annotate_slice_scopes(&root, &mut resp.results, &documents, req.economic_budget)
            .await;
        documents.check_cancelled()?;

        let is_pure_spill = !req.queries.is_empty()
            && req.read_slices.is_empty()
            && req.read_files.is_empty()
            && all_outline_paths.is_empty()
            && req
                .queries
                .iter()
                .all(|q| matches!(q, ExploreQuery::Spill { .. }));

        let mut budget_report = None;
        if !is_pure_spill {
            budget_report = self
                .apply_explore_budget(
                    &root,
                    &mut resp,
                    &mut pending_dedup,
                    total_cap,
                    req.economic_budget,
                    &documents,
                )
                .await?;
        }

        documents.check_cancelled()?;
        let mut telemetry_saved_read_bytes: u64 = 0;
        if let Some(pending) = pending_dedup {
            telemetry_saved_read_bytes = pending.saved_bytes_added as u64;
            self.commit_slice_dedup(pending);
        }
        drop(session_slice_guard);

        let (telemetry_raw_bytes, telemetry_folded_bytes) = budget_report
            .as_ref()
            .map_or((0, 0), |r| (r.raw_bytes, r.folded_bytes));
        if telemetry_saved_read_bytes > 0
            || budget_report.is_some()
            || !resp.redacted_paths.is_empty()
        {
            let wt_repo = discover_repo(&root);
            self.store.record_telemetry_nowait(
                &wt_repo.worktree_id,
                "olem_explore",
                telemetry_saved_read_bytes,
                telemetry_raw_bytes,
                telemetry_folded_bytes,
                resp.redacted_paths.len() as u64,
                if budget_report.is_some() {
                    "budget_trim"
                } else {
                    "dedup_or_redact"
                },
            );
        }

        Ok(resp)
    }

    pub(super) async fn resolve_cached_outlines(
        &self,
        _root: &Path,
        rel_paths: &[String],
        documents: &Arc<ExploreDocuments>,
    ) -> Result<(Vec<FileOutline>, Vec<String>)> {
        let paths = rel_paths.to_vec();
        let docs = Arc::clone(documents);
        let (staged, redacted) = self
            .run_explore_blocking(documents, move || {
                let mut staged = Vec::new();
                let mut redacted = Vec::new();
                for rel in paths {
                    docs.check_cancelled()?;
                    let Ok(canon) = docs.canonicalize(Path::new(&rel)) else {
                        continue;
                    };
                    if !canon.starts_with(&docs.root) {
                        continue;
                    }
                    if is_sensitive_path(&canon) {
                        redacted.push(rel);
                        continue;
                    }
                    if let Ok(doc) = docs.get_canonical(&canon) {
                        let grammar = GrammarId::from_path(&canon);
                        staged.push((rel, doc, grammar));
                    }
                }
                Ok::<_, anyhow::Error>((staged, redacted))
            })
            .await??;
        let keys = staged
            .iter()
            .filter(|(_, doc, _)| doc.outline.get().is_none())
            .map(|(_, doc, grammar)| (doc.hash.clone(), grammar.as_str().to_string()))
            .collect();
        let cached_map = self.store.ast_get_batch(keys).await?;
        let docs = Arc::clone(documents);
        let (outlines, to_store) = self
            .run_explore_blocking(documents, move || {
                let mut outlines = Vec::with_capacity(staged.len());
                let mut to_store = Vec::new();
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
        let mut missed_syms: Vec<String> = Vec::new();
        let mut missed_sym_set: HashSet<String> = HashSet::new();

        // Step 1A: Perform ALL filesystem reads, blake3 hashing, and cached-AST symbol resolution
        // OUTSIDE `read_dedup` lock. Cancel immediately via `?` so `SessionReadState` stays untouched.
        for req in requests {
            documents.check_cancelled()?;
            let Ok(canon_file) = documents.canonicalize(Path::new(&req.path)) else {
                pre_staged.push(PreStaged::Ready(StagedSlice::Immediate(FileSliceResult {
                    rev: None,
                    scope: None,
                    path: req.path.clone(),
                    start_line: 0,
                    end_line: 0,
                    total_lines: 0,
                    cache_hit: false,
                    saved_bytes: 0,
                    content: format!("[Error] File '{}' not found", req.path),
                })));
                continue;
            };
            if !canon_file.starts_with(canon_root) {
                pre_staged.push(PreStaged::Ready(StagedSlice::Immediate(FileSliceResult {
                    rev: None,
                    scope: None,
                    path: req.path.clone(),
                    start_line: 0,
                    end_line: 0,
                    total_lines: 0,
                    cache_hit: false,
                    saved_bytes: 0,
                    content: format!("[Error] Path '{}' escapes workspace root", req.path),
                })));
                continue;
            }
            if is_sensitive_path(&canon_file) {
                pre_staged.push(PreStaged::Ready(StagedSlice::Redacted(req.path.clone())));
                continue;
            }
            let document = match documents.get_canonical(&canon_file) {
                Ok(document) => document,
                Err(error) => {
                    documents.check_cancelled()?;
                    pre_staged.push(PreStaged::Ready(StagedSlice::Immediate(FileSliceResult {
                        rev: None,
                        scope: None,
                        path: req.path.clone(),
                        start_line: 0,
                        end_line: 0,
                        total_lines: 0,
                        cache_hit: false,
                        saved_bytes: 0,
                        content: format!("[Error] {}: {error}", req.path),
                    })));
                    continue;
                }
            };
            let hash = document.hash.clone();
            let total_lines = document.line_count();
            if total_lines == 0 {
                pre_staged.push(PreStaged::Ready(StagedSlice::Immediate(FileSliceResult {
                    rev: None,
                    scope: None,
                    path: req.path.clone(),
                    start_line: 0,
                    end_line: 0,
                    total_lines: 0,
                    cache_hit: false,
                    saved_bytes: 0,
                    content: String::new(),
                })));
                continue;
            }
            let is_unranged_whole_file =
                req.symbol.is_none() && req.start_line.is_none() && req.end_line.is_none();
            let (start_l, end_l) = if let Some(ref sym) = req.symbol {
                let grammar = GrammarId::from_path(&canon_file);
                if sym == "imports" || sym == "__imports__" {
                    if let Some(span) = document.find_import_block_span(grammar) {
                        (
                            span.start_line.clamp(1, total_lines),
                            span.end_line.clamp(1, total_lines),
                        )
                    } else {
                        (1, total_lines.min(15))
                    }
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
                    let span = &spans[0];
                    let (_, adj_start) = document.leading_attributed_start_byte(span.start_byte);
                    let sl = adj_start.clamp(1, total_lines);
                    let el = span.end_line.clamp(sl, total_lines);
                    (sl, el)
                }
            } else {
                let sl = req.start_line.unwrap_or(1).clamp(1, total_lines);
                let el = req.end_line.unwrap_or(total_lines).clamp(sl, total_lines);
                (sl, el)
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

        // Step 1B: Batch all distinct missed `#Symbol` lookups into ONE scan (memoized by `sym`).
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

        // Step 1C: Resolve symbol misses & inline unique redirects in exact original request order.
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
                    let elsewhere: Vec<(PathBuf, String, usize, usize)> = defs_by_sym
                        .get(&sym)
                        .map(|defs| {
                            defs.iter()
                                .filter(|(c, _, _, _)| c != &canon_file)
                                .take(REDIRECT_MAX_DEFS)
                                .cloned()
                                .collect()
                        })
                        .unwrap_or_default();
                    let mut redirected_slice: Option<StagedSlice> = None;
                    let content = match elsewhere.as_slice() {
                        [(found_canon, found_rel, s, e)] => {
                            let notice = format!(
                                "[Redirect] Symbol '{sym}' is not in '{}'; defined at {found_rel}:L{s}-L{e} (shown below)",
                                req.path
                            );
                            if let Ok(target_doc) = documents.get_canonical(found_canon) {
                                let target_lines = target_doc.line_count();
                                if target_lines > 0 {
                                    redirected_slice = Some(StagedSlice::Loaded {
                                        req_path: found_rel.clone(),
                                        fresh: req.fresh,
                                        is_unranged_whole_file: false,
                                        canon_file: found_canon.clone(),
                                        hash: target_doc.hash.clone(),
                                        document: target_doc,
                                        total_lines: target_lines,
                                        start_l: (*s).clamp(1, target_lines),
                                        end_l: (*e).clamp((*s).clamp(1, target_lines), target_lines),
                                    });
                                }
                            }
                            notice
                        }
                        [] => {
                            let outline = document.outline(&req.path, grammar);
                            let avail: Vec<String> = outline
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
                    staged.push(StagedSlice::Immediate(FileSliceResult {
                        rev: None,
                        scope: None,
                        path: req.path,
                        start_line: 0,
                        end_line: 0,
                        total_lines,
                        cache_hit: false,
                        saved_bytes: 0,
                        content,
                    }));
                    if let Some(redir) = redirected_slice {
                        staged.push(redir);
                    }
                }
            }
        }

        documents.check_cancelled()?;

        // Step 2: Acquire ONLY this session's shard lock (never blocking other sessions globally!)
        // and plan overlap dedup against working span copies so cancelling in Step 3 / budget leaves
        // `SessionReadState` completely unmodified until `commit_slice_dedup`.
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

        let mut decisions = Vec::with_capacity(staged.len());
        let mut redacted_paths = Vec::new();
        let mut loaded_spans = Vec::new();
        let mut saved_bytes_added = 0usize;
        let existing_shard = self.session_shard_get(session_key);
        let (cur_call, observed_clear_epoch, working_entries) = {
            let mut working_entries: HashMap<(PathBuf, String), Vec<ReadSpanRecord>> =
                HashMap::new();
            let (cur_call, observed_clear_epoch) = if let Some(ref shard) = existing_shard {
                let sess = shard.state.lock();
                let cur_call = sess.call_seq + 1;
                let min_valid_call = cur_call.saturating_sub(DEDUP_SLIDING_WINDOW_CALLS);
                for item in &staged {
                    if let StagedSlice::Loaded {
                        canon_file, hash, ..
                    } = item
                    {
                        let key = (canon_file.clone(), hash.clone());
                        if !working_entries.contains_key(&key)
                            && let Some(spans) = sess.entries.get(&key)
                        {
                            let active: Vec<ReadSpanRecord> = spans
                                .iter()
                                .filter(|s| s.loaded_at_call >= min_valid_call)
                                .cloned()
                                .collect();
                            if !active.is_empty() {
                                working_entries.insert(key, active);
                            }
                        }
                    }
                }

                let mut intra_batch_spans: HashMap<(PathBuf, String), Vec<(usize, usize)>> =
                    HashMap::new();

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
                            let mut served_hit = false;
                            if !fresh
                                && let Some(b_spans) = intra_batch_spans.get(&key)
                                && b_spans.iter().any(|&(bs, be)| bs <= start_l && be >= end_l)
                            {
                                let raw_slice_bytes = document.raw_bytes(start_l, end_l);
                                let notice = format!(
                                    "[Cache Hit] Covered earlier in this batch (call #{cur_call}, blake3 match); reuse loaded lines above."
                                );
                                let saved = raw_slice_bytes.saturating_sub(notice.len());
                                saved_bytes_added += saved;
                                decisions.push(SliceDecision::Emit(FileSliceResult {
                                    rev: Some(rev.clone()),
                                    scope: None,
                                    path: req_path.clone(),
                                    start_line: start_l,
                                    end_line: end_l,
                                    total_lines,
                                    cache_hit: true,
                                    saved_bytes: saved,
                                    content: notice,
                                }));
                                served_hit = true;
                            }
                            let segments = if served_hit || fresh {
                                None
                            } else {
                                working_entries.get_mut(&key).and_then(|spans| {
                                    plan_overlap_dedup(spans, start_l, end_l, cur_call, peek)
                                })
                            };
                            match segments {
                                Some(segments) => {
                                    for seg in segments {
                                        match seg {
                                            DedupSegment::Hit {
                                                start,
                                                end,
                                                loaded_at_call,
                                            } => {
                                                let raw_slice_bytes =
                                                    document.raw_bytes(start, end);
                                                let notice = if start == start_l && end == end_l {
                                                    format!(
                                                        "[Cache Hit] Verified identical on disk to call #{loaded_at_call} (blake3 match); reuse loaded context, or pass '?fresh' to reload raw lines."
                                                    )
                                                } else {
                                                    format!(
                                                        "[Cache Hit] L{start}-L{end} unchanged since call #{loaded_at_call} (blake3 match) — already in context; '?fresh' reloads."
                                                    )
                                                };
                                                let saved =
                                                    raw_slice_bytes.saturating_sub(notice.len());
                                                saved_bytes_added += saved;
                                                decisions.push(SliceDecision::Emit(
                                                    FileSliceResult {
                                                        rev: Some(rev.clone()),
                                                        scope: None,
                                                        path: req_path.clone(),
                                                        start_line: start,
                                                        end_line: end,
                                                        total_lines,
                                                        cache_hit: true,
                                                        saved_bytes: saved,
                                                        content: notice,
                                                    },
                                                ));
                                            }
                                            DedupSegment::Raw { start, end } => {
                                                intra_batch_spans
                                                    .entry(key.clone())
                                                    .or_default()
                                                    .push((start, end));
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
                                }
                                None if !served_hit => {
                                    intra_batch_spans
                                        .entry(key.clone())
                                        .or_default()
                                        .push((start_l, end_l));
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
                                None => {}
                            }
                        }
                    }
                }
                (cur_call, sess.clear_epoch)
            } else {
                let cur_call = 1u64;
                let mut intra_batch_spans: HashMap<(PathBuf, String), Vec<(usize, usize)>> =
                    HashMap::new();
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
                            if !fresh
                                && let Some(b_spans) = intra_batch_spans.get(&key)
                                && b_spans.iter().any(|&(bs, be)| bs <= start_l && be >= end_l)
                            {
                                let raw_slice_bytes = document.raw_bytes(start_l, end_l);
                                let notice = format!(
                                    "[Cache Hit] Covered earlier in this batch (call #{cur_call}, blake3 match); reuse loaded lines above."
                                );
                                let saved = raw_slice_bytes.saturating_sub(notice.len());
                                saved_bytes_added += saved;
                                decisions.push(SliceDecision::Emit(FileSliceResult {
                                    rev: None,
                                    scope: None,
                                    path: req_path,
                                    start_line: start_l,
                                    end_line: end_l,
                                    total_lines,
                                    cache_hit: true,
                                    saved_bytes: saved,
                                    content: notice,
                                }));
                                continue;
                            }
                            let rev: String = key.1.chars().take(6).collect();
                            intra_batch_spans
                                .entry(key.clone())
                                .or_default()
                                .push((start_l, end_l));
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
                (cur_call, 0)
            };
            (cur_call, observed_clear_epoch, working_entries)
        };

        // Step 3: Perform line-by-line regex secret redaction & formatting OUTSIDE `read_dedup` lock!
        // Short-circuit unranged whole-file reads that deterministically exceed the inline budget
        // so `apply_explore_budget` can convert them to outlines (or head-trim/defer) without paying
        // full-file formatting & regex redaction cost.
        let effective_cap = total_inline_cap.max(explore_budget::MIN_TOTAL_BUDGET_BYTES);
        let mut out = Vec::with_capacity(decisions.len());
        let mut whole_file_shortcuts: HashMap<usize, WholeFileShortcut> = HashMap::new();
        let mut unranged_whole_file_indices: std::collections::HashSet<usize> =
            std::collections::HashSet::new();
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
                        let estimated_content_bytes =
                            estimate_whole_file_formatted_bytes(&document);
                        let estimated_section_len =
                            crate::mcp::slice_section_len(&placeholder) + 1 + estimated_content_bytes;
                        if estimated_section_len > effective_cap {
                            whole_file_shortcuts.insert(
                                out.len(),
                                WholeFileShortcut {
                                    document,
                                    estimated_content_bytes,
                                },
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

        let pending = PendingSliceCommit {
            session_key: session_key.to_string(),
            canon_root: canon_root.clone(),
            call_seq: cur_call,
            observed_clear_epoch,
            saved_bytes_added,
            updated_entries: working_entries,
            loaded_spans,
            whole_file_shortcuts,
            unranged_whole_file_indices,
        };
        Ok((out, redacted_paths, pending))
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
            self.total_dedup_saved_bytes
                .fetch_add(pending.saved_bytes_added, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[tokio::test]
    async fn cancelled_explore_leaves_session_read_state_invariant() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::write(
            root.join("demo.rs"),
            "pub fn alpha() -> i32 {\n    42\n}\npub fn beta() -> i32 {\n    7\n}\n",
        )
        .unwrap();
        let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();

        let first = engine
            .explore_with_session(
                ExploreRequest {
                    worktree_root: Some(root.to_path_buf()),
                    read_files: vec!["demo.rs:1-3".into()],
                    ..Default::default()
                },
                Some("cancel-sess"),
            )
            .await
            .unwrap();
        assert!(matches!(first.results[0], ExploreResultItem::Slices { .. }));

        type SpanSnapshot = (usize, usize, u64, Option<(u64, usize, usize)>);
        let snapshot_state = || {
            let shard = engine.session_shard_get("cancel-sess").unwrap();
            let sess = shard.state.lock();
            let spans: Vec<SpanSnapshot> = sess
                .entries
                .values()
                .flatten()
                .map(|s| (s.start_line, s.end_line, s.loaded_at_call, s.last_hit))
                .collect();
            (sess.call_seq, spans, engine.total_dedup_saved_bytes())
        };
        let before = snapshot_state();
        assert_eq!(before.0, 1);

        // 1. Pre-cancelled request via explore_with_session_cancellable must fail without touching state.
        let cancelled = Arc::new(AtomicBool::new(true));
        let err = engine
            .explore_with_session_cancellable(
                ExploreRequest {
                    worktree_root: Some(root.to_path_buf()),
                    read_files: vec!["demo.rs:1-3".into(), "demo.rs:4-6".into()],
                    ..Default::default()
                },
                Some("cancel-sess"),
                Some(Arc::clone(&cancelled)),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("cancelled"), "{err}");
        assert_eq!(snapshot_state(), before);

        // 2. Direct call to `read_slices_dedup_unlocked` with cancellation set must abort before Step 2.
        let docs = ExploreDocuments::with_deadline(
            root,
            Some(Arc::clone(&cancelled)),
            None,
            DEFAULT_EXPLORE_DEADLINE,
        );
        let fb = ExploreFallbackBudget::default();
        let direct_err = engine
            .read_slices_dedup_unlocked(
                root,
                "cancel-sess",
                &[
                    parse_read_file_spec("demo.rs:1-3"),
                    parse_read_file_spec("demo.rs:4-6"),
                ],
                false,
                DEFAULT_TOTAL_INLINE_CAP_BYTES,
                &docs,
                &fb,
            )
            .err()
            .expect("cancelled read_slices_dedup_unlocked must return Err");
        assert!(direct_err.to_string().contains("cancelled"), "{direct_err}");
        assert_eq!(snapshot_state(), before);

        // 3. Follow-up normal read of `demo.rs:1-3` must still get a cache hit (proving `call_seq`
        //    and `last_hit` were not corrupted by the cancelled requests).
        let follow = engine
            .explore_with_session(
                ExploreRequest {
                    worktree_root: Some(root.to_path_buf()),
                    read_files: vec!["demo.rs:1-3".into()],
                    ..Default::default()
                },
                Some("cancel-sess"),
            )
            .await
            .unwrap();
        let ExploreResultItem::Slices { slices } = &follow.results[0] else {
            panic!("expected Slices");
        };
        assert!(slices[0].cache_hit);
        assert_eq!(snapshot_state().0, 2);
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn shared_ast_parses_once_across_multi_symbol_import_and_miss_slices() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::write(
            root.join("multi.rs"),
            "use std::fs;\nuse std::path::Path;\n\n/// Alpha doc\n#[inline]\npub fn alpha() -> i32 {\n    1\n}\n\npub fn beta() -> i32 {\n    2\n}\n\npub struct Gamma {\n    pub x: i32,\n}\n",
        )
        .unwrap();
        let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();
        let docs = ExploreDocuments::with_deadline(root, None, None, DEFAULT_EXPLORE_DEADLINE);
        let fb = ExploreFallbackBudget::new(0, Duration::from_secs(1));

        let reqs = vec![
            parse_read_file_spec("multi.rs#imports"),
            parse_read_file_spec("multi.rs#alpha"),
            parse_read_file_spec("multi.rs#beta"),
            parse_read_file_spec("multi.rs#Gamma"),
            parse_read_file_spec("multi.rs#missing_symbol"),
        ];
        let (slices, redacted, _pending) = engine
            .read_slices_dedup_unlocked(
                root,
                "ast-sess",
                &reqs,
                false,
                DEFAULT_TOTAL_INLINE_CAP_BYTES,
                &docs,
                &fb,
            )
            .unwrap();
        assert!(redacted.is_empty());
        assert_eq!(slices.len(), 5);
        assert!(slices[0].content.contains("use std::fs;"));
        assert!(slices[1].content.contains("/// Alpha doc"));
        assert!(slices[2].content.contains("pub fn beta"));
        assert!(slices[3].content.contains("pub struct Gamma"));
        assert!(
            slices[4].content.contains("Available symbols:")
                && slices[4].content.contains("alpha")
                && slices[4].content.contains("Gamma"),
            "{}",
            slices[4].content
        );

        let doc = docs.get(Path::new("multi.rs")).unwrap();
        assert_eq!(
            doc.tree_parse_count(),
            1,
            "Tree-sitter should parse the file only once across imports, 3 symbols, and outline fallback"
        );
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn batched_symbol_misses_share_one_fallback_scan_and_respect_budget() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/a.rs"), "pub fn local_only() {}\n").unwrap();
        fs::write(root.join("src/b.rs"), "pub fn target_one() -> i32 { 1 }\n").unwrap();
        fs::write(root.join("src/c.rs"), "pub fn target_two() -> i32 { 2 }\n").unwrap();

        let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();

        // A single fallback scan budget of 1 must suffice for BOTH distinct missed symbols.
        let one_scan = Arc::new(ExploreFallbackBudget::new(1, Duration::from_secs(4)));
        let resp = engine
            .explore_with_session_cancellable_with_deadline(
                ExploreRequest {
                    worktree_root: Some(root.to_path_buf()),
                    read_files: vec![
                        "src/a.rs#target_one".into(),
                        "src/a.rs#target_two".into(),
                    ],
                    ..Default::default()
                },
                Some("batch-miss"),
                None,
                DEFAULT_EXPLORE_DEADLINE,
                one_scan,
            )
            .await
            .unwrap();
        let ExploreResultItem::Slices { slices } = &resp.results[0] else {
            panic!("expected Slices");
        };
        assert!(
            slices
                .iter()
                .any(|s| s.content.contains("[Redirect] Symbol 'target_one'")
                    && s.content.contains("src/b.rs"))
        );
        assert!(
            slices
                .iter()
                .any(|s| s.content.contains("[Redirect] Symbol 'target_two'")
                    && s.content.contains("src/c.rs"))
        );

        // With 0 remaining fallback scans, symbol misses degrade to local Available symbols error.
        let zero_scans = Arc::new(ExploreFallbackBudget::new(0, Duration::from_secs(4)));
        let no_fb = engine
            .explore_with_session_cancellable_with_deadline(
                ExploreRequest {
                    worktree_root: Some(root.to_path_buf()),
                    read_files: vec!["src/a.rs#target_one".into()],
                    ..Default::default()
                },
                Some("batch-miss-zero"),
                None,
                DEFAULT_EXPLORE_DEADLINE,
                zero_scans,
            )
            .await
            .unwrap();
        let ExploreResultItem::Slices { slices } = &no_fb.results[0] else {
            panic!("expected Slices");
        };
        assert!(
            slices[0].content.contains("Available symbols:")
                && slices[0].content.contains("local_only"),
            "{}",
            slices[0].content
        );
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn explore_deadline_aborts_expired_request_and_budget_excludes_deferred_saved_bytes() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let mut big = String::new();
        for i in 1..=200 {
            big.push_str(&format!(
                "pub fn f_{i:03}() -> &'static str {{ \"{}\" }}\n",
                "x".repeat(60)
            ));
        }
        fs::write(root.join("big.rs"), &big).unwrap();
        let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();

        // 1. Expired deadline aborts immediately.
        let err = engine
            .explore_with_session_cancellable_with_deadline(
                ExploreRequest {
                    worktree_root: Some(root.to_path_buf()),
                    read_files: vec!["big.rs:1-10".into()],
                    ..Default::default()
                },
                Some("deadline-sess"),
                None,
                Duration::ZERO,
                Arc::new(ExploreFallbackBudget::default()),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("timed out"), "{err}");
        assert!(engine.session_shard_get("deadline-sess").is_none());

        // 2. When a raw slice and its intra-batch cache hit are both deferred under a tight budget,
        //    `total_dedup_saved_bytes` must NOT credit the undelivered intra-batch hit.
        let resp = engine
            .explore_with_session(
                ExploreRequest {
                    worktree_root: Some(root.to_path_buf()),
                    read_files: vec![
                        "big.rs:1-100".into(),
                        "big.rs:101-200".into(),
                        "big.rs:101-200".into(),
                    ],
                    max_inline_bytes: Some(2048),
                    ..Default::default()
                },
                Some("saved-bytes-sess"),
            )
            .await
            .unwrap();
        assert!(
            resp.results
                .iter()
                .any(|i| matches!(i, ExploreResultItem::Note { text } if text.contains("deferred (budget)"))),
            "{:?}",
            resp.results
        );
        assert_eq!(
            engine.total_dedup_saved_bytes(),
            0,
            "deferred intra-batch cache hits must not be credited to total_dedup_saved_bytes"
        );
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn explicit_full_line_range_trims_head_instead_of_converting_to_outline() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let mut big = String::new();
        for i in 1..=300 {
            big.push_str(&format!(
                "pub fn case_{i:03}() -> usize {{ let v = {i}; v + 1 }}\n"
            ));
        }
        fs::write(root.join("suite.rs"), &big).unwrap();
        let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();

        // 1. Unranged whole-file read exceeding budget still converts to Outline.
        let unranged = engine
            .explore_with_session(
                ExploreRequest {
                    worktree_root: Some(root.to_path_buf()),
                    read_files: vec!["suite.rs".into()],
                    max_inline_bytes: Some(2500),
                    ..Default::default()
                },
                Some("explicit-range-sess"),
            )
            .await
            .unwrap();
        assert!(
            unranged
                .results
                .iter()
                .any(|i| matches!(i, ExploreResultItem::Outlines { outlines } if !outlines.is_empty())),
            "unranged oversized file should convert to outline: {:?}",
            unranged.results
        );

        // 2. Explicit `suite.rs:1-300` must NOT re-convert to Outline; it must return head-trimmed raw lines!
        let ranged = engine
            .explore_with_session(
                ExploreRequest {
                    worktree_root: Some(root.to_path_buf()),
                    read_files: vec!["suite.rs:1-300".into()],
                    max_inline_bytes: Some(2500),
                    ..Default::default()
                },
                Some("explicit-range-sess"),
            )
            .await
            .unwrap();
        let rendered = crate::mcp::render_explore_mcp_text(&ranged);
        assert!(
            rendered.len() <= 2500,
            "explicit full-span range must still fit within budget: {} B\n{rendered}",
            rendered.len()
        );
        assert!(
            !ranged
                .results
                .iter()
                .any(|i| matches!(i, ExploreResultItem::Outlines { .. })),
            "explicit `suite.rs:1-300` must not downgrade to outline: {rendered}"
        );
        assert!(
            rendered.contains("=== Slice suite.rs:L1-L") && rendered.contains("1|pub fn case_001()"),
            "expected head-trimmed raw slice lines: {rendered}"
        );
        assert!(
            rendered.contains("continue with read_files=[\"suite.rs:"),
            "expected copy-ready continuation range: {rendered}"
        );
        engine.shutdown().await;
    }
}
