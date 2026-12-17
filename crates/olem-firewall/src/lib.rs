use anyhow::Result;
use olem_proto::{FIREWALL_SPILL_THRESHOLD_BYTES, FIREWALL_SUMMARY_TARGET_BYTES};
use olem_store::StoreHandle;
use regex::Regex;
use std::borrow::Cow;
use std::fmt::Write as _;
use std::sync::OnceLock;

mod context;
mod redact;
pub use context::ContextRedactor;
pub use redact::{
    redact_line_in_context, redact_line_texts, redact_secrets, redact_secrets_cow,
    redact_secrets_keep_lines, redact_secrets_keep_lines_cow,
};

pub const REDACTED_MARKER: &str = "<REDACTED_SECRET>";
pub const MAX_SINGLE_LINE_CHARS: usize = 360;

/// Clips any single line exceeding `max_chars` (default 360 chars) on UTF-8 char boundaries,
/// preserving both the leading prefix and trailing context so minified JS/JSON blobs never
/// consume disproportionate model context.
pub fn clip_long_line(line: &str, max_chars: usize) -> String {
    clip_line(line, max_chars).into_owned()
}

fn clip_line(line: &str, max_chars: usize) -> Cow<'_, str> {
    if line.len() <= max_chars || max_chars < 64 {
        return Cow::Borrowed(line);
    }
    let char_count = line.chars().count();
    if char_count <= max_chars {
        return Cow::Borrowed(line);
    }
    let head_chars = (max_chars * 55) / 100;
    let tail_chars = max_chars.saturating_sub(head_chars).saturating_sub(28);
    let clipped = char_count.saturating_sub(head_chars + tail_chars);
    let head: String = line.chars().take(head_chars).collect();
    let tail: String = line
        .chars()
        .skip(char_count.saturating_sub(tail_chars))
        .collect();
    Cow::Owned(format!("{head} ...[clipped {clipped} chars]... {tail}"))
}

/// Applies `clip_long_line` across every line of a multi-line payload.
pub fn clip_long_lines(input: &str, max_chars: usize) -> String {
    clip_long_lines_cow(input, max_chars).into_owned()
}

fn clip_long_lines_cow(input: &str, max_chars: usize) -> Cow<'_, str> {
    let mut changed = false;
    for l in input.lines() {
        if l.len() > max_chars && l.chars().count() > max_chars {
            changed = true;
            break;
        }
    }
    if !changed {
        return Cow::Borrowed(input);
    }
    let mut out = String::with_capacity(input.len());
    for (idx, l) in input.lines().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(&clip_line(l, max_chars));
    }
    Cow::Owned(out)
}

#[derive(Debug, Clone)]
pub struct FoldedLog {
    pub text: String,
    pub raw_bytes: usize,
    pub folded_bytes: usize,
    pub folded_noise_lines: usize,
    pub folded_pass_lines: usize,
    pub redaction_count: usize,
}

#[derive(Debug, Clone)]
pub struct ProcessedOutput {
    pub text: String,
    pub raw_bytes: usize,
    pub folded_bytes: usize,
    pub redaction_count: usize,
    pub spill_id: Option<String>,
    pub total_chunks: Option<usize>,
}

pub use olem_proto::is_sensitive_path;

struct AnsiPatterns {
    ansi: Regex,
}

fn patterns() -> &'static AnsiPatterns {
    static PATS: OnceLock<AnsiPatterns> = OnceLock::new();
    PATS.get_or_init(|| AnsiPatterns {
        ansi: Regex::new(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)").unwrap(),
    })
}

fn has_bare_carriage_return(s: &str) -> bool {
    let bytes = s.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'\r' && bytes.get(i + 1) != Some(&b'\n') {
            return true;
        }
    }
    false
}

/// Removes ANSI control sequences and collapses bare carriage-return progress updates before
/// callers perform secret detection. This keeps escape sequences from splitting credential
/// prefixes or breaking word-boundary checks.
pub fn normalize_ansi_and_cr(raw_input: &str) -> Cow<'_, str> {
    let no_ansi = if raw_input.as_bytes().contains(&0x1b) {
        patterns().ansi.replace_all(raw_input, "")
    } else {
        Cow::Borrowed(raw_input)
    };
    if !has_bare_carriage_return(&no_ansi) {
        return no_ansi;
    }
    let mut out = String::with_capacity(no_ansi.len());
    let trailing_nl = no_ansi.ends_with('\n');
    let body = no_ansi.strip_suffix('\n').unwrap_or(&no_ansi);
    for (idx, raw_line) in body.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let without_trailing_cr = raw_line.trim_end_matches('\r');
        let final_seg = without_trailing_cr
            .rsplit('\r')
            .next()
            .unwrap_or(without_trailing_cr);
        out.push_str(final_seg);
    }
    if trailing_nl {
        out.push('\n');
    }
    Cow::Owned(out)
}

/// Strips ANSI control sequences and collapses `\r` progress-bar overwrites BEFORE secret
/// redaction (preventing escape/CR sequences from splitting credentials), then folds repetitive
/// build/passing-test chatter while recording raw vs folded byte counts.
pub fn redact_and_fold_log(raw_input: &str) -> FoldedLog {
    let raw_bytes = raw_input.len();
    let precleaned = normalize_ansi_and_cr(raw_input);
    let (cleaned, redaction_count) = redact_secrets_cow(&precleaned);

    let mut out_lines = LogLines::default();
    let mut folded_noise_lines = 0usize;
    let mut folded_pass_lines = 0usize;
    let mut pending_noise = 0usize;
    let mut pending_pass = 0usize;
    let mut last_line: Option<Cow<'_, str>> = None;
    let mut duplicate_count = 0usize;

    let flush_pending = |out: &mut LogLines,
                         pending_noise: &mut usize,
                         pending_pass: &mut usize,
                         folded_noise_lines: &mut usize,
                         folded_pass_lines: &mut usize| {
        if *pending_noise > 0 {
            if *pending_noise >= 3 {
                out.push(format!("[folded {} build/progress lines]", *pending_noise));
                *folded_noise_lines += *pending_noise;
            }
            *pending_noise = 0;
        }
        if *pending_pass > 0 {
            out.push(format!("[folded {} passing test lines]", *pending_pass));
            *folded_pass_lines += *pending_pass;
            *pending_pass = 0;
        }
    };

    for raw_line in cleaned.lines() {
        let line = raw_line.trim_end();
        let trimmed = line.trim();

        if is_build_noise_line(trimmed) {
            if pending_pass > 0 {
                flush_pending(
                    &mut out_lines,
                    &mut pending_noise,
                    &mut pending_pass,
                    &mut folded_noise_lines,
                    &mut folded_pass_lines,
                );
            }
            pending_noise += 1;
            continue;
        }

        if is_passing_test_line(trimmed) {
            if pending_noise > 0 {
                flush_pending(
                    &mut out_lines,
                    &mut pending_noise,
                    &mut pending_pass,
                    &mut folded_noise_lines,
                    &mut folded_pass_lines,
                );
            }
            pending_pass += 1;
            continue;
        }

        flush_pending(
            &mut out_lines,
            &mut pending_noise,
            &mut pending_pass,
            &mut folded_noise_lines,
            &mut folded_pass_lines,
        );

        let clipped_line = clip_line(line, MAX_SINGLE_LINE_CHARS);

        // Collapse consecutive identical stack frames or repetitive noise lines
        if let Some(prev) = &last_line {
            if prev == &clipped_line && !trimmed.is_empty() {
                duplicate_count += 1;
                continue;
            } else if duplicate_count > 0 {
                out_lines.push(format!("  [repeated {duplicate_count} more times]"));
                duplicate_count = 0;
            }
        }
        out_lines.push(&clipped_line);
        last_line = Some(clipped_line);
    }

    flush_pending(
        &mut out_lines,
        &mut pending_noise,
        &mut pending_pass,
        &mut folded_noise_lines,
        &mut folded_pass_lines,
    );
    if duplicate_count > 0 {
        out_lines.push(format!("  [repeated {duplicate_count} more times]"));
    }

    let text = out_lines.text;
    let folded_bytes = text.len();

    FoldedLog {
        text,
        raw_bytes,
        folded_bytes,
        folded_noise_lines,
        folded_pass_lines,
        redaction_count,
    }
}

#[derive(Default)]
struct LogLines {
    text: String,
    started: bool,
}

impl LogLines {
    fn push(&mut self, line: impl AsRef<str>) {
        if self.started {
            self.text.push('\n');
        }
        self.started = true;
        self.text.push_str(line.as_ref());
    }
}

fn contains_ascii_ignore_case(haystack: &str, needle_lower: &[u8]) -> bool {
    let h = haystack.as_bytes();
    if needle_lower.is_empty() {
        return true;
    }
    if h.len() < needle_lower.len() {
        return false;
    }
    let first = needle_lower[0];
    let limit = h.len() - needle_lower.len();
    for i in 0..=limit {
        if h[i].to_ascii_lowercase() == first
            && h[i + 1..i + needle_lower.len()]
                .iter()
                .zip(&needle_lower[1..])
                .all(|(a, b)| a.to_ascii_lowercase() == *b)
        {
            return true;
        }
    }
    false
}

fn starts_with_ascii_ignore_case(haystack: &str, prefix_lower: &[u8]) -> bool {
    let h = haystack.as_bytes();
    h.len() >= prefix_lower.len()
        && h[..prefix_lower.len()]
            .iter()
            .zip(prefix_lower)
            .all(|(a, b)| a.to_ascii_lowercase() == *b)
}

fn contains_diagnostic_signal(trimmed: &str) -> bool {
    let h = trimmed.as_bytes();
    let len = h.len();
    if len < 4 {
        return false;
    }
    for i in 0..=len - 4 {
        let rest = &h[i..];
        match rest[0].to_ascii_lowercase() {
            b'f' if rest.len() >= 4 && starts_with_ascii_ignore_case(&trimmed[i..], b"fail") => {
                return true;
            }
            b'w' if rest.len() >= 4 && starts_with_ascii_ignore_case(&trimmed[i..], b"warn") => {
                return true;
            }
            b'e' if rest.len() >= 5 && starts_with_ascii_ignore_case(&trimmed[i..], b"error") => {
                return true;
            }
            b'p' if rest.len() >= 5 && starts_with_ascii_ignore_case(&trimmed[i..], b"panic") => {
                return true;
            }
            b'a' if rest.len() >= 6 && starts_with_ascii_ignore_case(&trimmed[i..], b"assert") => {
                return true;
            }
            b't' if rest.len() >= 9
                && starts_with_ascii_ignore_case(&trimmed[i..], b"traceback") =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

fn is_build_noise_line(trimmed: &str) -> bool {
    let matches_prefix = trimmed.starts_with("Compiling ")
        || trimmed.starts_with("Downloading ")
        || trimmed.starts_with("Downloaded ")
        || trimmed.starts_with("Updating ")
        || trimmed.starts_with("Fresh ")
        || trimmed.starts_with("Checking ")
        || trimmed.starts_with("Blocking waiting for file lock")
        || trimmed.starts_with("Locking ")
        || trimmed.starts_with("transforming (")
        || trimmed.starts_with("rendering chunks")
        || trimmed.starts_with("computing gzip size")
        || trimmed.starts_with("platform ")
        || trimmed.starts_with("rootdir:")
        || trimmed.starts_with("plugins:")
        || (trimmed.starts_with("collected ") && trimmed.contains(" item"));
    matches_prefix && !contains_diagnostic_signal(trimmed)
}

fn is_passing_test_line(trimmed: &str) -> bool {
    let matches_pass = (trimmed.starts_with("test ") && trimmed.ends_with(" ... ok"))
        || trimmed.starts_with("PASS ")
        || trimmed.starts_with("✓ ")
        || trimmed.starts_with("√ ")
        || trimmed.starts_with("ok  \t")
        || trimmed.starts_with("--- PASS:");
    matches_pass && !contains_diagnostic_signal(trimmed)
}

fn is_error_marker_line(line: &str) -> bool {
    line.contains("error[")
        || starts_with_ascii_ignore_case(line, b"error:")
        || line.contains(" ... FAILED")
        || contains_ascii_ignore_case(line, b"panicked at")
        || contains_ascii_ignore_case(line, b"assertion `")
        || contains_ascii_ignore_case(line, b"assertionerror")
        || starts_with_ascii_ignore_case(line, b"failures:")
        || starts_with_ascii_ignore_case(line, b"fail ")
        || contains_ascii_ignore_case(line, b"traceback (most recent call last)")
}

/// Full firewall pipeline:
/// 1. Redact secrets first (guaranteeing neither return payload nor spill DB contains plaintext credentials).
/// 2. Apply RTK semantic folding and measure raw vs folded bytes.
/// 3. If folded output exceeds 8 KB, store in SQLite FTS5 (`olem-store`) and return a ~4 KB
///    RRF summary + `spill_id` that always preserves the first error location.
pub async fn process_output(
    store: Option<&StoreHandle>,
    source: &str,
    raw_output: &str,
    query_hint: Option<&str>,
) -> Result<ProcessedOutput> {
    let folded = redact_and_fold_log(raw_output);

    if folded.text.len() <= FIREWALL_SPILL_THRESHOLD_BYTES {
        return Ok(ProcessedOutput {
            text: folded.text,
            raw_bytes: folded.raw_bytes,
            folded_bytes: folded.folded_bytes,
            redaction_count: folded.redaction_count,
            spill_id: None,
            total_chunks: None,
        });
    }

    let (compact, _) = fold_similar_runs(&folded.text);
    let compact_fits = compact.len() <= FIREWALL_SPILL_THRESHOLD_BYTES;

    let Some(store) = store else {
        let folded_bytes = compact.len().min(folded.folded_bytes);
        let text = if compact_fits {
            compact
        } else {
            build_bounded_summary(&compact, None, None)
        };
        return Ok(ProcessedOutput {
            text,
            raw_bytes: folded.raw_bytes,
            folded_bytes,
            redaction_count: folded.redaction_count,
            spill_id: None,
            total_chunks: None,
        });
    };

    // Store ALREADY-REDACTED text into SQLite FTS5 without double-chunking.
    if compact_fits {
        let meta = store.spill_put(source, &folded.text).await?;
        return Ok(ProcessedOutput {
            folded_bytes: compact.len(),
            text: compact,
            raw_bytes: folded.raw_bytes,
            redaction_count: folded.redaction_count,
            spill_id: Some(meta.spill_id),
            total_chunks: Some(meta.total_chunks),
        });
    }

    // Chunk once and share across SQLite spill persistence and in-memory BM25 ranking.
    let chunks: std::sync::Arc<[String]> = olem_store::chunk_spill_text(&folded.text).into();
    let content_hash = olem_store::blake3_hex(folded.text.as_bytes());
    let meta = store
        .spill_put_prechunked(
            source,
            content_hash,
            folded.text.len(),
            std::sync::Arc::clone(&chunks),
        )
        .await?;

    // Retrieve top RRF chunks for the hint (or default error query)
    let rrf_query = query_hint
        .filter(|q| !q.trim().is_empty())
        .unwrap_or("error FAILED panicked assertion");
    let chunk_refs: Vec<&str> = chunks.iter().map(String::as_str).collect();
    let top: Vec<olem_proto::SpillChunkView> =
        olem_store::score_spill_chunks(&chunk_refs, rrf_query)
            .into_iter()
            .take(2)
            .map(|(idx, score)| olem_proto::SpillChunkView {
                chunk_index: idx,
                score,
                content: chunks[idx].clone(),
            })
            .collect();
    let rrf_page = Some(olem_proto::SpillPage {
        spill_id: meta.spill_id.clone(),
        total_chunks: meta.total_chunks,
        offset: 0,
        chunks: top,
    });

    let summary = build_bounded_summary(
        &compact,
        Some((&meta.spill_id, meta.total_chunks)),
        rrf_page.as_ref(),
    );

    Ok(ProcessedOutput {
        text: summary,
        raw_bytes: folded.raw_bytes,
        folded_bytes: folded.folded_bytes,
        redaction_count: folded.redaction_count,
        spill_id: Some(meta.spill_id),
        total_chunks: Some(meta.total_chunks),
    })
}

const MIN_SIMILAR_RUN_LINES: usize = 5;
const MIN_SIMILAR_KEY_LEN: usize = 16;

struct TemplatePatterns {
    hex_prefixed: Regex,
    hex_token: Regex,
    digits: Regex,
}

fn template_patterns() -> &'static TemplatePatterns {
    static PATS: OnceLock<TemplatePatterns> = OnceLock::new();
    PATS.get_or_init(|| TemplatePatterns {
        hex_prefixed: Regex::new(r"0x[0-9a-fA-F]+").unwrap(),
        hex_token: Regex::new(r"\b[0-9a-fA-F]{8,}\b").unwrap(),
        digits: Regex::new(r"[0-9]+").unwrap(),
    })
}

fn similarity_key(line: &str) -> Cow<'_, str> {
    if !line.bytes().any(|b| b.is_ascii_digit()) {
        return Cow::Borrowed(line);
    }
    let pats = template_patterns();
    let step1 = pats.hex_prefixed.replace_all(line, "0x#");
    let step2 = pats
        .hex_token
        .replace_all(&step1, |caps: &regex::Captures| {
            let tok = &caps[0];
            if tok.bytes().any(|b| b.is_ascii_digit()) {
                "#".to_string()
            } else {
                tok.to_string()
            }
        });
    match pats.digits.replace_all(&step2, "#") {
        Cow::Owned(s) => Cow::Owned(s),
        Cow::Borrowed(_) => match step2 {
            Cow::Owned(s) => Cow::Owned(s),
            Cow::Borrowed(_) => step1,
        },
    }
}

/// Folds runs of >= 5 consecutive near-identical lines (equal after numeric/hex templating)
/// into `first line`, `[folded N similar lines]`, `last line`. Error-marker lines never fold.
/// Returns the folded text and the number of lines removed.
pub fn fold_similar_runs(text: &str) -> (String, usize) {
    let mut lines = text
        .lines()
        .map(|line| {
            let key = if line.trim().is_empty() || is_error_marker_line(line) {
                None
            } else {
                let key = similarity_key(line);
                (key.len() >= MIN_SIMILAR_KEY_LEN).then_some(key)
            };
            (line, key)
        })
        .peekable();
    let mut out = LogLines::default();
    let mut folded_total = 0;
    while let Some((first, key)) = lines.next() {
        let mut short_run = [first; MIN_SIMILAR_RUN_LINES - 1];
        let mut last = first;
        let mut run = 1;
        if let Some(key) = key {
            while lines
                .peek()
                .is_some_and(|(_, next)| next.as_ref() == Some(&key))
            {
                last = lines.next().unwrap().0;
                if run < short_run.len() {
                    short_run[run] = last;
                }
                run += 1;
            }
        }
        if run >= MIN_SIMILAR_RUN_LINES {
            out.push(first);
            out.push(format!("[folded {} similar lines]", run - 2));
            out.push(last);
            folded_total += run - 2;
        } else {
            for line in &short_run[..run] {
                out.push(line);
            }
        }
    }
    (out.text, folded_total)
}

/// Failure anchor priority: 1 = panic/assertion/traceback/compiler error, 2 = error/FAILED line,
/// 3 = any other error marker.
fn failure_anchor_priority(line: &str) -> Option<u8> {
    if line.contains("panicked at")
        || line.contains("assertion `")
        || line.contains("AssertionError")
        || line.contains("Traceback (most recent call last)")
        || line.contains("error[E")
    {
        return Some(1);
    }
    let t = line.trim();
    if t.starts_with("error:")
        || t.starts_with("Error:")
        || line.contains(" ... FAILED")
        || t.starts_with("--- FAIL")
        || t.starts_with("FAIL ")
    {
        return Some(2);
    }
    is_error_marker_line(line).then_some(3)
}

struct FocusWindow {
    anchor: usize,
    prio: u8,
    before: usize,
    after: usize,
}

impl FocusWindow {
    fn range(&self, n: usize) -> (usize, usize) {
        (
            self.anchor.saturating_sub(self.before),
            (self.anchor + self.after + 1).min(n),
        )
    }
}

fn focus_ranges(n: usize, windows: &[FocusWindow]) -> Vec<(usize, usize)> {
    let mut ranges: Vec<(usize, usize)> = windows.iter().map(|w| w.range(n)).collect();
    ranges.push((0, 3.min(n)));
    ranges.push((n.saturating_sub(5), n));
    ranges.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (s, e) in ranges {
        match merged.last_mut() {
            Some(last) if s <= last.1 => last.1 = last.1.max(e),
            _ => merged.push((s, e)),
        }
    }
    merged
}

fn focus_size(prefix_bytes: &[usize], ranges: &[(usize, usize)]) -> usize {
    let mut size = 0;
    let mut cursor = 0;
    for &(s, e) in ranges {
        if s > cursor {
            size += format!("… [{} lines elided]", s - cursor).len() + 1;
        }
        size += prefix_bytes[e] - prefix_bytes[s];
        cursor = e;
    }
    size.saturating_sub(1)
}

/// Keeps the head, windows around the most significant failure anchors (panic/assertion first)
/// and the tail of a log so the actual failure survives size caps; elided gaps are marked.
pub fn focus_failure_windows(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_string();
    }
    let lines: Vec<&str> = text.lines().collect();
    let n = lines.len();
    let mut candidates: Vec<(u8, usize)> = lines
        .iter()
        .enumerate()
        .filter_map(|(i, l)| failure_anchor_priority(l).map(|p| (p, i)))
        .collect();
    candidates.sort_unstable();

    let mut windows: Vec<FocusWindow> = Vec::new();
    for (prio, idx) in candidates {
        if windows.len() >= 3 {
            break;
        }
        if windows.iter().any(|w| {
            let (s, e) = w.range(n);
            idx >= s && idx < e
        }) {
            continue;
        }
        let primary = windows.is_empty();
        windows.push(FocusWindow {
            anchor: idx,
            prio,
            before: if primary { 3 } else { 2 },
            after: if primary { 14 } else { 8 },
        });
    }

    let clipped: Vec<_> = lines
        .iter()
        .map(|line| clip_line(line, MAX_SINGLE_LINE_CHARS))
        .collect();
    let mut prefix_bytes = Vec::with_capacity(clipped.len() + 1);
    prefix_bytes.push(0);
    for line in &clipped {
        prefix_bytes.push(prefix_bytes.last().copied().unwrap() + line.len() + 1);
    }
    let mut ranges = focus_ranges(n, &windows);
    while focus_size(&prefix_bytes, &ranges) > max_bytes && windows.len() > 1 {
        let drop = (1..windows.len())
            .max_by_key(|&i| (windows[i].prio, i))
            .unwrap_or(windows.len() - 1);
        windows.remove(drop);
        ranges = focus_ranges(n, &windows);
    }
    while focus_size(&prefix_bytes, &ranges) > max_bytes
        && windows.first().is_some_and(|w| w.after > 0)
    {
        windows[0].after -= 1;
        ranges = focus_ranges(n, &windows);
    }
    let mut out = LogLines::default();
    let mut cursor = 0;
    for (s, e) in ranges {
        if s > cursor {
            out.push(format!("… [{} lines elided]", s - cursor));
        }
        for line in &clipped[s..e] {
            out.push(line);
        }
        cursor = e;
    }
    let end = truncate_utf8(&out.text, max_bytes).len();
    out.text.truncate(end);
    out.text
}

fn find_path_colon_skip_windows_drive(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let start = if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
    {
        2
    } else {
        0
    };
    s[start..].find(':').map(|off| start + off)
}

fn extract_file_groups(folded_text: &str) -> Vec<(String, Vec<&str>)> {
    let mut groups: Vec<(String, Vec<&str>)> = Vec::new();
    let mut index_by_path: std::collections::HashMap<&str, usize> =
        std::collections::HashMap::new();
    let mut cur_group: Option<usize> = None;

    for line in folded_text.lines() {
        if let Some(rest) = line.strip_prefix("=== Slice ") {
            let path = rest
                .split(":L")
                .next()
                .filter(|p| p.len() < rest.len())
                .unwrap_or_else(|| match find_path_colon_skip_windows_drive(rest) {
                    Some(idx) => &rest[..idx],
                    None => rest,
                })
                .trim();
            if !path.is_empty() {
                let idx = *index_by_path.entry(path).or_insert_with(|| {
                    let i = groups.len();
                    groups.push((path.to_string(), Vec::new()));
                    i
                });
                cur_group = Some(idx);
                continue;
            }
        } else if let Some(rest) = line.strip_prefix("=== Outline ") {
            let path = rest.split_whitespace().next().unwrap_or("").trim();
            if !path.is_empty() {
                let idx = *index_by_path.entry(path).or_insert_with(|| {
                    let i = groups.len();
                    groups.push((path.to_string(), Vec::new()));
                    i
                });
                cur_group = Some(idx);
                continue;
            }
        } else if line.starts_with("=== ") {
            cur_group = None;
            continue;
        } else if let Some(colon1) = find_path_colon_skip_windows_drive(line) {
            let prefix = &line[..colon1];
            let after = &line[colon1 + 1..];
            let has_line_num = after
                .split(':')
                .next()
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
            if has_line_num
                && (prefix.contains('/') || prefix.contains('\\') || prefix.contains('.'))
                && !prefix.contains(' ')
            {
                let idx = *index_by_path.entry(prefix).or_insert_with(|| {
                    let i = groups.len();
                    groups.push((prefix.to_string(), Vec::new()));
                    i
                });
                groups[idx].1.push(line);
                continue;
            }
        }

        if let Some(idx) = cur_group {
            groups[idx].1.push(line);
        }
    }

    groups
}

fn build_bounded_summary(
    folded_text: &str,
    spill_meta: Option<(&str, usize)>,
    rrf_page: Option<&olem_proto::SpillPage>,
) -> String {
    let lines: Vec<&str> = folded_text.lines().collect();
    let mut top_sections: Vec<String> = Vec::new();
    let mut middle_sections: Vec<String> = Vec::new();
    let mut bottom_sections: Vec<String> = Vec::new();

    if let Some((spill_id, total_chunks)) = spill_meta {
        top_sections.push(format!(
            "[Spill Summary] Output ({} bytes) exceeded 8 KB and was stored in FTS5 as spill_id=\"{}\" ({} chunks). Use olem_explore(kind=\"spill\", spill_id=\"{}\", query=..., offset=..., limit=...) to inspect details.",
            folded_text.len(),
            spill_id,
            total_chunks,
            spill_id
        ));
    }

    // Lossless top file skeleton: NEVER drop matched/changed file paths!
    let file_groups = extract_file_groups(folded_text);
    if !file_groups.is_empty() {
        let mut skel = format!(
            "--- File Skeleton ({} files, lossless) ---",
            file_groups.len()
        );
        for (path, flines) in &file_groups {
            skel.push_str(&format!("\n  - {} ({} lines)", path, flines.len()));
        }
        top_sections.push(skel);
    }

    // U-shaped TOP priority: First error window (guaranteed locatable)
    let first_error = lines
        .iter()
        .enumerate()
        .filter_map(|(i, l)| failure_anchor_priority(l).map(|p| (p, i)))
        .min()
        .map(|(_, i)| i);
    if let Some(err_idx) = first_error {
        let start = err_idx.saturating_sub(2);
        let end = (err_idx + 18).min(lines.len());
        let mut snippet = String::from("--- First Error Context ---\n");
        for (offset, l) in lines[start..end].iter().enumerate() {
            let _ = writeln!(
                snippet,
                "L{}: {}",
                start + offset + 1,
                clip_line(l, MAX_SINGLE_LINE_CHARS)
            );
        }
        top_sections.push(snippet.trim_end().to_string());
    } else if !file_groups.is_empty() {
        // Fair per-file preview budget so file #1 never starves subsequent files!
        let top_bytes: usize = top_sections.iter().map(|s| s.len() + 2).sum();
        let preview_budget = FIREWALL_SUMMARY_TARGET_BYTES
            .saturating_sub(top_bytes)
            .saturating_sub(500);
        if preview_budget > 120 {
            let per_file_cap = (preview_budget / file_groups.len().max(1)).clamp(80, 700);
            let mut preview = String::from("--- Fair Per-File Previews ---");
            for (path, flines) in &file_groups {
                let mut file_buf = String::new();
                for l in flines {
                    let clipped = clip_long_line(l, MAX_SINGLE_LINE_CHARS);
                    if file_buf.len() + clipped.len() + 1 > per_file_cap {
                        break;
                    }
                    file_buf.push('\n');
                    file_buf.push_str(&clipped);
                }
                if !file_buf.is_empty() {
                    preview.push_str(&format!("\n[{path}]{file_buf}"));
                }
            }
            middle_sections.push(preview);
        }
    } else {
        let head_end = lines.len().min(20);
        let head = lines[..head_end]
            .iter()
            .map(|l| clip_long_line(l, MAX_SINGLE_LINE_CHARS))
            .collect::<Vec<_>>()
            .join("\n");
        top_sections.push(format!("--- Head ---\n{head}"));
    }

    // MIDDLE: Top RRF matched chunks from FTS5
    if let Some(page) = rrf_page
        && !page.chunks.is_empty()
    {
        let mut rrf_sec = String::from("--- Relevant FTS5 RRF Excerpts ---\n");
        for ch in &page.chunks {
            let clipped = clip_long_lines_cow(&ch.content, MAX_SINGLE_LINE_CHARS);
            rrf_sec.push_str(&format!(
                "[chunk {} | rrf={:.4}]\n{}\n",
                ch.chunk_index,
                ch.score,
                truncate_utf8(&clipped, 700)
            ));
        }
        middle_sections.push(rrf_sec.trim_end().to_string());
    }

    // BOTTOM (U-shaped tail): associated test summary / final status lines (allocation-free scan)
    let mut test_lines: Vec<String> = Vec::new();
    let mut last_result_line: Option<&str> = None;
    let mut saw_result_in_head = false;
    for &l in &lines {
        let is_res = contains_ascii_ignore_case(l, b"test result:");
        let is_fail = contains_ascii_ignore_case(l, b" ... failed")
            || starts_with_ascii_ignore_case(l.trim_start(), b"failures:");
        if is_res {
            last_result_line = Some(l);
        }
        if (is_res || is_fail) && test_lines.len() < 6 {
            if is_res {
                saw_result_in_head = true;
            }
            test_lines.push(clip_long_line(l, MAX_SINGLE_LINE_CHARS));
        }
    }
    if let Some(res_l) = last_result_line
        && !saw_result_in_head
    {
        if test_lines.len() == 6 {
            test_lines.pop();
        }
        test_lines.push(clip_long_line(res_l, MAX_SINGLE_LINE_CHARS));
    }
    if !test_lines.is_empty() {
        bottom_sections.push(format!(
            "--- Associated Tests & Summary ---\n{}",
            test_lines.join("\n")
        ));
    } else if lines.len() > 10 {
        let tail_start = lines.len().saturating_sub(6);
        let tail = lines[tail_start..]
            .iter()
            .map(|l| clip_long_line(l, MAX_SINGLE_LINE_CHARS))
            .collect::<Vec<_>>()
            .join("\n");
        bottom_sections.push(format!("--- Tail ---\n{tail}"));
    }

    // Preserve BOTH lossless top sections AND U-shaped bottom test summary; fit middle into remaining budget.
    let top_text = top_sections.join("\n");
    let bottom_text = bottom_sections.join("\n");
    let frame_bytes = top_text.len()
        + if bottom_text.is_empty() {
            0
        } else {
            2 + bottom_text.len()
        };
    let fitted_middle = if middle_sections.is_empty() {
        Vec::new()
    } else {
        let mid_full = middle_sections.join("\n");
        let avail = FIREWALL_SUMMARY_TARGET_BYTES.saturating_sub(frame_bytes + 2);
        if avail >= mid_full.len() {
            vec![mid_full]
        } else if avail >= 64 {
            let trimmed = truncate_utf8(&mid_full, avail).trim_end().to_string();
            if trimmed.is_empty() {
                Vec::new()
            } else {
                vec![trimmed]
            }
        } else {
            Vec::new()
        }
    };
    order_u_shaped(
        if top_text.is_empty() {
            Vec::new()
        } else {
            vec![top_text]
        },
        fitted_middle,
        if bottom_text.is_empty() {
            Vec::new()
        } else {
            vec![bottom_text]
        },
    )
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// U-shaped attention ordering: places highest-priority items at the top,
/// medium-priority context in the middle, and action/test checklist items at the bottom.
pub fn order_u_shaped(top: Vec<String>, middle: Vec<String>, bottom: Vec<String>) -> String {
    let mut out = String::new();
    let mut started = false;
    for group in [&top, &middle, &bottom] {
        if group.is_empty() {
            continue;
        }
        if started {
            out.push_str("\n\n");
        }
        started = true;
        for (i, section) in group.iter().enumerate() {
            if i > 0 {
                out.push('\n');
            }
            out.push_str(section);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_secrets_and_folds_verbose_build_noise() {
        let raw = "Compiling foo\n".repeat(400)
            + "error[E0308]: mismatched types with key sk-proj-1234567890abcdefghijklmnopqrstuvwxyzABCD\n";
        let (safe, n) = redact_secrets(&raw);
        assert!(n >= 1 && !safe.contains("sk-proj-1234567890"));
        let focused = focus_failure_windows(&safe, 512);
        assert!(focused.contains("error[E0308]"));
    }

    #[test]
    fn redacts_secret_split_by_ansi_and_carriage_return() {
        let raw = concat!(
            "progress 10%\rpassword=\x1b[31mhunter2222\x1b[0m\n",
            "Authorization: Bearer \x1b[32msk-proj-1234567890abcdefghijklmnop\x1b[0m\n",
            "\x1b]8;;https://example.com\x1b\\api_token=\"ghp_1234567890abcdefghij123456\"\x1b]8;;\x1b\\\n",
            "secret=sk-proj-99999999999999999999999999\rstatus: done\r\n",
            "db_password=trailing_cr_secret\r"
        );
        let folded = redact_and_fold_log(raw);
        assert_eq!(folded.raw_bytes, raw.len());
        assert!(
            folded.redaction_count >= 4,
            "expected >=4 redactions, got {}: {}",
            folded.redaction_count,
            folded.text
        );
        for leaked in [
            "hunter2222",
            "sk-proj-1234567890",
            "ghp_1234567890",
            "sk-proj-9999999999",
            "trailing_cr_secret",
        ] {
            assert!(
                !folded.text.contains(leaked),
                "leaked {leaked} in:\n{}",
                folded.text
            );
        }
        assert!(
            folded.text.contains("status: done"),
            "final CR segment preserved"
        );
    }

    #[test]
    fn bounded_summary_preserves_u_shaped_bottom_test_result_under_truncation() {
        let mut body = String::new();
        for i in 0..80 {
            let _ = writeln!(
                body,
                "crates/pkg_{i:02}/src/lib.rs:{}: warning: unused item {i}",
                i + 10
            );
        }
        for i in 0..12 {
            let _ = writeln!(body, "test suite::failing_case_{i} ... FAILED");
        }
        body.push_str("error[E0308]: mismatched types in crates/pkg_00/src/lib.rs:12\n");
        for i in 0..120 {
            let _ = writeln!(
                body,
                "detail_context_line_{i}: expected usize, found &str in expression_{i}"
            );
        }
        body.push_str("test result: FAILED. 42 passed; 12 failed; 0 ignored\n");
        assert!(body.len() > FIREWALL_SPILL_THRESHOLD_BYTES);

        let rrf = olem_proto::SpillPage {
            spill_id: "sp-1".into(),
            total_chunks: 4,
            offset: 0,
            chunks: vec![
                olem_proto::SpillChunkView {
                    chunk_index: 0,
                    score: 1.25,
                    content: "x".repeat(1200),
                },
                olem_proto::SpillChunkView {
                    chunk_index: 1,
                    score: 0.95,
                    content: "y".repeat(1200),
                },
            ],
        };
        let summary = build_bounded_summary(&body, Some(("sp-1", 4)), Some(&rrf));
        assert!(
            summary.contains("--- File Skeleton (80 files, lossless) ---"),
            "{summary}"
        );
        assert!(summary.contains("--- First Error Context ---"), "{summary}");
        assert!(
            summary.contains("--- Associated Tests & Summary ---"),
            "{summary}"
        );
        assert!(
            summary.ends_with("test result: FAILED. 42 passed; 12 failed; 0 ignored"),
            "bottom U-shaped test result must survive truncation:\n{summary}"
        );
    }
}
