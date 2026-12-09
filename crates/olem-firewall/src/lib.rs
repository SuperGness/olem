use anyhow::Result;
use olem_proto::{FIREWALL_SPILL_THRESHOLD_BYTES, FIREWALL_SUMMARY_TARGET_BYTES};
use olem_store::StoreHandle;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::fmt::Write as _;
use std::sync::OnceLock;

mod context;
mod redact;
pub use context::ContextRedactor;
pub use redact::{
    redact_json_strings, redact_line_in_context, redact_line_texts, redact_secrets,
    redact_secrets_cow, redact_secrets_keep_lines, redact_secrets_keep_lines_cow,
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
    let mut changed = false;
    for l in input.lines() {
        if l.len() > max_chars && l.chars().count() > max_chars {
            changed = true;
            break;
        }
    }
    if !changed {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    for (idx, l) in input.lines().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(&clip_line(l, max_chars));
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FoldedLog {
    pub text: String,
    pub raw_bytes: usize,
    pub folded_bytes: usize,
    pub folded_noise_lines: usize,
    pub folded_pass_lines: usize,
    pub redaction_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
        ansi: Regex::new(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07").unwrap(),
    })
}

/// Strips ANSI terminal escape sequences (`CSI` and `OSC`) from text.
pub fn strip_ansi_codes(input: &str) -> String {
    if !input.contains('\x1b') {
        return input.to_string();
    }
    patterns().ansi.replace_all(input, "").into_owned()
}

/// Strips ANSI control sequences and folds repetitive build/passing-test chatter
/// AFTER redacting secrets, recording raw vs folded byte counts.
pub fn redact_and_fold_log(raw_input: &str) -> FoldedLog {
    let (redacted, redaction_count) = redact_secrets_cow(raw_input);
    let raw_bytes = redacted.len();

    let cleaned = if redacted.as_bytes().contains(&0x1b) {
        patterns().ansi.replace_all(&redacted, "")
    } else {
        Cow::Borrowed(redacted.as_ref())
    };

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
        // Handle carriage-return progress bars: keep only the final segment
        let line = raw_line.rsplit('\r').next().unwrap_or(raw_line).trim_end();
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
    contains_ascii_ignore_case(trimmed, b"fail")
        || contains_ascii_ignore_case(trimmed, b"error")
        || contains_ascii_ignore_case(trimmed, b"warn")
        || contains_ascii_ignore_case(trimmed, b"panic")
        || contains_ascii_ignore_case(trimmed, b"assert")
        || contains_ascii_ignore_case(trimmed, b"traceback")
}

fn is_build_noise_line(trimmed: &str) -> bool {
    if contains_diagnostic_signal(trimmed) {
        return false;
    }
    trimmed.starts_with("Compiling ")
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
        || (trimmed.starts_with("collected ") && trimmed.contains(" item"))
}

fn is_passing_test_line(trimmed: &str) -> bool {
    if contains_diagnostic_signal(trimmed) {
        return false;
    }
    (trimmed.starts_with("test ") && trimmed.ends_with(" ... ok"))
        || trimmed.starts_with("PASS ")
        || trimmed.starts_with("✓ ")
        || trimmed.starts_with("ok  \t")
        || (trimmed.starts_with("--- PASS:"))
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

fn extract_file_groups(folded_text: &str) -> Vec<(String, Vec<&str>)> {
    let mut order: Vec<String> = Vec::new();
    let mut map: std::collections::HashMap<String, Vec<&str>> = std::collections::HashMap::new();
    let mut cur_file: Option<String> = None;

    for line in folded_text.lines() {
        if let Some(rest) = line.strip_prefix("=== Slice ") {
            let path = rest.split(':').next().unwrap_or("").trim().to_string();
            if !path.is_empty() {
                if !map.contains_key(&path) {
                    order.push(path.clone());
                }
                cur_file = Some(path);
                continue;
            }
        } else if let Some(rest) = line.strip_prefix("=== Outline ") {
            let path = rest
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            if !path.is_empty() {
                if !map.contains_key(&path) {
                    order.push(path.clone());
                }
                cur_file = Some(path);
                continue;
            }
        } else if line.starts_with("=== ") {
            cur_file = None;
            continue;
        } else if let Some(colon1) = line.find(':') {
            let prefix = &line[..colon1];
            let after = &line[colon1 + 1..];
            let has_line_num = after
                .split(':')
                .next()
                .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()));
            if has_line_num
                && (prefix.contains('/') || prefix.contains('.'))
                && !prefix.contains(' ')
            {
                let path = prefix.to_string();
                if !map.contains_key(&path) {
                    order.push(path.clone());
                }
                map.entry(path).or_default().push(line);
                continue;
            }
        }

        if let Some(ref f) = cur_file {
            map.entry(f.clone()).or_default().push(line);
        }
    }

    order
        .into_iter()
        .map(|f| {
            let lines = map.remove(&f).unwrap_or_default();
            (f, lines)
        })
        .collect()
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
            rrf_sec.push_str(&format!(
                "[chunk {} | rrf={:.4}]\n{}\n",
                ch.chunk_index,
                ch.score,
                truncate_utf8(&clip_long_lines(&ch.content, MAX_SINGLE_LINE_CHARS), 700)
            ));
        }
        middle_sections.push(rrf_sec.trim_end().to_string());
    }

    // BOTTOM (U-shaped tail): associated test summary / final status lines
    let test_lines: Vec<String> = lines
        .iter()
        .filter(|l| {
            let lo = l.to_ascii_lowercase();
            lo.contains("test result:") || lo.contains(" ... failed") || lo.starts_with("failures:")
        })
        .take(6)
        .map(|l| clip_long_line(l, MAX_SINGLE_LINE_CHARS))
        .collect();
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

    // Guarantee lossless top skeleton survives truncation if huge file count occurs
    let combined = order_u_shaped(top_sections, middle_sections, bottom_sections);
    let skeleton_end = combined
        .find("\n\n--- Fair Per-File")
        .or_else(|| combined.find("\n\n--- Relevant FTS5"))
        .unwrap_or(0);
    let cap = FIREWALL_SUMMARY_TARGET_BYTES.max(skeleton_end);
    truncate_utf8(&combined, cap).to_string()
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
    use std::path::Path;
    use tempfile::tempdir;

    #[test]
    fn blocks_sensitive_paths_and_redacts_secrets_before_folding() {
        assert!(is_sensitive_path(Path::new(".env")));
        assert!(is_sensitive_path(Path::new(".env.production")));
        assert!(!is_sensitive_path(Path::new(".env.example")));
        assert!(is_sensitive_path(Path::new("certs/server.pem")));
        assert!(is_sensitive_path(Path::new("ssh/id_rsa")));
        assert!(!is_sensitive_path(Path::new("src/main.rs")));

        let raw = "\x1b[32mCompiling foo v0.1.0\x1b[0m\n\
                   Compiling bar v0.1.0\n\
                   Compiling baz v0.1.0\n\
                   API_KEY=sk-ant-supersecretvalue1234567890\n\
                   AWS=AKIAIOSFODNN7EXAMPLE\n\
                   password=MyTopSecretPass99\n\
                   test a::one ... ok\n\
                   test a::two ... ok\n\
                   error[E0425]: cannot find value `x`\n";

        let folded = redact_and_fold_log(raw);
        assert!(folded.redaction_count >= 3);
        assert!(!folded.text.contains("supersecretvalue1234567890"));
        assert!(!folded.text.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!folded.text.contains("MyTopSecretPass99"));
        assert!(folded.text.contains(REDACTED_MARKER));
        assert!(folded.text.contains("error[E0425]"));
        assert!(folded.folded_bytes < folded.raw_bytes);

        // JSON quoted keys, standalone `token` / `GITHUB_TOKEN`, YAML capitalized secrets, and URL passwords
        let multi_fmt = r#"
            {"client_secret":"json_secret_99","apiKey": "camel_key_88","password":"json_pw_77","input_tokens_estimated": 878}
            GITHUB_TOKEN: plain_gh_token_val_12345
            token: CorrectHorseBatteryStapleYaml
            url = postgres://admin:密码123@db.internal:5432/prod
            pub struct Cfg { pub password: String }
        "#;
        let (red_multi, n_multi) = redact_secrets(multi_fmt);
        assert!(
            n_multi >= 6,
            "expected >=6 redactions, got {n_multi}: {red_multi}"
        );
        assert!(!red_multi.contains("json_secret_99"));
        assert!(!red_multi.contains("camel_key_88"));
        assert!(!red_multi.contains("json_pw_77"));
        assert!(!red_multi.contains("plain_gh_token_val_12345"));
        assert!(!red_multi.contains("CorrectHorseBatteryStapleYaml"));
        assert!(!red_multi.contains("密码123"));
        assert!(red_multi.contains("\"input_tokens_estimated\": 878"));
        assert!(red_multi.contains("pub password: String"));
    }

    #[tokio::test]
    async fn spilled_failing_log_summary_keeps_failure_section_without_fts_indexing() {
        let dir = tempdir().unwrap();
        let store = StoreHandle::open(dir.path().join("olem.db")).unwrap();
        let mut log = String::new();
        for i in 0..400 {
            log.push_str(&format!(
                "[{i:04}] compiling module_{i} with unique flags --cfg feature_{i} ok\n"
            ));
            if i == 200 {
                log.push_str("thread 'ledger::tests::apply_fee' panicked at src/ledger.rs:42:9:\n");
                log.push_str("assertion failed: FAILED explosive_middle_section_marker\n");
            }
        }
        let processed = process_output(Some(&store), "verify", &log, None)
            .await
            .unwrap();
        assert!(processed.spill_id.is_some());
        assert!(
            processed.text.contains("explosive_middle_section_marker"),
            "summary lost the failure section: {}",
            processed.text
        );
        let conn = rusqlite::Connection::open(store.db_path()).unwrap();
        for table in ["spill_fts_porter_docsize", "spill_fts_trigram_docsize"] {
            let n: i64 = conn
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
                .unwrap();
            assert_eq!(n, 0, "{table} must stay empty after process_output");
        }
    }

    #[tokio::test]
    async fn spills_over_8kb_to_fts5_with_no_plaintext_secrets_and_first_error_visible() {
        let dir = tempdir().unwrap();
        let store = StoreHandle::open(dir.path().join("olem.db")).unwrap();

        let fake_secret = "sk-ant-topsecretleak998877665544";
        let mut huge = String::new();
        for i in 0..180 {
            huge.push_str(&format!(
                "INFO step {i}: processing item token={fake_secret} detail=verbose_diagnostic_record_{i}_alpha_beta_gamma\n"
            ));
        }
        huge.push_str("error[E0308]: mismatched types at src/ledger.rs:42:9\n");
        huge.push_str("  expected `i64`, found `u64` in Ledger::apply_fee\n");
        for i in 180..320 {
            huge.push_str(&format!(
                "INFO step {i}: trailing item detail=verbose_diagnostic_record_{i}_delta_epsilon_zeta\n"
            ));
        }
        huge.push_str("test result: FAILED. 10 passed; 1 failed;\n");

        let processed = process_output(Some(&store), "verify", &huge, Some("apply_fee"))
            .await
            .unwrap();
        let spill_id = processed.spill_id.expect("should spill >8KB output");
        assert!(processed.text.len() <= FIREWALL_SUMMARY_TARGET_BYTES);
        assert!(processed.text.contains("error[E0308]"));
        assert!(processed.text.contains("src/ledger.rs:42:9"));
        assert!(!processed.text.contains(fake_secret));
        assert!(processed.raw_bytes > FIREWALL_SPILL_THRESHOLD_BYTES);

        // Verify spill DB itself has NO plaintext secret and supports pagination retrieval
        let page = store
            .spill_query(&spill_id, Some("apply_fee".into()), 0, 5)
            .await
            .unwrap();
        assert!(!page.chunks.is_empty());
        assert!(
            page.chunks
                .iter()
                .any(|c| c.content.contains("Ledger::apply_fee"))
        );

        let all_chunks = store.spill_query(&spill_id, None, 0, 50).await.unwrap();
        for ch in &all_chunks.chunks {
            assert!(
                !ch.content.contains(fake_secret),
                "spill DB must never store plaintext credentials!"
            );
        }

        store.shutdown().await;
    }

    #[tokio::test]
    async fn clips_over_360_char_lines_and_keeps_lossless_file_skeleton_with_fair_previews() {
        let dir = tempdir().unwrap();
        let store = StoreHandle::open(dir.path().join("olem.db")).unwrap();

        // 1. Single-line >360-char clipping
        let long_line = format!("const bundle = \"{}\"; // end_marker", "x".repeat(600));
        let clipped = clip_long_line(&long_line, MAX_SINGLE_LINE_CHARS);
        assert!(clipped.chars().count() <= MAX_SINGLE_LINE_CHARS + 5);
        assert!(clipped.contains("clipped"));
        assert!(clipped.contains("end_marker"));

        // 2. Multi-file >8KB overflow: 10 files where file #0 is huge (12 KB) and files #1..#9 are small
        let mut payload = String::new();
        payload.push_str("=== Slice src/mod_00.rs:L1-L200 (200L) ===\n");
        for i in 1..=160 {
            let name: String = format!("{i:x}")
                .chars()
                .map(|c| (c as u8 + 17) as char)
                .collect();
            payload.push_str(&format!(
                "{i}|pub fn big_fn_{name}() {{ let payload = \"{}\"; }}\n",
                "A".repeat(80)
            ));
        }
        for f in 1..10 {
            payload.push_str(&format!(
                "\n=== Slice src/mod_{f:02}.rs:L1-L5 (5L) ===\n1|pub fn tiny_{f}() -> i32 {{ {f} }}\n"
            ));
        }

        let processed = process_output(Some(&store), "olem_explore", &payload, None)
            .await
            .unwrap();
        assert!(processed.spill_id.is_some());
        assert!(
            processed
                .text
                .contains("File Skeleton (10 files, lossless)")
        );
        for f in 0..10 {
            assert!(
                processed.text.contains(&format!("src/mod_{f:02}.rs")),
                "lossless file skeleton MUST include src/mod_{f:02}.rs:\n{}",
                processed.text
            );
        }
        assert!(
            processed.text.contains("tiny_9"),
            "fair per-file preview must prevent mod_00 from starving mod_09:\n{}",
            processed.text
        );
        store.shutdown().await;
    }

    fn cargo_failure_log() -> String {
        let mut log = String::from(
            "   Compiling demo v0.1.0\n    Finished `test` profile\n     Running tests/integration_suite.rs\n\nrunning 31 tests\n",
        );
        for i in 0..30 {
            log.push_str(&format!("test case_{i} ... ok\n"));
            if i == 14 {
                log.push_str("test t ... FAILED\n");
            }
        }
        log.push_str("\nfailures:\n\n---- t stdout ----\n");
        for i in 1..=246 {
            log.push_str(&format!(
                "[AUDIT-TRACE] seq={i:04} shard=us-east-1 tenant=ent-9921 stage=finalize raw_mc={} disc_bps=0 tax_bps=0 rounded_mc={} status=OK checksum=0x{:08x}\n",
                i * 7,
                i * 7,
                0xdead_0000u32 + i as u32
            ));
        }
        log.push_str("[AUDIT-TRACE] seq=0247 shard=us-east-1 tenant=ent-9921 stage=finalize raw_mc=-15 disc_bps=0 tax_bps=0 rounded_mc=-10 status=CHECK checksum=0xdead00f7\n\n");
        log.push_str("thread 't' (123) panicked at tests/integration_suite.rs:204:5:\n");
        log.push_str("assertion `left == right` failed: credit memo #247 rounding\n  left: -10\n right: -20\n");
        log.push_str("note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n\nfailures:\n    t\n\n");
        log.push_str("test result: FAILED. 30 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.04s\n");
        log
    }

    fn assert_failure_digest(text: &str) {
        assert!(text.len() <= 2_500, "{} bytes:\n{text}", text.len());
        for needle in [
            "panicked at",
            "left: -10",
            "right: -20",
            "status=CHECK",
            "[folded",
        ] {
            assert!(text.contains(needle), "missing {needle}:\n{text}");
        }
    }

    #[test]
    fn fold_similar_runs_folds_numeric_variants_only_when_safe() {
        let mut run = String::new();
        for i in 0..250 {
            run.push_str(&format!(
                "[TRACE] seq={i:04} value={} checksum=0x{:08x}\n",
                i * 3,
                0xabc0_0000u32 + i
            ));
        }
        let (out, folded) = fold_similar_runs(&run);
        assert_eq!(folded, 248);
        assert_eq!(out.lines().count(), 3);
        assert!(out.contains("[folded 248 similar lines]"));
        assert!(out.contains("seq=0000") && out.contains("seq=0249"));

        let mut failing = String::new();
        for i in 0..8 {
            failing.push_str(&format!("test a::b_{i} ... FAILED\n"));
        }
        let (out, folded) = fold_similar_runs(&failing);
        assert_eq!(folded, 0);
        assert_eq!(out.lines().count(), 8);

        let short = (0..10)
            .map(|i| format!("l {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(fold_similar_runs(&short).1, 0);

        let four: String = (0..4)
            .map(|i| format!("[TRACE] long enough line number {i}\n"))
            .collect();
        assert_eq!(fold_similar_runs(&four).1, 0);
    }

    #[tokio::test]
    async fn near_identical_trace_flood_keeps_panic_without_store() {
        let log = cargo_failure_log();
        assert!(log.len() > 30_000);
        let processed = process_output(None, "olem_exec", &log, None).await.unwrap();
        assert_failure_digest(&processed.text);
        assert!(processed.spill_id.is_none());
    }

    #[tokio::test]
    async fn near_identical_trace_flood_keeps_panic_and_spills_full_text_with_store() {
        let dir = tempdir().unwrap();
        let store = StoreHandle::open(dir.path().join("olem.db")).unwrap();
        let log = cargo_failure_log();
        let processed = process_output(Some(&store), "olem_exec", &log, None)
            .await
            .unwrap();
        assert_failure_digest(&processed.text);
        assert!(!processed.text.contains("[Spill Summary]"));
        let sid = processed.spill_id.clone().expect("spill id");
        let page = store
            .spill_query(&sid, Some("seq=0100".into()), 0, 5)
            .await
            .unwrap();
        assert!(
            page.chunks.iter().any(|c| c.content.contains("seq=0100")),
            "spilled text must keep the unfolded trace lines"
        );
        store.shutdown().await;
    }

    #[test]
    fn focus_failure_windows_keeps_full_assertion_block_from_large_log() {
        let mut log = String::from("header one\nheader two\nheader three\n");
        log.push_str("test early ... FAILED\n");
        for i in 0..400 {
            log.push_str(&format!(
                "filler line {i} with padding to grow the log size ok\n"
            ));
        }
        log.push_str("thread 't' panicked at src/lib.rs:9:5:\nassertion `left == right` failed\n  left: 1\n right: 2\n");
        for i in 0..30 {
            log.push_str(&format!("tail filler {i}\n"));
        }
        log.push_str("test result: FAILED. 0 passed; 1 failed\n");
        assert!(log.len() > 20_000);
        let out = focus_failure_windows(&log, 3_000);
        assert!(out.len() <= 3_000, "{}", out.len());
        for needle in [
            "panicked at",
            "left: 1",
            "right: 2",
            "header one",
            "test result: FAILED",
            "lines elided]",
        ] {
            assert!(out.contains(needle), "missing {needle}:\n{out}");
        }
        assert_eq!(focus_failure_windows("short", 100), "short");
    }

    fn head_fold_similar_runs(text: &str) -> (String, usize) {
        let lines: Vec<&str> = text.lines().collect();
        let keys: Vec<Option<String>> = lines
            .iter()
            .map(|l| {
                if l.trim().is_empty() || is_error_marker_line(l) {
                    return None;
                }
                let key = similarity_key(l).into_owned();
                (key.len() >= MIN_SIMILAR_KEY_LEN).then_some(key)
            })
            .collect();
        let mut out: Vec<String> = Vec::with_capacity(lines.len());
        let mut folded_total = 0usize;
        let mut i = 0usize;
        while i < lines.len() {
            let Some(key) = &keys[i] else {
                out.push(lines[i].to_string());
                i += 1;
                continue;
            };
            let mut j = i + 1;
            while j < lines.len() && keys[j].as_ref() == Some(key) {
                j += 1;
            }
            let run = j - i;
            if run >= MIN_SIMILAR_RUN_LINES {
                out.push(lines[i].to_string());
                out.push(format!("[folded {} similar lines]", run - 2));
                out.push(lines[j - 1].to_string());
                folded_total += run - 2;
            } else {
                out.extend(lines[i..j].iter().map(|l| l.to_string()));
            }
            i = j;
        }
        (out.join("\n"), folded_total)
    }

    fn head_render_focus_windows(lines: &[&str], windows: &[FocusWindow]) -> String {
        let mut out: Vec<String> = Vec::new();
        let mut cursor = 0usize;
        for (s, e) in focus_ranges(lines.len(), windows) {
            if s > cursor {
                out.push(format!("… [{} lines elided]", s - cursor));
            }
            out.extend(
                lines[s..e]
                    .iter()
                    .map(|l| clip_long_line(l, MAX_SINGLE_LINE_CHARS)),
            );
            cursor = e;
        }
        out.join("\n")
    }

    fn head_focus_failure_windows(text: &str, max_bytes: usize) -> String {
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
        let mut rendered = head_render_focus_windows(&lines, &windows);
        while rendered.len() > max_bytes && windows.len() > 1 {
            let drop = (1..windows.len())
                .max_by_key(|&i| (windows[i].prio, i))
                .unwrap_or(windows.len() - 1);
            windows.remove(drop);
            rendered = head_render_focus_windows(&lines, &windows);
        }
        while rendered.len() > max_bytes && windows.first().is_some_and(|w| w.after > 0) {
            windows[0].after -= 1;
            rendered = head_render_focus_windows(&lines, &windows);
        }
        if rendered.len() > max_bytes {
            rendered = truncate_utf8(&rendered, max_bytes).to_string();
        }
        rendered
    }

    fn differential_log(seed: u64, lines: usize) -> String {
        let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut next = |bound: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % bound
        };
        let mut log = String::new();
        for i in 0..lines {
            match next(24) {
                0 => log.push_str("thread 'main' panicked at src/lib.rs:9:5:"),
                1 => log.push_str("error[E0308]: mismatched types"),
                2 => log.push_str("test alpha::beta ... FAILED"),
                3 => {}
                4 => log.push_str("   "),
                5 => log.push_str(&"ü€x".repeat(40 + next(200) as usize)),
                6 => log.push_str(&format!("short {i}")),
                7 => log.push_str("assertion `left == right` failed"),
                _ => log.push_str(&format!(
                    "Compiling crate-{} v0.{}.0 (/work/space/crates/number-{i})",
                    next(3),
                    next(9)
                )),
            }
            log.push_str(if next(9) == 0 { "\r\n" } else { "\n" });
        }
        if seed.is_multiple_of(3) {
            log.push_str("unterminated ü tail");
        }
        log
    }

    #[test]
    fn folding_and_focus_output_match_head_algorithms() {
        for seed in 1..=60u64 {
            let log = differential_log(seed, (seed as usize * 7) % 260);
            assert_eq!(
                fold_similar_runs(&log),
                head_fold_similar_runs(&log),
                "seed {seed}"
            );
            for max_bytes in [0, 1, 17, 200, 1_000, 3_001, 9_000, log.len(), log.len() + 1] {
                assert_eq!(
                    focus_failure_windows(&log, max_bytes),
                    head_focus_failure_windows(&log, max_bytes),
                    "seed {seed} max {max_bytes}"
                );
            }
        }
        for run in 0..8 {
            let log = "Downloading package-name number 7 of many\n".repeat(run);
            assert_eq!(
                fold_similar_runs(&log),
                head_fold_similar_runs(&log),
                "run {run}"
            );
        }
        for (top, middle, bottom) in [
            (vec!["a", "b"], vec![], vec!["c"]),
            (vec![], vec![""], vec!["x", "", "y"]),
            (vec![], vec![], vec![]),
            (vec!["only"], vec!["m1", "m2"], vec![]),
        ] {
            let groups: Vec<Vec<String>> = [top, middle, bottom]
                .into_iter()
                .map(|g| g.into_iter().map(String::from).collect())
                .collect();
            let head = groups
                .iter()
                .filter(|g| !g.is_empty())
                .map(|g| g.join("\n"))
                .collect::<Vec<_>>()
                .join("\n\n");
            let [top, middle, bottom]: [Vec<String>; 3] = groups.try_into().unwrap();
            assert_eq!(order_u_shaped(top, middle, bottom), head);
        }
    }
}
