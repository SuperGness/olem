use olem_proto::{FIREWALL_SPILL_THRESHOLD_BYTES, FIREWALL_SUMMARY_TARGET_BYTES};
use olem_store::StoreHandle;
use std::borrow::Cow;
use std::fmt::Write as _;
use std::sync::Arc;

mod context;
mod diagnostics;
pub use context::ContextRedactor;
pub use olem_proto::redact::{
    LogTailContext, REDACTED_MARKER, normalize_ansi_and_cr, redact_line_texts, redact_secrets,
    redact_secrets_cow, redact_secrets_keep_lines, redact_secrets_keep_lines_cow,
    redact_tail_with_context,
};
pub const MAX_SINGLE_LINE_CHARS: usize = 360;

/// Clips any single line exceeding `max_chars` (default 360 chars) on UTF-8 char boundaries,
/// preserving both the leading prefix and trailing context so minified JS/JSON blobs never
/// consume disproportionate model context.
pub fn clip_long_line(line: &str, max_chars: usize) -> String {
    clip_line(line, max_chars).into_owned()
}

#[inline]
fn utf8_char_count(s: &str) -> usize {
    s.bytes().filter(|&b| (b & 0xc0) != 0x80).count()
}

fn clip_line(line: &str, max_chars: usize) -> Cow<'_, str> {
    if line.len() <= max_chars || max_chars < 64 {
        return Cow::Borrowed(line);
    }
    let head_chars = (max_chars * 55) / 100;
    let tail_chars = max_chars.saturating_sub(head_chars).saturating_sub(28);
    let (char_count, head, tail) = if line.is_ascii() {
        let count = line.len();
        (count, &line[..head_chars], &line[count - tail_chars..])
    } else {
        let count = utf8_char_count(line);
        if count <= max_chars {
            return Cow::Borrowed(line);
        }
        let head_end = line
            .char_indices()
            .nth(head_chars)
            .map_or(line.len(), |(i, _)| i);
        let tail_start = if tail_chars == 0 {
            line.len()
        } else {
            line.char_indices()
                .rev()
                .nth(tail_chars - 1)
                .map_or(0, |(i, _)| i)
        };
        (count, &line[..head_end], &line[tail_start..])
    };
    let clipped = char_count.saturating_sub(head_chars + tail_chars);
    let mut out = String::with_capacity(head.len() + tail.len() + 40);
    let _ = write!(out, "{head} ...[clipped {clipped} chars]... {tail}");
    Cow::Owned(out)
}

fn clip_long_lines_cow(input: &str, max_chars: usize) -> Cow<'_, str> {
    let mut changed = false;
    for l in input.lines() {
        if l.len() > max_chars
            && (l.len() > max_chars.saturating_mul(4) || l.is_ascii() || utf8_char_count(l) > max_chars)
        {
            changed = true;
            break;
        }
    }
    if !changed {
        return Cow::Borrowed(input);
    }
    let mut out = String::with_capacity(input.len().min(64 * 1024));
    for (idx, l) in input.lines().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(&clip_line(l, max_chars));
    }
    Cow::Owned(out)
}

#[derive(Debug, Clone)]
pub struct FoldedLog<'a> {
    original: Cow<'a, str>,
    omitted: bool,
    clipped: bool,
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
    pub spill_warning: Option<String>,
}

pub use olem_proto::is_sensitive_path;

/// Normalize terminal output and redact once, before either previewing or storing it.
pub fn redact_and_fold_log(raw_input: &str) -> FoldedLog<'_> {
    let normalized = normalize_ansi_and_cr(raw_input);
    let (cleaned, redaction_count) = redact_secrets_cow(&normalized);
    let original = match cleaned {
        Cow::Borrowed(_) => normalized,
        Cow::Owned(text) => Cow::Owned(text),
    };
    let mut out = LogLines::default();
    let mut omitted = false;
    let mut clipped = false;
    let mut folded_noise_lines = 0;
    let mut folded_pass_lines = 0;
    let mut lines = original
        .lines()
        .map(|line| (line, fold_kind(line.trim())))
        .peekable();
    while let Some((line, kind)) = lines.next() {
        if let Some(kind) = kind {
            let rest = lines.clone();
            let mut count = 1;
            let mut bytes = line.len();
            while let Some((next, _)) = lines.next_if(|(_, k)| *k == Some(kind)) {
                count += 1;
                bytes += 1 + next.len();
            }
            // A long build must not subsidize a larger marker for a single short test.
            if count > 1 {
                let (label, total) = match kind {
                    FoldKind::Build => ("build/progress", &mut folded_noise_lines),
                    FoldKind::Pass => ("passing test", &mut folded_pass_lines),
                };
                let notice = format!("[folded {count} {label} lines]");
                if notice.len() < bytes {
                    out.push(notice);
                    *total += count;
                    omitted = true;
                    continue;
                }
            }
            clipped |= out.push_clipped(line);
            for (next, _) in rest.take(count - 1) {
                clipped |= out.push_clipped(next);
            }
            continue;
        }
        clipped |= out.push_clipped(line);
        // Compare whole lines. Different values can have the same clipped preview.
        if line.is_empty()
            || lines.peek().is_none_or(|(next, _)| *next != line)
            || is_error_marker_line(line)
        {
            continue;
        }
        let mut repeats = 0;
        while lines.next_if(|(next, _)| *next == line).is_some() {
            repeats += 1;
        }
        let notice = format!("  [repeated {repeats} more times]");
        if notice.len() + 1 < repeats * (line.len() + 1) {
            out.push(notice);
            omitted = true;
        } else {
            for _ in 0..repeats {
                out.push(line);
            }
        }
    }
    FoldedLog {
        original,
        omitted,
        clipped,
        raw_bytes: raw_input.len(),
        folded_bytes: out.text.len(),
        text: out.text,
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
    fn push_clipped(&mut self, line: &str) -> bool {
        let preview = clip_line(line, MAX_SINGLE_LINE_CHARS);
        self.push(&preview);
        matches!(preview, Cow::Owned(_))
    }

    fn push(&mut self, line: impl AsRef<str>) {
        if self.started {
            self.text.push('\n');
        }
        self.started = true;
        self.text.push_str(line.as_ref());
    }
}

fn contains_ascii_ignore_case(haystack: &str, needle: &[u8]) -> bool {
    haystack
        .as_bytes()
        .windows(needle.len())
        .any(|w| w[0].eq_ignore_ascii_case(&needle[0]) && w[1..].eq_ignore_ascii_case(&needle[1..]))
}

fn starts_with_ascii_ignore_case(haystack: &str, prefix: &[u8]) -> bool {
    haystack
        .as_bytes()
        .get(..prefix.len())
        .is_some_and(|s| s.eq_ignore_ascii_case(prefix))
}

fn contains_diagnostic_signal(line: &str) -> bool {
    let bytes = line.as_bytes();
    bytes.iter().enumerate().any(|(i, b)| {
        let word: &[u8] = match b.to_ascii_lowercase() {
            b'f' => b"fail",
            b'w' => b"warn",
            b'e' => b"error",
            b'p' => b"panic",
            b'a' => b"assert",
            b't' => b"traceback",
            _ => return false,
        };
        bytes[i..]
            .get(..word.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(word))
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FoldKind {
    Build,
    Pass,
}

fn fold_kind(trimmed: &str) -> Option<FoldKind> {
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
    if matches_prefix {
        return (!contains_diagnostic_signal(trimmed)).then_some(FoldKind::Build);
    }
    let matches_pass = (trimmed.starts_with("test ") && trimmed.ends_with(" ... ok"))
        || trimmed.starts_with("PASS ")
        || trimmed.starts_with("✓ ")
        || trimmed.starts_with("√ ")
        || trimmed.starts_with("ok  \t")
        || trimmed.starts_with("--- PASS:");
    (matches_pass && !contains_diagnostic_signal(trimmed)).then_some(FoldKind::Pass)
}

fn is_error_marker_line(line: &str) -> bool {
    diagnostics::protected(line) || generic_error_marker(line)
}

fn generic_error_marker(line: &str) -> bool {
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

/// Failure logs may be shortened again when rendered as an MCP response.
pub const VERIFY_FAILURE_PREVIEW_BYTES: usize = 3_000;

#[derive(Clone, Copy)]
pub enum LogSource {
    Exec,
    Verify { passed: bool, zero_tests: bool },
}

/// Only successful verification may discard passing-test chatter. A generic
/// command can return useful data even on success, such as a single JSON line.
pub async fn process_output(
    store: Option<&StoreHandle>,
    source: LogSource,
    raw_output: &str,
) -> ProcessedOutput {
    let (name, limit, keep_folds) = match source {
        LogSource::Exec => ("olem_exec", FIREWALL_SPILL_THRESHOLD_BYTES, true),
        LogSource::Verify {
            zero_tests: true, ..
        } => ("olem_verify", 0, true),
        LogSource::Verify { passed: false, .. } => {
            ("olem_verify", VERIFY_FAILURE_PREVIEW_BYTES, true)
        }
        LogSource::Verify { passed: true, .. } => {
            ("olem_verify", FIREWALL_SPILL_THRESHOLD_BYTES, false)
        }
    };
    let folded = redact_and_fold_log(raw_output);
    let oversized = folded.folded_bytes > FIREWALL_SPILL_THRESHOLD_BYTES;
    let mut text = if oversized {
        fold_similar_runs(&folded.text).0
    } else {
        folded.text
    };
    let mut spill = None;
    let mut spill_warning = None;
    let mut excerpts = Vec::new();
    let original = folded
        .original
        .strip_suffix('\n')
        .unwrap_or(&folded.original);
    let needs_recovery =
        oversized || text.len() > limit || folded.clipped || (keep_folds && folded.omitted);
    // Include the line terminator and next_unique_id("spill") in the comparison.
    const HINT_BYTES: usize = "\nspill_id=spill-".len() + 16;
    let prefer_original = original.len() <= limit && text.len() + HINT_BYTES >= original.len();
    if needs_recovery
        && !prefer_original
        && let Some(store) = store
    {
        // Archive the normalized, redacted log before shortening any lines.
        let safe = &folded.original;
        let chunks: Arc<[String]> = olem_store::chunk_spill_text(safe).into();
        match store
            .spill_put_prechunked(
                name,
                olem_store::blake3_hex(safe.as_bytes()),
                safe.len(),
                Arc::clone(&chunks),
            )
            .await
        {
            Ok(metadata) => spill = Some(metadata),
            Err(error) => spill_warning = Some(format!("stage=log_spill source={name}: {error:#}")),
        }
        if spill.is_some() && text.len() > FIREWALL_SPILL_THRESHOLD_BYTES {
            let refs: Vec<_> = chunks.iter().map(String::as_str).collect();
            for (idx, score) in
                olem_store::score_spill_chunks(&refs, "error FAILED panicked assertion timeout")
                    .into_iter()
                    .take(2)
            {
                excerpts.push(olem_proto::SpillChunkView {
                    chunk_index: idx,
                    score,
                    content: chunks[idx].clone(),
                });
            }
        }
    }
    if needs_recovery
        && spill.is_none()
        && (original.len() <= limit || matches!(source, LogSource::Exec))
    {
        // Keep the command's actual outcome even if the recovery store is unavailable.
        text = original.to_owned();
    } else if text.len() > FIREWALL_SPILL_THRESHOLD_BYTES {
        let meta = spill
            .as_ref()
            .map(|m| (m.spill_id.as_str(), m.total_chunks));
        let summary = build_bounded_summary(&text, meta, &excerpts);
        text = if summary.len() < text.len() {
            summary
        } else {
            focus_failure_windows(&text, FIREWALL_SUMMARY_TARGET_BYTES)
        };
    }
    ProcessedOutput {
        raw_bytes: folded.raw_bytes,
        folded_bytes: text.len(),
        text,
        redaction_count: folded.redaction_count,
        spill_id: spill.map(|m| m.spill_id),
        spill_warning,
    }
}

const MIN_SIMILAR_RUN_LINES: usize = 5;
const MIN_SIMILAR_KEY_LEN: usize = 16;

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn similarity_key(line: &str) -> Cow<'_, str> {
    let bytes = line.as_bytes();
    if !bytes.iter().any(|b| b.is_ascii_digit()) {
        return Cow::Borrowed(line);
    }
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < bytes.len() {
        // 0x[0-9a-fA-F]+ -> 0x#
        if bytes[i] == b'0'
            && bytes.get(i + 1) == Some(&b'x')
            && bytes.get(i + 2).is_some_and(|b| b.is_ascii_hexdigit())
        {
            out.push_str("0x#");
            i += 2;
            while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                i += 1;
            }
            continue;
        }
        // \b[0-9a-fA-F]{8,}\b containing at least one digit -> #
        if bytes[i].is_ascii_hexdigit() && (i == 0 || !is_word_byte(bytes[i - 1])) {
            let mut end = i;
            let mut has_digit = false;
            while end < bytes.len() && bytes[end].is_ascii_hexdigit() {
                has_digit |= bytes[end].is_ascii_digit();
                end += 1;
            }
            let at_end = end == bytes.len() || !is_word_byte(bytes[end]);
            if at_end && end - i >= 8 && has_digit {
                out.push('#');
                i = end;
                continue;
            }
        }
        // [0-9]+ -> #
        if bytes[i].is_ascii_digit() {
            out.push('#');
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            continue;
        }
        let ch = line[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    Cow::Owned(out)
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
            while let Some((line, _)) = lines.next_if(|(_, next)| next.as_ref() == Some(&key)) {
                last = line;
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
    generic_error_marker(line).then_some(3)
}

/// Show representative tool diagnostics or up to three failure windows, prioritizing
/// the first compiler error or panic when the surrounding lines exceed the byte limit.
pub fn focus_failure_windows(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let with_tail = |mut preview: String| {
        if let Some(last) = text.lines().next_back()
            && preview.len() + last.len() < max_bytes
            && !preview.contains(last.trim())
        {
            preview.push('\n');
            preview.push_str(last);
        }
        preview
    };
    let lines: Vec<_> = text.lines().collect();
    let n = lines.len();
    let mut by_priority = [Vec::new(), Vec::new(), Vec::new()];
    for (i, line) in lines.iter().enumerate() {
        if let Some(priority) = failure_anchor_priority(line) {
            by_priority[usize::from(priority) - 1].push(i);
        }
    }
    let mut candidates = by_priority.into_iter().flatten().peekable();
    let primary = candidates.peek().copied();
    if diagnostics::may_contain_diagnostics(text)
        && let Some(summary) = diagnostics::summary(&lines, primary, max_bytes)
    {
        return with_tail(summary);
    }
    let mut windows: Vec<std::ops::Range<usize>> = Vec::new();
    for i in candidates {
        if windows.iter().any(|range| range.contains(&i)) {
            continue;
        }
        let (before, after) = if windows.is_empty() { (3, 14) } else { (2, 8) };
        windows.push(i.saturating_sub(before)..(i + after + 1).min(n));
        if windows.len() == 3 {
            break;
        }
    }

    // Only clip lines in the selected windows. The order of windows is also
    // the order in which they should be retained when space is tight.
    loop {
        let mut ranges = windows.clone();
        ranges.extend([0..3.min(n), n.saturating_sub(5)..n]);
        ranges.sort_unstable_by_key(|r| r.start);
        let mut out = LogLines::default();
        let mut cursor = 0;
        let mut anchor = 0..0;
        for range in ranges {
            if range.start > cursor {
                out.push(format!("… [{} lines elided]", range.start - cursor));
            }
            let start = cursor.max(range.start).min(range.end);
            for (offset, line) in lines[start..range.end].iter().enumerate() {
                let clipped = clip_line(line, MAX_SINGLE_LINE_CHARS);
                out.push(&clipped);
                if Some(start + offset) == primary {
                    anchor = out.text.len() - clipped.len()..out.text.len();
                }
            }
            cursor = cursor.max(range.end);
        }
        if out.text.len() <= max_bytes {
            return out.text;
        }
        if windows.len() > 1 {
            windows.pop();
        } else if let Some(i) = primary
            && windows[0].end > i + 1
        {
            windows[0].end -= 1;
        } else {
            if anchor.end > max_bytes {
                out.text.drain(..anchor.start);
            }
            out.text.truncate(out.text.floor_char_boundary(max_bytes));
            return out.text;
        }
    }
}

fn path_separator(s: &str) -> Option<usize> {
    let drive =
        matches!(s.as_bytes(), [letter, b':', b'\\' | b'/', ..] if letter.is_ascii_alphabetic());
    let start = if drive { 2 } else { 0 };
    s[start..].find(':').map(|i| start + i)
}

fn diagnostic_path(line: &str) -> Option<&str> {
    let colon = path_separator(line)?;
    let path = &line[..colon];
    let number = line[colon + 1..].split(':').next()?;
    (!number.is_empty()
        && number.bytes().all(|b| b.is_ascii_digit())
        && path.contains(['/', '\\', '.'])
        && !path.contains(' '))
    .then_some(path)
}

fn extract_file_groups(folded_text: &str) -> Vec<(&str, Vec<&str>)> {
    let mut groups = Vec::new();
    let mut indices = std::collections::HashMap::new();
    let mut current = None;
    for line in folded_text.lines() {
        let header = if let Some(rest) = line.strip_prefix("=== Slice ") {
            let end = rest
                .rfind(":L")
                .or_else(|| path_separator(rest))
                .unwrap_or(rest.len());
            Some(rest[..end].trim())
        } else if let Some(rest) = line.strip_prefix("=== Outline ") {
            Some(
                rest.rsplit_once(" (")
                    .map_or_else(
                        || rest.strip_suffix(" ===").unwrap_or(rest),
                        |(path, _)| path,
                    )
                    .trim(),
            )
        } else if line.starts_with("=== ") {
            current = None;
            continue;
        } else {
            None
        };
        let mut destination = current;
        if let Some(path) = header
            .filter(|p| !p.is_empty())
            .or_else(|| diagnostic_path(line))
        {
            let idx = *indices.entry(path).or_insert_with(|| {
                groups.push((path, Vec::new()));
                groups.len() - 1
            });
            if header.is_some() {
                current = Some(idx);
                continue;
            }
            destination = Some(idx);
        }
        if let Some(idx) = destination {
            groups[idx].1.push(line);
        }
    }
    groups
}

fn build_bounded_summary(
    folded_text: &str,
    spill_meta: Option<(&str, usize)>,
    excerpts: &[olem_proto::SpillChunkView],
) -> String {
    let lines: Vec<&str> = folded_text.lines().collect();
    let mut top_sections: Vec<String> = Vec::new();
    let mut middle_sections: Vec<String> = Vec::new();
    let clip_rows = |rows: &[&str]| {
        rows.iter()
            .map(|l| clip_line(l, MAX_SINGLE_LINE_CHARS))
            .collect::<Vec<_>>()
            .join("\n")
    };

    if let Some((spill_id, total_chunks)) = spill_meta {
        top_sections.push(format!(
            r#"[Spill Summary] Stored {total_chunks} redacted chunks. Use olem_explore with {{"queries":[{{"kind":"spill","spill_id":"{spill_id}"}}]}}. Add query=..., offset=..., limit=... to the spill item to filter and page by chunk (offset starts at 0)."#
        ));
    }

    let first_error = lines
        .iter()
        .enumerate()
        .filter_map(|(i, l)| failure_anchor_priority(l).map(|p| (p, i)))
        .min()
        .map(|(_, i)| i);
    // File-list previews have their own lossless path contract. Diagnostic logs
    // already include locations, so avoid listing every affected file again.
    let preview_budget = FIREWALL_SUMMARY_TARGET_BYTES * 3 / 5;
    let diagnostics = if !diagnostics::may_contain_diagnostics(folded_text)
        || folded_text.contains("=== Slice ")
        || folded_text.contains("=== Outline ")
    {
        None
    } else {
        diagnostics::summary(&lines, first_error, preview_budget)
    };
    let file_groups = if diagnostics.is_some() {
        Vec::new()
    } else {
        extract_file_groups(folded_text)
    };
    if !file_groups.is_empty() {
        let mut skel = format!(
            "--- File Skeleton ({} files, lossless) ---",
            file_groups.len()
        );
        for (path, flines) in &file_groups {
            let _ = write!(skel, "\n  - {path} ({} lines)", flines.len());
        }
        top_sections.push(skel);
    }

    // U-shaped TOP priority: First error window (guaranteed locatable)
    let has_diagnostics = diagnostics.is_some();
    if let Some(summary) = diagnostics {
        top_sections.push(summary);
    } else if let Some(err_idx) = first_error {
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
        if file_groups.is_empty() && snippet.len() > preview_budget {
            top_sections.push(focus_failure_windows(folded_text, preview_budget));
        } else {
            top_sections.push(snippet.trim_end().to_string());
        }
    } else if !file_groups.is_empty() {
        // Fair per-file preview budget so file #1 never starves subsequent files!
        let top_bytes: usize = top_sections.iter().map(|s| s.len() + 2).sum();
        let preview_budget = FIREWALL_SUMMARY_TARGET_BYTES
            .saturating_sub(top_bytes)
            .saturating_sub(500);
        if preview_budget > 120 {
            let per_file_cap = (preview_budget / file_groups.len()).clamp(80, 700);
            let mut preview = String::from("--- Fair Per-File Previews ---");
            for (path, flines) in &file_groups {
                let mut file_buf = String::new();
                for l in flines {
                    let clipped = clip_line(l, MAX_SINGLE_LINE_CHARS);
                    if file_buf.len() + clipped.len() + 1 > per_file_cap {
                        break;
                    }
                    file_buf.push('\n');
                    file_buf.push_str(&clipped);
                }
                if !file_buf.is_empty() {
                    let _ = write!(preview, "\n[{path}]{file_buf}");
                }
            }
            middle_sections.push(preview);
        }
    } else {
        let head = clip_rows(&lines[..lines.len().min(20)]);
        let head = &head[..head.floor_char_boundary(preview_budget)];
        top_sections.push(format!("--- Head ---\n{head}"));
    }

    // MIDDLE: Top RRF matched chunks from FTS5
    if !excerpts.is_empty() {
        let mut rrf_sec = String::from("--- Relevant FTS5 RRF Excerpts ---\n");
        for ch in excerpts {
            let clipped = clip_long_lines_cow(&ch.content, MAX_SINGLE_LINE_CHARS);
            rrf_sec.push_str(&format!(
                "[chunk {} | rrf={:.4}]\n{}\n",
                ch.chunk_index,
                ch.score,
                &clipped[..clipped.floor_char_boundary(700)]
            ));
        }
        middle_sections.push(rrf_sec.trim_end().to_string());
    }

    // Keep the final suite result even when earlier suites filled the preview.
    let mut test_lines = Vec::new();
    for &line in &lines {
        let result = contains_ascii_ignore_case(line, b"test result:");
        if test_lines.len() == 6 {
            if result {
                test_lines[5] = line;
            }
        } else if result
            || contains_ascii_ignore_case(line, b" ... failed")
            || starts_with_ascii_ignore_case(line.trim_start(), b"failures:")
        {
            test_lines.push(line);
        }
    }
    let bottom = if !test_lines.is_empty() {
        Some(format!(
            "--- Associated Tests & Summary ---\n{}",
            clip_rows(&test_lines)
        ))
    } else if lines.len() > 10 {
        Some(format!(
            "--- Tail ---\n{}",
            clip_rows(&lines[lines.len() - 6..])
        ))
    } else {
        None
    };

    // Fit grouped diagnostics in one MCP preview so the renderer never counts
    // examples and search excerpts a second time. File lists retain all paths.
    let budget = if has_diagnostics {
        VERIFY_FAILURE_PREVIEW_BYTES
    } else {
        FIREWALL_SUMMARY_TARGET_BYTES
    };
    let top_bytes =
        top_sections.iter().map(String::len).sum::<usize>() + top_sections.len().saturating_sub(1);
    let bottom = bottom.map(|mut text| {
        if file_groups.is_empty() {
            let available = budget.saturating_sub(top_bytes + 2);
            let start = text.ceil_char_boundary(text.len().saturating_sub(available));
            text.drain(..start);
        }
        text
    });
    let frame_bytes = top_bytes + bottom.as_ref().map_or(0, |b| b.len() + 2);
    let mut middle = middle_sections.join("\n");
    let available = budget.saturating_sub(frame_bytes + 2);
    if middle.len() > available {
        let end = if available < 64 {
            0
        } else {
            middle.floor_char_boundary(available)
        };
        middle.truncate(middle[..end].trim_end().len());
    }
    let previews = if middle.is_empty() {
        Vec::new()
    } else {
        vec![middle]
    };
    order_u_shaped(top_sections, previews, bottom.into_iter().collect())
}

/// U-shaped attention ordering: places highest-priority items at the top,
/// medium-priority context in the middle, and action/test checklist items at the bottom.
pub fn order_u_shaped(top: Vec<String>, middle: Vec<String>, bottom: Vec<String>) -> String {
    [top, middle, bottom]
        .into_iter()
        .filter(|group| !group.is_empty())
        .map(|group| group.join("\n"))
        .collect::<Vec<_>>()
        .join("\n\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tiny_groups_keep_their_content_when_a_notice_would_be_longer() {
        for input in [
            "PASS a",
            "ok\nok",
            "✓ a\n✓ b",
            "Compiling a",
            "Checking a\nChecking b",
        ] {
            let log = redact_and_fold_log(input);
            assert_eq!(log.text, input);
            assert_eq!(log.folded_bytes, input.len());
            assert_eq!((log.folded_noise_lines, log.folded_pass_lines), (0, 0));
        }
        let input = format!(
            "{}PASS a\nerror: oops\nx\nx",
            "Compiling item v1.2.3\n".repeat(30)
        );
        let log = redact_and_fold_log(&input);
        assert_eq!(log.folded_noise_lines, 30);
        assert!(
            log.text.ends_with("PASS a\nerror: oops\nx\nx"),
            "{}",
            log.text
        );
        assert_eq!(log.folded_bytes, log.text.len());
        assert!(log.folded_bytes < input.len());
    }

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
    fn diagnostic_paths_keep_spaces_and_line_like_fragments() {
        let log = concat!(
            "=== Slice src/ledger:L12.rs:L3-L5 (3L, rev=123) ===\nbody\n",
            "=== Outline src/service team (v2)/ledger.rs (Rust, 9L) ===\nsymbol\n",
            "D:\\workspace\\ledger.rs:19: failure\n"
        );
        let summary = build_bounded_summary(log, None, &[]);
        for path in [
            "src/ledger:L12.rs",
            "src/service team (v2)/ledger.rs",
            r"D:\workspace\ledger.rs",
        ] {
            assert!(
                summary.contains(&format!("  - {path} (1 lines)")),
                "{summary}"
            );
        }
    }

    #[test]
    fn log_headings_do_not_hide_later_failures() {
        let log = format!(
            "$ check\n--- Diagnostics ---\n\n{}error: critical failure\n{}",
            "initializing\n".repeat(80),
            "cleanup\n".repeat(80)
        );
        assert!(focus_failure_windows(&log, 300).contains("error: critical failure"));
    }

    #[test]
    fn summary_keeps_multibyte_failure_logs_within_budget() {
        let long = (0..30)
            .map(|i| format!("{} {i}\n", "明".repeat(350)))
            .collect::<String>();
        let log =
            format!("{long}error[E0308]: mismatched types\n{long}test result: FAILED. 1 failed\n");
        let summary = build_bounded_summary(&log, Some(("sp-1", 30)), &[]);
        assert!(
            summary.len() <= FIREWALL_SUMMARY_TARGET_BYTES,
            "{} bytes",
            summary.len()
        );
        assert!(summary.contains("sp-1"));
        assert!(summary.contains("error[E0308]: mismatched types"));
        assert!(summary.ends_with("test result: FAILED. 1 failed"));
    }

    #[test]
    fn long_multibyte_context_cannot_displace_the_failure_from_mcp_output() {
        let mut log = format!("{}\n", "明".repeat(360)).repeat(20);
        log.push_str("error[E0308]: mismatched types\n");
        log.push_str(&"following text\n".repeat(50));
        let focused = focus_failure_windows(&log, 3000);
        assert!(focused.len() <= 3000);
        assert!(focused.contains("error[E0308]: mismatched types"));
    }

    #[test]
    fn carriage_return_after_a_password_prompt_does_not_detach_the_value() {
        let log = concat!(
            "31%\rpassword=\rhidden_test_value\n",
            "Authorization: Bearer\r\rhidden_test_value\n",
            "command --api-key \rhidden_test_value\n68%\rcomplete\n",
        );
        let report = redact_and_fold_log(log);
        assert!(!report.text.contains("hidden_test_value"));
        assert!(report.text.ends_with("complete"));
    }

    #[test]
    fn log_colors_cannot_split_credential_keys_or_hide_later_failures() {
        let log = concat!(
            "pass\x1b[38:5:123mword=showcase_secret\x1b[0m\n",
            "\x1b]0;unfinished title\nerror: final diagnostic\n",
        );
        let report = redact_and_fold_log(log);
        assert!(!report.text.contains("showcase_secret"), "{}", report.text);
        assert!(report.text.contains("error: final diagnostic"));
    }

    #[test]
    fn a_passing_crate_cannot_displace_the_final_failing_test_result() {
        let mut body = "test result: ok. 8 passed; 0 failed\n".to_owned();
        for n in 0..10 {
            let _ = writeln!(body, "test suite::check_{n} ... FAILED");
        }
        body.push_str(&"run with backtrace for details\n".repeat(300));
        body.push_str("test result: FAILED. 2 passed; 10 failed\n");
        let summary = build_bounded_summary(&body, None, &[]);
        assert!(
            summary.ends_with("test result: FAILED. 2 passed; 10 failed"),
            "{summary}"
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
            next_offset: Some(2),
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
        let summary =
            build_bounded_summary(&body, Some((&rrf.spill_id, rrf.total_chunks)), &rrf.chunks);
        assert!(summary.contains(r#"{"queries":[{"kind":"spill","spill_id":"sp-1"}]}"#));
        assert!(summary.contains("query=..., offset=..., limit=..."));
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

    #[test]
    fn clip_long_line_matches_reference_across_ascii_and_utf8() {
        fn ref_clip(line: &str, max_chars: usize) -> String {
            if line.len() <= max_chars || max_chars < 64 {
                return line.to_owned();
            }
            let char_count = line.chars().count();
            if char_count <= max_chars {
                return line.to_owned();
            }
            let head_chars = (max_chars * 55) / 100;
            let tail_chars = max_chars.saturating_sub(head_chars).saturating_sub(28);
            let clipped = char_count.saturating_sub(head_chars + tail_chars);
            let head: String = line.chars().take(head_chars).collect();
            let tail: String = line
                .chars()
                .skip(char_count.saturating_sub(tail_chars))
                .collect();
            format!("{head} ...[clipped {clipped} chars]... {tail}")
        }

        let ascii = "abcdefghij".repeat(500);
        let utf8 = "测试🌍データ".repeat(200);
        let short = "short line";
        for s in [short, ascii.as_str(), utf8.as_str()] {
            assert_eq!(clip_long_line(s, 360), ref_clip(s, 360));
            assert_eq!(clip_long_line(s, 100), ref_clip(s, 100));
            assert_eq!(clip_long_line(s, 64), ref_clip(s, 64));
        }
        let multi = format!("ok\n{ascii}\n{utf8}\nend");
        let clipped = clip_long_lines_cow(&multi, 360);
        assert!(clipped.contains("...[clipped "));
        assert!(clipped.starts_with("ok\n") && clipped.ends_with("\nend"));
    }
}
