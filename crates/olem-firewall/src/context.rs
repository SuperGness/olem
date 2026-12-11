use crate::redact::{redact_line_in_context, redact_secrets_keep_lines_cow};
use olem_proto::{DecodedFile, GrammarId};
use std::collections::HashMap;
use std::path::Path;

const WHOLE_FILE_MAX_BYTES: usize = 512 * 1024;
const WINDOW_CONTEXT_LINES: usize = 64;
const PRIVATE_KEY_SCAN_MAX_LINES: usize = 200;

struct LineView {
    text: String,
    ranges: Vec<std::ops::Range<usize>>,
}

impl LineView {
    fn new(text: String) -> Self {
        let ranges = text
            .lines()
            .map(|line| {
                let start = line.as_ptr() as usize - text.as_ptr() as usize;
                start..start + line.len()
            })
            .collect();
        Self { text, ranges }
    }

    fn line(&self, index: usize) -> &str {
        &self.text[self.ranges[index].clone()]
    }
}

enum WholeFileRedaction {
    Clean,
    Redacted(LineView),
    WindowFallback,
}

struct CachedFile {
    raw: LineView,
    whole_file_redacted: WholeFileRedaction,
}

/// Per-request cache that redacts search-match lines in the context of their file, so values
/// belonging to multi-line secrets are caught without re-scanning the file for every match.
#[derive(Default)]
pub struct ContextRedactor {
    files: HashMap<String, Option<CachedFile>>,
}

impl ContextRedactor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Pre-seeds an already-decoded in-memory document so subsequent `redact_match` and
    /// `inside_private_key_block` calls never re-read the file from disk.
    pub fn seed_in_memory(&mut self, rel_path: &str, text: &str) {
        if self.files.contains_key(rel_path) {
            return;
        }
        let raw = LineView::new(text.to_string());
        let whole_file_redacted = if text.len() <= WHOLE_FILE_MAX_BYTES {
            let (redacted, count) = redact_secrets_keep_lines_cow(&raw.text);
            if count == 0 {
                WholeFileRedaction::Clean
            } else {
                let view = LineView::new(redacted.into_owned());
                if view.text.matches('\n').count() == raw.text.matches('\n').count() {
                    WholeFileRedaction::Redacted(view)
                } else {
                    WholeFileRedaction::WindowFallback
                }
            }
        } else {
            WholeFileRedaction::WindowFallback
        };
        self.files.insert(
            rel_path.to_string(),
            Some(CachedFile {
                raw,
                whole_file_redacted,
            }),
        );
    }

    /// Formats and redacts 1-based inclusive line range `start_line..=end_line` directly from
    /// an in-memory decoded document + `line_offsets` without touching the filesystem.
    pub fn redact_lines_in_memory(
        _rel_path: &str,
        text: &str,
        line_offsets: &[usize],
        start_line: usize,
        end_line: usize,
    ) -> String {
        use std::fmt::Write as _;
        const REDACTION_CONTEXT_LINES: usize = 128;
        let line_at = |idx: usize| -> Option<&str> {
            let start = *line_offsets.get(idx)?;
            let end = line_offsets.get(idx + 1).copied().unwrap_or(text.len());
            text[start..end].lines().next()
        };
        let win_start = start_line.saturating_sub(1).saturating_sub(REDACTION_CONTEXT_LINES);
        let win_end = end_line
            .saturating_add(REDACTION_CONTEXT_LINES)
            .min(line_offsets.len());
        let window_text = (win_start.min(win_end)..win_end)
            .filter_map(line_at)
            .collect::<Vec<_>>()
            .join("\n");
        let (safe_window, _) = crate::redact::redact_secrets_keep_lines(&window_text);
        let safe_lines: Vec<&str> = safe_window.split('\n').collect();
        let aligned = safe_lines.len() == win_end.saturating_sub(win_start.min(win_end));
        let mut numbered = String::new();
        for lineno in start_line..=end_line {
            let Some(raw_line) = line_at(lineno.saturating_sub(1)) else {
                break;
            };
            if aligned {
                let safe_line = safe_lines[lineno - 1 - win_start];
                let _ = writeln!(numbered, "{lineno}|{safe_line}");
            } else {
                let safe_line = crate::redact::redact_secrets(raw_line).0;
                let _ = writeln!(numbered, "{lineno}|{safe_line}");
            }
        }
        numbered.trim_end().to_string()
    }

    fn file(&mut self, root: &Path, rel_path: &str) -> Option<&mut CachedFile> {
        self.files
            .entry(rel_path.to_string())
            .or_insert_with(|| {
                let bytes = std::fs::read(root.join(rel_path)).ok()?;
                let text = DecodedFile::decode_text(&bytes);
                let raw = LineView::new(text);
                let whole_file_redacted = if bytes.len() <= WHOLE_FILE_MAX_BYTES {
                    let (redacted, count) = redact_secrets_keep_lines_cow(&raw.text);
                    if count == 0 {
                        WholeFileRedaction::Clean
                    } else {
                        let view = LineView::new(redacted.into_owned());
                        if view.text.matches('\n').count() == raw.text.matches('\n').count() {
                            WholeFileRedaction::Redacted(view)
                        } else {
                            WholeFileRedaction::WindowFallback
                        }
                    }
                } else {
                    WholeFileRedaction::WindowFallback
                };
                Some(CachedFile {
                    raw,
                    whole_file_redacted,
                })
            })
            .as_mut()
    }

    /// Returns replacement text for a match line that the per-line pass left unchanged but whose
    /// file context marks it as part of a secret. Cheap gates run before the file is touched.
    pub fn redact_match(
        &mut self,
        root: &Path,
        rel_path: &str,
        line_no: usize,
        text: &str,
    ) -> Option<String> {
        if !text.starts_with(|c: char| c.is_whitespace() || c == '-')
            || GrammarId::from_path(Path::new(rel_path)) != GrammarId::PlainText
        {
            return None;
        }
        let file = self.file(root, rel_path)?;
        if line_no == 0 || line_no > file.raw.ranges.len() {
            return None;
        }
        match &file.whole_file_redacted {
            WholeFileRedaction::Clean => return None,
            WholeFileRedaction::Redacted(redacted) => {
                // A redaction that blanks an unterminated final line leaves one line fewer.
                let safe = redacted
                    .ranges
                    .get(line_no - 1)
                    .map_or("", |r| &redacted.text[r.clone()]);
                return (safe != file.raw.line(line_no - 1)).then(|| safe.to_string());
            }
            WholeFileRedaction::WindowFallback => {}
        }
        let start = line_no.saturating_sub(WINDOW_CONTEXT_LINES + 1);
        let lines: Vec<&str> = (start..line_no).map(|i| file.raw.line(i)).collect();
        redact_line_in_context(&lines, lines.len(), WINDOW_CONTEXT_LINES)
    }

    /// True when `line_no` sits inside a `-----BEGIN … PRIVATE KEY-----` block (scanning up to
    /// 200 lines upward before any `-----END`).
    pub fn inside_private_key_block(
        &mut self,
        root: &Path,
        rel_path: &str,
        line_no: usize,
    ) -> bool {
        let Some(file) = self.file(root, rel_path) else {
            return false;
        };
        if line_no == 0 || line_no > file.raw.ranges.len() {
            return false;
        }
        for i in (0..line_no - 1).rev().take(PRIVATE_KEY_SCAN_MAX_LINES) {
            let l = file.raw.line(i);
            if l.contains("-----END") {
                return false;
            }
            if l.contains("-----BEGIN") && l.contains("PRIVATE KEY-----") {
                return true;
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn in_memory_context_redaction_catches_pem_without_disk_read() {
        let mut r = ContextRedactor::new();
        let body = "  MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj";
        let text = format!("  -----BEGIN PRIVATE KEY-----\n{body}\n");
        r.seed_in_memory("notes.txt", &text);
        let safe = r.redact_match(Path::new("/nonexistent"), "notes.txt", 2, body);
        assert!(safe.is_some_and(|s| !s.contains("MIIEvQ")));
        assert!(r.inside_private_key_block(Path::new("/nonexistent"), "notes.txt", 2));
    }
}
