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
    use crate::redact::redact_secrets_keep_lines;

    struct HeadFile {
        raw: Vec<String>,
        whole_file_redacted: Option<Vec<String>>,
    }

    impl HeadFile {
        fn new(text: &str) -> Self {
            let raw: Vec<String> = text.lines().map(str::to_string).collect();
            let whole_file_redacted = (text.len() <= WHOLE_FILE_MAX_BYTES)
                .then(|| {
                    let (redacted, _) = redact_secrets_keep_lines(&raw.join("\n"));
                    redacted.split('\n').map(str::to_string).collect::<Vec<_>>()
                })
                .filter(|r| r.len() == raw.len());
            Self {
                raw,
                whole_file_redacted,
            }
        }

        fn redact_match(&self, line_no: usize, text: &str) -> Option<String> {
            if !text.starts_with(|c: char| c.is_whitespace() || c == '-') {
                return None;
            }
            if line_no == 0 || line_no > self.raw.len() {
                return None;
            }
            if let Some(redacted) = &self.whole_file_redacted {
                let safe = redacted.get(line_no - 1)?;
                return (safe != &self.raw[line_no - 1]).then(|| safe.clone());
            }
            redact_line_in_context(&self.raw, line_no, WINDOW_CONTEXT_LINES)
        }
    }

    fn assert_matches_head(name: &str, text: &str) -> usize {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("notes.txt"), text).unwrap();
        let mut redactor = ContextRedactor::new();
        let head = HeadFile::new(text);
        let lines: Vec<&str> = text.lines().collect();
        let mut redacted = 0;
        for line_no in (0..=lines.len() + 1).filter(|n| *n < 150 || n + 150 > lines.len()) {
            let line = lines.get(line_no.wrapping_sub(1)).copied().unwrap_or(" x");
            let got = redactor.redact_match(dir.path(), "notes.txt", line_no, line);
            assert_eq!(
                got,
                head.redact_match(line_no, line),
                "{name} line {line_no}: {line:?}"
            );
            redacted += usize::from(got.is_some());
        }
        redacted
    }

    #[test]
    fn redact_match_agrees_with_head_line_model() {
        let key_body = "  MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj\n";
        let truncated_key = format!(
            "intro\n  -----BEGIN PRIVATE KEY-----\n{}",
            key_body.repeat(100)
        );
        let huge = format!(
            "{}db:\n  password: |\n    hunter2-line-one\n\n    hunter2-line-two\n  port: 5432\n{}",
            " filler line without anything sensitive in it\n".repeat(12_000),
            key_body.repeat(3),
        );
        let cases = [
            ("truncated_pem", truncated_key.as_str()),
            ("oversized_window", huge.as_str()),
            (
                "pem",
                "  -----BEGIN RSA PRIVATE KEY-----\n  MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n  -----END RSA PRIVATE KEY----- kept\n after\n",
            ),
            (
                "yaml",
                "config:\n  password: |\n    hunter2-line-one\n\n    hunter2-line-two\n  api_token:\n    - first-list-secret\n    - second-list-secret\n  secret_key:\n  port: 5432\n",
            ),
            (
                "bearer",
                " Authorization: Bearer\n   abcdefghijklmnopqrstuvwxyz012345\n tail line\n",
            ),
            (
                "xml",
                " <property\n   name=\"db.password\"\n   value=\"LEAKED-value-12345\"/>\n <password>\n   multi-line-secret-value\n </password>\n",
            ),
            (
                "kv_last_line",
                " user = admin\n password = hunter2secretvalue\n",
            ),
            (
                "key_last_line",
                " name: x\n  client_secret: >-\n    only-secret-line\n",
            ),
            ("empty", ""),
            ("blank_tail", " token: |\n   abcdefghijklmnop\n\n\n"),
        ];
        let mut redacted = 0;
        for (name, text) in cases {
            for crlf in [false, true] {
                for trailing_newline in [true, false] {
                    let mut text = text.to_string();
                    if !trailing_newline && text.ends_with('\n') {
                        text.pop();
                    }
                    if crlf {
                        text = text.replace('\n', "\r\n");
                    }
                    redacted += assert_matches_head(
                        &format!("{name} crlf={crlf} nl={trailing_newline}"),
                        &text,
                    );
                }
            }
        }
        assert!(redacted > 400, "{redacted}");
    }

    #[test]
    fn truncated_key_without_trailing_newline_stays_redacted_past_the_window() {
        let dir = tempfile::tempdir().unwrap();
        let body = "  MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj";
        let text = format!(
            "  -----BEGIN PRIVATE KEY-----\n{}",
            vec![body; 100].join("\n")
        );
        std::fs::write(dir.path().join("notes.txt"), &text).unwrap();
        let mut redactor = ContextRedactor::new();
        for line_no in [2, 70, 101] {
            let safe = redactor.redact_match(dir.path(), "notes.txt", line_no, body);
            assert!(
                safe.is_some_and(|s| !s.contains("MIIEvQ")),
                "line {line_no}"
            );
        }
    }
}
