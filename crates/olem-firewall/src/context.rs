use crate::redact::{redact_line_in_context, redact_secrets_keep_lines};
use olem_proto::{DecodedFile, GrammarId};
use std::collections::HashMap;
use std::path::Path;

const WHOLE_FILE_MAX_BYTES: usize = 512 * 1024;
const WINDOW_CONTEXT_LINES: usize = 64;
const PRIVATE_KEY_SCAN_MAX_LINES: usize = 200;

struct CachedFile {
    raw: Vec<String>,
    whole_file_redacted: Option<Vec<String>>,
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
                let text = DecodedFile::from_bytes(&bytes).text;
                let raw: Vec<String> = text.lines().map(str::to_string).collect();
                let whole_file_redacted = (bytes.len() <= WHOLE_FILE_MAX_BYTES)
                    .then(|| {
                        let (redacted, _) = redact_secrets_keep_lines(&raw.join("\n"));
                        redacted.split('\n').map(str::to_string).collect::<Vec<_>>()
                    })
                    .filter(|r| r.len() == raw.len());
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
        if line_no == 0 || line_no > file.raw.len() {
            return None;
        }
        if let Some(redacted) = &file.whole_file_redacted {
            let safe = redacted.get(line_no - 1)?;
            return (safe != &file.raw[line_no - 1]).then(|| safe.clone());
        }
        redact_line_in_context(&file.raw, line_no, WINDOW_CONTEXT_LINES)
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
        if line_no == 0 || line_no > file.raw.len() {
            return false;
        }
        for l in file.raw[..line_no - 1]
            .iter()
            .rev()
            .take(PRIVATE_KEY_SCAN_MAX_LINES)
        {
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
