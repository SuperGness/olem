use olem_proto::redact::{is_pem_continuation_line, redact_secrets_keep_lines_cow};
use olem_proto::{DecodedFile, ExploreResultItem, GrammarId};
use std::collections::HashMap;
use std::path::Path;

// Keep only changed lines. A large file can have one secret far from its key.
#[derive(Default)]
struct FileRedactions {
    replacements: HashMap<usize, String>,
    private_key_lines: Vec<usize>,
}

impl FileRedactions {
    fn new(text: &str) -> Self {
        let (safe, count) = redact_secrets_keep_lines_cow(text);
        let mut file = Self::default();
        if count == 0 && !text.contains("PRIVATE KEY-----") {
            return file;
        }
        let mut inside_until = 0;
        for (i, (raw, safe)) in text.split('\n').zip(safe.split('\n')).enumerate() {
            let line = i + 1;
            if raw != safe {
                file.replacements
                    .insert(line, safe.trim_end_matches('\r').to_owned());
            }
            if line <= inside_until {
                file.private_key_lines.push(line);
            }
            if raw.contains("-----END") {
                inside_until = 0;
            } else if raw.contains("-----BEGIN") && raw.contains("PRIVATE KEY-----") {
                inside_until = line + 200;
            }
        }
        file
    }
}

/// Per-request cache that redacts search-match lines in the context of their file, so values
/// belonging to multi-line secrets are caught without re-scanning the file for every match.
#[derive(Default)]
pub struct ContextRedactor {
    files: HashMap<String, FileRedactions>,
    unavailable: std::collections::HashSet<String>,
}

fn context_cache_key(rel_path: &str) -> String {
    if cfg!(windows) {
        rel_path
            .replace('\\', "/")
            .trim_start_matches("./")
            .to_ascii_lowercase()
    } else {
        rel_path.trim_start_matches("./").to_owned()
    }
}

fn needs_context(path: &str, text: &str) -> bool {
    let stripped = text
        .strip_prefix(['+', '-'])
        .unwrap_or(text)
        .trim();
    let grammar = GrammarId::from_path(Path::new(path));
    let block_format = matches!(
        grammar,
        GrammarId::Markdown
            | GrammarId::Json
            | GrammarId::Yaml
            | GrammarId::Toml
            | GrammarId::PlainText
    );
    let patch_path = Path::new(path)
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("diff") || ext.eq_ignore_ascii_case("patch"));
    // A clipped search hit can start in the middle of a credential assignment,
    // a PEM body, or a diff-added secret line.
    if text.starts_with('…')
        || (block_format && text.starts_with(['-', '+']))
        || (patch_path && text.starts_with(['+', '-']))
        || is_base64_key_body_text(stripped)
        || is_short_pem_tail(stripped)
        || is_wrapped_secret_candidate(stripped)
        || ((stripped.starts_with("Proc-Type:") || stripped.starts_with("DEK-Info:"))
            && is_pem_continuation_line(stripped))
    {
        return true;
    }
    // Indented continuation values are meaningful in block-oriented formats.
    // Ordinary code indentation is excluded to avoid reading the whole file for every hit.
    block_format && text.starts_with(|c: char| c.is_whitespace())
}

fn is_short_pem_tail(text: &str) -> bool {
    text.len() >= 4
        && text.ends_with('=')
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
}

fn is_wrapped_secret_candidate(text: &str) -> bool {
    text.len() >= 16
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/=_-.~".contains(&b))
}

fn is_base64_key_body_text(text: &str) -> bool {
    let t = text.trim();
    t.len() >= 40
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}

impl ContextRedactor {
    /// Redact search output and use the owning document to recognize partial private keys.
    /// `prepare` returns `Ok(false)` when file context is unavailable (fail closed on that match);
    /// returning `Err` aborts the search (deadline or cancellation).
    pub fn redact_search_item(
        &mut self,
        root: &Path,
        item: &mut ExploreResultItem,
        mut prepare: impl FnMut(&mut Self, &str) -> anyhow::Result<bool>,
    ) -> anyhow::Result<()> {
        match item {
            ExploreResultItem::Matches { matches, .. } => {
                for m in matches {
                    let (text, changed) = crate::redact_secrets_cow(&m.text);
                    if let std::borrow::Cow::Owned(safe) = text {
                        m.text = safe;
                    }
                    if changed == 0 && needs_context(&m.path, &m.text) {
                        // One unreadable file can own many matches; read and report it once.
                        let key = context_cache_key(&m.path);
                        if self.unavailable.contains(&key) {
                            m.text = crate::REDACTED_MARKER.to_owned();
                            continue;
                        }
                        if !prepare(self, &m.path)? {
                            self.unavailable.insert(key);
                            m.text = crate::REDACTED_MARKER.to_owned();
                            continue;
                        }
                        let file = match self.file(root, &m.path) {
                            Ok(file) => file,
                            Err(err) => {
                                olem_proto::log_daemon_event(
                                    "warn",
                                    "redact_search_item",
                                    &format!("path={}: {err}", m.path),
                                );
                                self.unavailable.insert(key);
                                m.text = crate::REDACTED_MARKER.to_owned();
                                continue;
                            }
                        };
                        if let Some(safe) = file.replacements.get(&m.line) {
                            m.text = if m.text.starts_with('…') {
                                crate::REDACTED_MARKER.to_owned()
                            } else {
                                safe.clone()
                            };
                        } else if is_base64_key_body_text(
                            m.text.strip_prefix(['+', '-']).unwrap_or(&m.text),
                        ) && file.private_key_lines.binary_search(&m.line).is_ok()
                        {
                            m.text = crate::REDACTED_MARKER.to_owned();
                        }
                    }
                }
            }
            ExploreResultItem::Outlines { outlines } => {
                for symbol in outlines.iter_mut().flat_map(|o| &mut o.symbols) {
                    if let std::borrow::Cow::Owned(safe) =
                        crate::redact_secrets_cow(&symbol.signature).0
                    {
                        symbol.signature = safe;
                    }
                }
            }
            ExploreResultItem::Git {
                output: text,
                file: Some(_),
                ..
            } => {
                if let std::borrow::Cow::Owned(safe) = redact_secrets_keep_lines_cow(text).0 {
                    *text = safe;
                }
            }
            ExploreResultItem::Git { output: text, .. }
            | ExploreResultItem::Svn { output: text, .. }
            | ExploreResultItem::Error { message: text, .. }
            | ExploreResultItem::Spilled { summary: text, .. }
            | ExploreResultItem::Note { text } => {
                if let std::borrow::Cow::Owned(safe) = crate::redact_secrets_cow(text).0 {
                    *text = safe;
                }
            }
            _ => {}
        }
        Ok(())
    }

    pub fn new() -> Self {
        Self::default()
    }

    /// Pre-seeds an already-decoded in-memory document so subsequent `redact_match` and
    /// `inside_private_key_block` calls never re-read the file from disk.
    pub fn seed_in_memory(&mut self, rel_path: &str, text: &str) {
        self.files
            .entry(context_cache_key(rel_path))
            .or_insert_with(|| FileRedactions::new(text));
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
        let end_line = end_line.min(line_offsets.len());
        if start_line == 0 || start_line > end_line {
            return String::new();
        }
        let first = start_line - 1;
        // A YAML value, PEM body or wrapped bearer token can span more than one window.
        let window_start = (0..first)
            .rev()
            .find(|&i| {
                let line = text[line_offsets[i]..line_offsets[i + 1]].trim_end();
                !line.starts_with(|c: char| c.is_whitespace() || c == '-' || c == '+')
                    && !is_pem_continuation_line(line)
            })
            .unwrap_or(0)
            .min(first.saturating_sub(REDACTION_CONTEXT_LINES));
        let after = |index| line_offsets.get(index).copied().unwrap_or(text.len());
        let window_end = after(end_line.saturating_add(REDACTION_CONTEXT_LINES));
        let raw = &text[line_offsets[window_start]..window_end];
        let (safe, _) = redact_secrets_keep_lines_cow(raw.strip_suffix('\n').unwrap_or(raw));
        let mut numbered =
            String::with_capacity(after(end_line) - line_offsets[first] + (end_line - first) * 8);
        let visible = safe.split('\n').skip(first - window_start);
        for (lineno, line) in (start_line..=end_line).zip(visible) {
            let _ = writeln!(numbered, "{lineno}|{}", line.trim_end_matches('\r'));
        }
        numbered.pop();
        numbered
    }

const MAX_CONTEXT_REDACT_FILE_BYTES: u64 = 32 * 1024 * 1024;

    fn file(&mut self, root: &Path, rel_path: &str) -> std::io::Result<&FileRedactions> {
        let entry = self.files.entry(context_cache_key(rel_path));
        Ok(match entry {
            std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::hash_map::Entry::Vacant(e) => {
                let bytes = olem_proto::read_regular_file_bounded(
                    &root.join(rel_path),
                    Self::MAX_CONTEXT_REDACT_FILE_BYTES,
                )?;
                e.insert(FileRedactions::new(&DecodedFile::decode_text(&bytes)))
            }
        })
    }

    /// Return the safe replacement when a stand-alone match hides its credential context.
    pub fn redact_match(
        &mut self,
        root: &Path,
        rel_path: &str,
        line_no: usize,
        text: &str,
    ) -> Option<String> {
        if !needs_context(rel_path, text) {
            return None;
        }
        match self.file(root, rel_path) {
            Ok(file) => file.replacements.get(&line_no).cloned(),
            Err(err) => {
                olem_proto::log_daemon_event(
                    "warn",
                    "redact_match",
                    &format!("path={rel_path}: {err}"),
                );
                Some(crate::REDACTED_MARKER.to_owned())
            }
        }
    }

    /// Whether a private key header is within the preceding 200 lines, with no end marker.
    pub fn inside_private_key_block(
        &mut self,
        root: &Path,
        rel_path: &str,
        line_no: usize,
    ) -> bool {
        match self.file(root, rel_path) {
            Ok(f) => f.private_key_lines.binary_search(&line_no).is_ok(),
            Err(err) => {
                olem_proto::log_daemon_event(
                    "warn",
                    "inside_private_key_block",
                    &format!("path={rel_path}: {err}"),
                );
                true
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn search_and_slices_hide_values_far_from_their_yaml_key() {
        let path = "service.yaml";
        let value = "  demo-password";
        let text = format!(
            "{}secret: |\n{}{value}\nport: 8000\n",
            "# filler\n".repeat(60000),
            "  payload\n".repeat(150)
        );
        let offsets = text
            .lines()
            .map(|line| line.as_ptr() as usize - text.as_ptr() as usize)
            .collect::<Vec<_>>();
        let target = offsets.len() - 1;
        let mut context = ContextRedactor::new();
        context.seed_in_memory(path, &text);
        let hit = context.redact_match(Path::new("."), path, target, value);
        let slice =
            ContextRedactor::redact_lines_in_memory(path, &text, &offsets, target, target + 1);
        assert!(hit.is_some_and(|s| !s.contains("demo-password")));
        assert!(!slice.contains("demo-password"), "{slice}");
        assert!(slice.ends_with("port: 8000"), "{slice}");
    }

    #[cfg(unix)]
    #[test]
    fn literal_backslashes_do_not_mix_redaction_contexts() {
        let mut context = ContextRedactor::new();
        context.seed_in_memory(
            "a/release.yml",
            "description: |\n  example-public-description\n",
        );
        context.seed_in_memory(
            r"a\release.yml",
            "password: |\n  example-private-description\n",
        );
        let hit = context.redact_match(
            Path::new("."),
            r"a\release.yml",
            2,
            "  example-private-description",
        );
        assert!(hit.is_some_and(|s| !s.contains("private")));
    }

    #[test]
    fn wrapped_bearer_keeps_the_lines_of_other_matches_aligned() {
        let text = "Bearer\nexampleValue1234567890\nfn after() {}";
        let lines = text
            .lines()
            .map(|line| line.as_ptr() as usize - text.as_ptr() as usize)
            .collect::<Vec<_>>();
        let safe = ContextRedactor::redact_lines_in_memory("notes.txt", text, &lines, 2, 3);
        assert!(!safe.contains("exampleValue"), "{safe}");
        assert!(safe.contains("3|fn after() {}"), "{safe}");
        let mut redactor = ContextRedactor::new();
        redactor.seed_in_memory("notes.txt", text);
        assert_eq!(
            redactor
                .redact_match(Path::new("."), "notes.txt", 2, "exampleValue1234567890")
                .as_deref(),
            Some(crate::REDACTED_MARKER)
        );
    }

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

    #[test]
    fn redact_lines_in_memory_preserves_trailing_whitespace_and_redacts_multiline_secret() {
        let doc = "fn a() {}   \ndb:\n  secret: |\n    top-secret-block-token\nfn b() {}\n";
        let mut offsets = vec![0];
        for (i, b) in doc.bytes().enumerate() {
            if b == b'\n' && i + 1 < doc.len() {
                offsets.push(i + 1);
            }
        }
        let clean_only = "line one   \nline two\n";
        let clean_offsets = vec![0, 12];
        assert_eq!(
            ContextRedactor::redact_lines_in_memory("a.rs", clean_only, &clean_offsets, 1, 2),
            "1|line one   \n2|line two"
        );
        let redacted = ContextRedactor::redact_lines_in_memory("cfg.yaml", doc, &offsets, 3, 5);
        assert!(!redacted.contains("top-secret-block-token"), "{redacted}");
        assert!(redacted.contains("5|fn b() {}"), "{redacted}");
    }

    #[test]
    fn context_redactor_catches_short_pem_tail_and_diff_added_secret() {
        let pem = "-----BEGIN PRIVATE KEY-----\n\
                   MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ\n\
                   9k3zQ8==\n\
                   -----END PRIVATE KEY-----\n";
        let pem_offsets = vec![0, 28, 79, 88];
        let out = ContextRedactor::redact_lines_in_memory("key.txt", pem, &pem_offsets, 3, 3);
        assert!(!out.contains("9k3zQ8=="), "{out}");
        assert!(needs_context("diff.patch", "+  s3cr3t99"));
        assert!(needs_context("config.toml", "9k3zQ8=="));
        assert!(needs_context("config.yaml", "  arbitrary continuation value"));
        assert!(!needs_context("lib.rs", "    let value = compute();"));
        assert!(needs_context("config.yaml", "- list-secret-value"));
        let short_pem = ["MIIEvQIBADAN", "BgkqhkiG9w0=="].concat();
        assert!(needs_context("main.rs", &short_pem));
        assert!(needs_context("main.rs", "exampleValue1234567890"));
        assert!(needs_context("notes.txt", "my_secret_bearer_token"));
        assert!(needs_context("notes.txt", "tok_live.1234567890abcdef"));
        assert!(needs_context("config.PATCH", "+ added-secret"));
    }

    #[test]
    fn context_redactor_fails_closed_on_oversized_and_missing_files() {
        let dir = olem_proto::TempDirGuard::new("olem-fw-ctx").unwrap();
        let big = dir.path().join("huge.txt");
        let f = std::fs::File::create(&big).unwrap();
        f.set_len(ContextRedactor::MAX_CONTEXT_REDACT_FILE_BYTES + 1)
            .unwrap();
        drop(f);
        let mut redactor = ContextRedactor::default();
        assert_eq!(
            redactor
                .redact_match(dir.path(), "huge.txt", 1, "my_secret_bearer_token")
                .as_deref(),
            Some(crate::REDACTED_MARKER)
        );
        assert!(redactor.inside_private_key_block(dir.path(), "missing.txt", 1));
    }

    #[test]
    fn redact_search_item_fails_closed_per_match_without_aborting_clean_matches() {
        use olem_proto::{ExploreResultItem, SearchMatch};
        let dir = olem_proto::TempDirGuard::new("olem-fw-ctx-search").unwrap();
        std::fs::write(
            dir.path().join("cfg.yaml"),
            "key: tok_live.1234567890abcdef\nother: safe_value\n",
        )
        .unwrap();
        let mut item = ExploreResultItem::Matches {
            query_index: 0,
            pattern: "token".to_owned(),
            total_matches: 4,
            count_truncated: false,
            matches: vec![
                SearchMatch {
                    path: "missing-dir/secret.yaml".to_owned(),
                    line: 1,
                    column: 1,
                    text: "tok_live.1234567890abcdef".to_owned(),
                    scope: None,
                },
                SearchMatch {
                    path: "cfg.yaml".to_owned(),
                    line: 2,
                    column: 1,
                    text: "other: safe_value".to_owned(),
                    scope: None,
                },
                SearchMatch {
                    path: "cfg.yaml".to_owned(),
                    line: 1,
                    column: 1,
                    text: "tok_live.1234567890abcdef".to_owned(),
                    scope: None,
                },
                SearchMatch {
                    path: "missing-on-disk.yaml".to_owned(),
                    line: 1,
                    column: 1,
                    text: "tok_live.1234567890abcdef".to_owned(),
                    scope: None,
                },
            ],
            files: Vec::new(),
            not_shown: Vec::new(),
        };
        let mut redactor = ContextRedactor::default();
        redactor
            .redact_search_item(dir.path(), &mut item, |_r, path| {
                if path.starts_with("missing-dir/") {
                    return Ok(false);
                }
                Ok(true)
            })
            .unwrap();
        let ExploreResultItem::Matches { matches, .. } = &item else {
            unreachable!()
        };
        assert_eq!(matches[0].text, crate::REDACTED_MARKER);
        assert_eq!(matches[1].text, "other: safe_value");
        assert_eq!(matches[2].text, "tok_live.1234567890abcdef");
        assert_eq!(matches[3].text, crate::REDACTED_MARKER);

        let err = redactor
            .redact_search_item(dir.path(), &mut item, |_r, _path| {
                anyhow::bail!("cancelled")
            })
            .unwrap_err();
        assert!(err.to_string().contains("cancelled"));
    }

    #[test]
    fn redact_search_item_asks_for_an_unavailable_file_once() {
        use olem_proto::{ExploreResultItem, SearchMatch};
        let hit = |line| SearchMatch {
            path: "gone.yaml".to_owned(),
            line,
            column: 1,
            text: "tok_live.1234567890abcdef".to_owned(),
            scope: None,
        };
        let dir = olem_proto::TempDirGuard::new("olem-fw-unavailable").unwrap();
        for prepared in [false, true] {
            let mut item = ExploreResultItem::Matches {
                query_index: 0,
                pattern: "tok".to_owned(),
                total_matches: 3,
                count_truncated: false,
                matches: vec![hit(1), hit(2), hit(3)],
                files: Vec::new(),
                not_shown: Vec::new(),
            };
            let mut calls = 0;
            ContextRedactor::default()
                .redact_search_item(dir.path(), &mut item, |_r, _path| {
                    calls += 1;
                    Ok(prepared)
                })
                .unwrap();
            let ExploreResultItem::Matches { matches, .. } = &item else {
                unreachable!()
            };
            assert_eq!(calls, 1);
            assert!(matches.iter().all(|m| m.text == crate::REDACTED_MARKER));
        }
    }
}
