use super::explore::{ExploreDocuments, ExploreFallbackBudget};
use super::*;
use crate::mcp::looks_like_regex;
use olem_proto::MatchScope;

const SCOPE_MAX_MATCHES: usize = 20;
const SCOPE_MAX_FILES: usize = 6;
const SCOPE_MAX_GROUPS: usize = 8;
const WIDEN_MAX_RESULTS: usize = 5;
const WIDEN_LISTED_MATCHES: usize = 5;
const WIDEN_MAX_TOTAL: usize = 20;
const SLICE_SCOPE_MAX_FILES: usize = 8;
const SIGNATURE_MAX_LINES: usize = 16;
const SIGNATURE_MAX_CHARS: usize = 240;

fn is_declaration_kind(kind: &str) -> bool {
    matches!(kind, "mod" | "imports" | "import")
}

fn innermost_scope(outline: &FileOutline, line: usize) -> Option<MatchScope> {
    outline
        .symbols
        .iter()
        .filter(|s| !is_declaration_kind(&s.kind) && s.start_line <= line && line <= s.end_line)
        .min_by_key(|s| (s.end_line - s.start_line, std::cmp::Reverse(s.start_line)))
        .map(|s| MatchScope {
            name: s.name.clone(),
            start_line: s.start_line,
            end_line: s.end_line,
        })
}

fn paren_delta(line: &str) -> i32 {
    line.chars().fold(0, |d, c| match c {
        '(' => d + 1,
        ')' => d - 1,
        _ => d,
    })
}

/// Joins a definition line whose parentheses open on the first line and close later into one
/// whitespace-normalised signature. `lines` starts at the definition line.
fn join_multiline_signature(lines: &[&str]) -> Option<String> {
    let mut depth = 0i32;
    for (i, line) in lines.iter().take(SIGNATURE_MAX_LINES).enumerate() {
        depth += paren_delta(line);
        if depth > 0 {
            continue;
        }
        let joined = lines[..=i]
            .iter()
            .map(|l| l.trim())
            .collect::<Vec<_>>()
            .join(" ")
            .replace("( ", "(")
            .replace(" )", ")")
            .replace(",)", ")");
        let joined = joined.trim_end();
        let joined = joined.strip_suffix('{').unwrap_or(joined).trim_end();
        return Some(match joined.char_indices().nth(SIGNATURE_MAX_CHARS) {
            Some((cut, _)) => format!("{}…", &joined[..cut]),
            None => joined.to_string(),
        });
    }
    None
}

const RELAX_ALL_OF_MAX_RESULTS: usize = 8;
const REGEX_ESCAPED: &str = "\\.+*?()|[]{}^$#&-~";

fn regex_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for c in s.chars() {
        if REGEX_ESCAPED.contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

fn is_code_identifier(w: &str) -> bool {
    w.len() >= 3
        && w.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ':' | '.'))
        && (w.contains('_') || w.contains("::") || w.chars().any(|c| c.is_ascii_uppercase()))
}

fn split_identifier_tokens(word: &str) -> Vec<String> {
    let mut tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut prev_lower = false;
    for c in word.chars() {
        if c == '_' || c == '-' {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
            prev_lower = false;
            continue;
        }
        if c.is_ascii_uppercase() && prev_lower && !cur.is_empty() {
            tokens.push(std::mem::take(&mut cur));
        }
        prev_lower = c.is_ascii_lowercase();
        cur.push(c);
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

fn all_of_pattern(tokens: &[String]) -> String {
    let lowered: Vec<String> = tokens
        .iter()
        .map(|t| regex_escape(&t.to_lowercase()))
        .collect();
    let mut perms: Vec<String> = Vec::new();
    permute_into(
        &mut Vec::new(),
        &mut (0..lowered.len()).collect::<Vec<_>>(),
        &lowered,
        &mut perms,
    );
    perms.join("|")
}

fn permute_into(
    cur: &mut Vec<usize>,
    remaining: &mut Vec<usize>,
    toks: &[String],
    out: &mut Vec<String>,
) {
    if remaining.is_empty() {
        out.push(
            cur.iter()
                .map(|&i| toks[i].as_str())
                .collect::<Vec<_>>()
                .join(".*"),
        );
        return;
    }
    for k in 0..remaining.len() {
        let idx = remaining.remove(k);
        cur.push(idx);
        permute_into(cur, remaining, toks, out);
        cur.pop();
        remaining.insert(k, idx);
    }
}

struct Relaxation {
    query: ExploreQuery,
    suffix: String,
    carry: bool,
}

fn with_regex_fields(q: &ExploreQuery, pattern: String, all_of: bool) -> Option<ExploreQuery> {
    let ExploreQuery::Lexical {
        path,
        glob,
        case_sensitive,
        word,
        output_mode,
        max_results,
        ..
    } = q
    else {
        return None;
    };
    Some(if all_of {
        ExploreQuery::Regex {
            pattern,
            path: path.clone(),
            glob: glob.clone(),
            case_sensitive: Some(false),
            word: None,
            output_mode: None,
            max_results: Some(RELAX_ALL_OF_MAX_RESULTS),
        }
    } else {
        ExploreQuery::Regex {
            pattern,
            path: path.clone(),
            glob: glob.clone(),
            case_sensitive: *case_sensitive,
            word: *word,
            output_mode: *output_mode,
            max_results: *max_results,
        }
    })
}

fn relax_lexical(q: &ExploreQuery) -> Option<Relaxation> {
    let ExploreQuery::Lexical { pattern, .. } = q else {
        return None;
    };
    if looks_like_regex(pattern) {
        return Some(Relaxation {
            query: with_regex_fields(q, pattern.clone(), false)?,
            suffix: "retried as regex".to_string(),
            carry: true,
        });
    }
    let words: Vec<&str> = pattern.split_whitespace().collect();
    let all_of = |tokens: Vec<String>| -> Option<Relaxation> {
        let suffix = format!(
            "showing lines containing all of: {} (case-insensitive)",
            tokens.join(", ")
        );
        Some(Relaxation {
            query: with_regex_fields(q, all_of_pattern(&tokens), true)?,
            suffix,
            carry: false,
        })
    };
    if words.len() >= 2 {
        if words.iter().all(|w| is_code_identifier(w)) {
            let joined = words
                .iter()
                .map(|w| regex_escape(w))
                .collect::<Vec<_>>()
                .join("|");
            return Some(Relaxation {
                query: with_regex_fields(q, joined, false)?,
                suffix: format!("showing lines matching any of: {}", words.join(", ")),
                carry: true,
            });
        }
        if words.len() <= 3 && words.iter().all(|w| w.len() >= 3) {
            return all_of(words.iter().map(|w| w.to_string()).collect());
        }
        return None;
    }
    let tokens = split_identifier_tokens(words.first()?);
    if (2..=3).contains(&tokens.len()) && tokens.iter().all(|t| t.len() >= 3) {
        return all_of(tokens);
    }
    None
}

fn scope_eligible(item: &ExploreResultItem) -> bool {
    let ExploreResultItem::Matches { matches, files, .. } = item else {
        return false;
    };
    if !files.is_empty() || matches.is_empty() || matches.len() > SCOPE_MAX_MATCHES {
        return false;
    }
    let distinct: HashSet<&str> = matches.iter().map(|m| m.path.as_str()).collect();
    distinct.len() <= SCOPE_MAX_FILES
}

fn restrictive_path(path: &Option<String>) -> Option<&str> {
    path.as_deref().filter(|p| !matches!(*p, "" | "." | "./"))
}

fn restricted_query_label(q: &ExploreQuery) -> Option<(ExploreQuery, String)> {
    let (path, glob) = match q {
        ExploreQuery::Lexical { path, glob, .. }
        | ExploreQuery::Regex { path, glob, .. }
        | ExploreQuery::Ast { path, glob, .. } => (path, glob),
        _ => return None,
    };
    let path_label = restrictive_path(path);
    let glob_label = glob.as_deref().filter(|g| !g.is_empty());
    if path_label.is_none() && glob_label.is_none() {
        return None;
    }
    let mut parts = Vec::new();
    if let Some(p) = path_label {
        parts.push(format!("path=\"{p}\""));
    }
    if let Some(g) = glob_label {
        parts.push(format!("glob=\"{g}\""));
    }
    let mut widened = q.clone();
    match &mut widened {
        ExploreQuery::Lexical {
            path,
            glob,
            max_results,
            ..
        }
        | ExploreQuery::Regex {
            path,
            glob,
            max_results,
            ..
        }
        | ExploreQuery::Ast {
            path,
            glob,
            max_results,
            ..
        } => {
            *path = None;
            *glob = None;
            *max_results = Some(WIDEN_MAX_RESULTS);
        }
        _ => {}
    }
    Some((widened, parts.join(" ")))
}

impl OlemEngine {
    /// Sets `SearchMatch::scope` to the innermost enclosing symbol for small content-mode result
    /// sets. Never fails the explore: any outline error leaves scopes unset.
    pub(super) async fn annotate_match_scopes(
        &self,
        root: &Path,
        results: &mut [ExploreResultItem],
        documents: &Arc<ExploreDocuments>,
    ) {
        let mut paths: BTreeSet<String> = BTreeSet::new();
        for item in results.iter() {
            if scope_eligible(item)
                && let ExploreResultItem::Matches { matches, .. } = item
            {
                paths.extend(matches.iter().map(|m| m.path.clone()));
            }
        }
        if paths.is_empty() {
            return;
        }
        let paths: Vec<String> = paths.into_iter().collect();
        let Ok((outlines, _)) = self.resolve_cached_outlines(root, &paths, documents).await else {
            return;
        };
        let by_path: HashMap<&str, &FileOutline> =
            outlines.iter().map(|o| (o.path.as_str(), o)).collect();

        let mut sig_jobs: Vec<(usize, usize, String, usize, usize)> = Vec::new();
        for (item_idx, item) in results.iter_mut().enumerate() {
            if !scope_eligible(item) {
                continue;
            }
            let ExploreResultItem::Matches { matches, .. } = item else {
                continue;
            };
            for m in matches.iter_mut() {
                m.scope = by_path
                    .get(m.path.as_str())
                    .and_then(|o| innermost_scope(o, m.line));
            }
            let groups: HashSet<(&str, &str, usize)> = matches
                .iter()
                .filter_map(|m| {
                    m.scope
                        .as_ref()
                        .filter(|s| m.line != s.start_line)
                        .map(|s| (m.path.as_str(), s.name.as_str(), s.start_line))
                })
                .collect();
            if groups.len() > SCOPE_MAX_GROUPS {
                for m in matches.iter_mut() {
                    if m.scope.as_ref().is_some_and(|s| m.line != s.start_line) {
                        m.scope = None;
                    }
                }
            }
            for (match_idx, m) in matches.iter().enumerate() {
                let Some(scope) = m.scope.as_ref() else {
                    continue;
                };
                if scope.start_line != m.line || paren_delta(&m.text) <= 0 {
                    continue;
                }
                sig_jobs.push((item_idx, match_idx, m.path.clone(), m.line, scope.end_line));
            }
        }
        if sig_jobs.is_empty() {
            return;
        }
        let docs = Arc::clone(documents);
        let Ok(patches) = self
            .run_explore_blocking(documents, move || {
                let mut patches = Vec::with_capacity(sig_jobs.len());
                for (item_idx, match_idx, path, line, end_line) in sig_jobs {
                    if docs.check_cancelled().is_err() {
                        break;
                    }
                    let Ok(document) = docs.get(Path::new(&path)) else {
                        continue;
                    };
                    let from = line.saturating_sub(1);
                    let to = end_line
                        .min(document.line_count())
                        .min(from + SIGNATURE_MAX_LINES);
                    if from >= to {
                        continue;
                    }
                    let window: Vec<&str> = (from..to).filter_map(|i| document.line(i)).collect();
                    if let Some(sig) = join_multiline_signature(&window) {
                        patches.push((item_idx, match_idx, redact_secrets(&sig).0));
                    }
                }
                patches
            })
            .await
        else {
            return;
        };
        for (item_idx, match_idx, new_text) in patches {
            if let Some(ExploreResultItem::Matches { matches, .. }) = results.get_mut(item_idx)
                && let Some(m) = matches.get_mut(match_idx)
            {
                m.text = new_text;
            }
        }
    }

    /// Sets `FileSliceResult::scope` on real slices that begin inside a symbol, so the header can
    /// name the enclosing definition. Any outline failure leaves scopes unset.
    pub(super) async fn annotate_slice_scopes(
        &self,
        root: &Path,
        results: &mut [ExploreResultItem],
        documents: &Arc<ExploreDocuments>,
    ) {
        let eligible = |s: &FileSliceResult| {
            !s.cache_hit
                && s.start_line > 1
                && !s.content.is_empty()
                && !s.content.starts_with("[Error]")
                && !s.content.starts_with("[Redirect]")
        };
        let mut paths: Vec<String> = Vec::new();
        for item in results.iter() {
            if let ExploreResultItem::Slices { slices } = item {
                for s in slices.iter().filter(|s| eligible(s)) {
                    if paths.len() < SLICE_SCOPE_MAX_FILES && !paths.contains(&s.path) {
                        paths.push(s.path.clone());
                    }
                }
            }
        }
        if paths.is_empty() {
            return;
        }
        let Ok((outlines, _)) = self.resolve_cached_outlines(root, &paths, documents).await else {
            return;
        };
        let by_path: HashMap<&str, &FileOutline> =
            outlines.iter().map(|o| (o.path.as_str(), o)).collect();
        for item in results.iter_mut() {
            let ExploreResultItem::Slices { slices } = item else {
                continue;
            };
            for s in slices.iter_mut().filter(|s| eligible(s)) {
                s.scope = by_path
                    .get(s.path.as_str())
                    .and_then(|o| innermost_scope(o, s.start_line))
                    .filter(|sc| sc.start_line < s.start_line && sc.end_line >= s.start_line + 3);
            }
        }
    }

    /// Retries zero-hit lexical queries in a relaxed form (regex, any-of, all-of tokens). Patches
    /// `results` in place and returns the effective queries (carry-over relaxations applied) plus
    /// `(query_index, note)` pairs.
    pub(super) async fn relax_zero_hit_lexical(
        &self,
        root: &Path,
        req_queries: &[ExploreQuery],
        results: &mut [(usize, ExploreResultItem)],
        documents: &Arc<ExploreDocuments>,
        fallback_budget: &Arc<ExploreFallbackBudget>,
    ) -> (Vec<ExploreQuery>, Vec<(usize, String)>) {
        let mut effective: Vec<ExploreQuery> = req_queries.to_vec();
        let mut relaxations: HashMap<usize, Relaxation> = HashMap::new();
        for (_, item) in results.iter() {
            let ExploreResultItem::Matches {
                query_index,
                total_matches: 0,
                files,
                matches,
                ..
            } = item
            else {
                continue;
            };
            if !files.is_empty() || !matches.is_empty() {
                continue;
            }
            if let Some(r) = req_queries.get(*query_index).and_then(relax_lexical) {
                relaxations.insert(*query_index, r);
            }
        }
        if relaxations.is_empty() {
            return (effective, Vec::new());
        }
        for (qi, r) in &relaxations {
            if r.carry {
                effective[*qi] = r.query.clone();
            }
        }

        let Some(_fb_guard) = fallback_budget.try_acquire(documents) else {
            return (effective, Vec::new());
        };
        let batch: Vec<(usize, ExploreQuery)> = relaxations
            .iter()
            .map(|(qi, r)| (*qi, r.query.clone()))
            .collect();
        let root_owned = root.to_path_buf();
        let active_ref = Arc::clone(&self.active_explore_scans);
        let scan_cancel = documents.scan_cancel();
        let run = self
            .run_explore_blocking(documents, move || {
                active_ref.fetch_add(1, Ordering::Relaxed);
                let res =
                    execute_explore_indexed_cancellable(&root_owned, &batch, scan_cancel.as_deref());
                active_ref.fetch_sub(1, Ordering::Relaxed);
                res
            })
            .await;
        let Ok(Ok(resp)) = run else {
            return (effective, Vec::new());
        };

        let mut notes = Vec::new();
        for item in resp.results {
            let ExploreResultItem::Matches {
                query_index,
                total_matches,
                ..
            } = &item
            else {
                continue;
            };
            let qi = *query_index;
            if *total_matches == 0 {
                continue;
            }
            let Some(r) = relaxations.get(&qi) else {
                continue;
            };
            let Some(slot) = results.iter_mut().find(|(idx, _)| *idx == qi) else {
                continue;
            };
            let ExploreResultItem::Matches {
                pattern: original, ..
            } = &slot.1
            else {
                continue;
            };
            let original = original.clone();
            let mut relaxed = item;
            if let ExploreResultItem::Matches { pattern, .. } = &mut relaxed {
                *pattern = original;
            }
            slot.1 = relaxed;
            notes.push((qi, format!("[q#{qi}: 0 literal matches; {}]", r.suffix)));
        }
        (effective, notes)
    }

    /// For path/glob-restricted queries that returned nothing, re-runs them unrestricted (one
    /// batched scan) and returns `(query_index, note, matches, total_matches)` for those with hits elsewhere.
    pub(super) async fn widen_zero_hit_queries(
        &self,
        root: &Path,
        req_queries: &[ExploreQuery],
        results: &[(usize, ExploreResultItem)],
        documents: &Arc<ExploreDocuments>,
        fallback_budget: &Arc<ExploreFallbackBudget>,
    ) -> Vec<(usize, String, Vec<SearchMatch>, usize)> {
        let mut widened: Vec<(usize, ExploreQuery)> = Vec::new();
        let mut labels: HashMap<usize, String> = HashMap::new();
        for (_, item) in results {
            let ExploreResultItem::Matches {
                query_index,
                total_matches: 0,
                files,
                matches,
                ..
            } = item
            else {
                continue;
            };
            if !files.is_empty() || !matches.is_empty() {
                continue;
            }
            if let Some(q) = req_queries.get(*query_index)
                && let Some((wq, label)) = restricted_query_label(q)
            {
                widened.push((*query_index, wq));
                labels.insert(*query_index, label);
            }
        }
        if widened.is_empty() {
            return Vec::new();
        }
        let Some(_fb_guard) = fallback_budget.try_acquire(documents) else {
            return Vec::new();
        };

        let root_owned = root.to_path_buf();
        let active_ref = Arc::clone(&self.active_explore_scans);
        let scan_cancel = documents.scan_cancel();
        let run = self
            .run_explore_blocking(documents, move || {
                active_ref.fetch_add(1, Ordering::Relaxed);
                let res = execute_explore_indexed_cancellable(
                    &root_owned,
                    &widened,
                    scan_cancel.as_deref(),
                );
                active_ref.fetch_sub(1, Ordering::Relaxed);
                res
            })
            .await;
        let Ok(Ok(resp)) = run else {
            return Vec::new();
        };

        let mut notes = Vec::new();
        for item in resp.results {
            let ExploreResultItem::Matches {
                query_index,
                total_matches,
                count_truncated,
                matches,
                ..
            } = item
            else {
                continue;
            };
            if total_matches == 0
                || total_matches > WIDEN_MAX_TOTAL
                || count_truncated
                || matches.is_empty()
            {
                continue;
            }
            let Some(label) = labels.get(&query_index) else {
                continue;
            };
            let listed: Vec<String> = matches
                .iter()
                .take(WIDEN_LISTED_MATCHES)
                .map(|m| format!("{}:{}", m.path, m.line))
                .collect();
            let more = total_matches.saturating_sub(listed.len());
            let mut text = format!(
                "[q#{query_index}: 0 matches under {label}; elsewhere: {}",
                listed.join(", ")
            );
            if more > 0 {
                text.push_str(&format!(" (+{more} more)"));
            }
            text.push(']');
            notes.push((query_index, text, matches, total_matches));
        }
        notes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relaxation_rules_pick_expected_forms() {
        let lex = |p: &str| ExploreQuery::Lexical {
            pattern: p.into(),
            path: None,
            glob: None,
            case_sensitive: Some(true),
            word: None,
            output_mode: None,
            max_results: Some(20),
        };
        let r = relax_lexical(&lex("a|b")).unwrap();
        assert!(r.carry && r.suffix == "retried as regex");
        let r = relax_lexical(&lex("FOO_LIMIT BAR_LIMIT")).unwrap();
        assert!(r.carry && r.suffix.contains("matching any of: FOO_LIMIT, BAR_LIMIT"));
        let r = relax_lexical(&lex("hard_kill")).unwrap();
        assert!(!r.carry);
        let ExploreQuery::Regex { pattern, .. } = &r.query else {
            panic!("regex expected");
        };
        assert_eq!(pattern, "hard.*kill|kill.*hard");
        assert!(relax_lexical(&lex("dispatch")).is_none());
        assert!(relax_lexical(&lex("fn target")).is_none());
        let r = relax_lexical(&lex("camelCaseName")).unwrap();
        assert!(r.suffix.contains("camel, Case, Name"));
    }

    #[test]
    fn joins_multiline_rust_signature() {
        let src = "async fn dispatch_apply(\n    &self,\n    effective_root: PathBuf,\n    mut req: ApplyRequest,\n) -> Result<ApplyResponse> {";
        let lines: Vec<&str> = src.lines().collect();
        assert_eq!(
            join_multiline_signature(&lines).as_deref(),
            Some(
                "async fn dispatch_apply(&self, effective_root: PathBuf, mut req: ApplyRequest) -> Result<ApplyResponse>"
            )
        );
    }

    #[test]
    fn joins_multiline_python_signature() {
        let lines = ["def f(", "    a,", "    b,", ") -> int:"];
        assert_eq!(
            join_multiline_signature(&lines).as_deref(),
            Some("def f(a, b) -> int:")
        );
    }

    #[test]
    fn unclosed_signature_yields_none() {
        let lines = ["fn f(", "    a: i32,", "    b: i32,"];
        assert_eq!(join_multiline_signature(&lines), None);
    }

    #[test]
    fn long_signature_is_truncated_on_char_boundary() {
        let long = "é".repeat(300);
        let lines = ["fn f(".to_string(), format!("    {long}"), ")".to_string()];
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        let out = join_multiline_signature(&refs).unwrap();
        assert!(out.ends_with('…'));
        assert_eq!(out.chars().count(), SIGNATURE_MAX_CHARS + 1);
    }
}
