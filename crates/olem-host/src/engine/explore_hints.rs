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

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn contains_ident_token(haystack: &str, ident: &str) -> bool {
    let hb = haystack.as_bytes();
    let ib = ident.as_bytes();
    if ib.is_empty() || ib.len() > hb.len() {
        return false;
    }
    let mut start = 0usize;
    while let Some(pos) = haystack[start..].find(ident) {
        let abs = start + pos;
        let before_ok = abs == 0 || !is_ident_byte(hb[abs - 1]);
        let after = abs + ib.len();
        let after_ok = after >= hb.len() || !is_ident_byte(hb[after]);
        if before_ok && after_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn is_declaration_kind(kind: &str) -> bool {
    matches!(kind, "mod" | "imports" | "import")
}

fn is_container_only_kind(kind: &str) -> bool {
    matches!(kind, "impl" | "trait" | "interface" | "namespace" | "module")
}

fn enclosing_slice_scope(
    outline: &FileOutline,
    start_line: usize,
    end_line: usize,
) -> Option<MatchScope> {
    outline
        .symbols
        .iter()
        .filter(|s| {
            !is_declaration_kind(&s.kind)
                && !is_container_only_kind(&s.kind)
                && s.start_line < start_line
                && s.end_line >= end_line
                && s.end_line >= start_line + 3
        })
        .min_by_key(|s| (s.end_line - s.start_line, std::cmp::Reverse(s.start_line)))
        .map(|s| MatchScope {
            name: s.name.clone(),
            start_line: s.start_line,
            end_line: s.end_line,
        })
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

fn is_phrase_stopword(lower: &str) -> bool {
    matches!(
        lower,
        "this"
            | "that"
            | "with"
            | "from"
            | "into"
            | "when"
            | "where"
            | "what"
            | "which"
            | "default"
            | "total"
            | "exact"
            | "find"
            | "values"
            | "value"
            | "how"
            | "does"
            | "olem"
            | "crate"
            | "crates"
            | "file"
            | "files"
            | "line"
            | "lines"
            | "function"
            | "code"
            | "repo"
            | "repository"
            | "limit"
            | "limits"
    )
}

fn stem_phrase_token(tok: &str, is_code: bool) -> String {
    if is_code {
        return tok.to_lowercase();
    }
    let lower = tok.to_lowercase();
    if lower.starts_with("cooperat") {
        "coop".to_string()
    } else if lower.starts_with("prepar") {
        "prepar".to_string()
    } else if lower.starts_with("recover") {
        "recover".to_string()
    } else if lower.len() >= 7 && lower.ends_with("ing") {
        lower[..lower.len() - 3].to_string()
    } else {
        lower
    }
}

fn relax_multiword_phrase(q: &ExploreQuery, pattern: &str) -> Option<Relaxation> {
    let ExploreQuery::Lexical { path, glob, .. } = q else {
        return None;
    };
    let mut freq: HashMap<String, (bool, usize, usize)> = HashMap::new();
    let mut order = 0usize;
    let mut record = |raw: &str, is_code: bool| {
        let stemmed = stem_phrase_token(raw, is_code);
        if stemmed.len() < 2 {
            return;
        }
        order += 1;
        let entry = freq.entry(stemmed).or_insert((is_code, 0, order));
        entry.0 |= is_code;
        entry.1 += 1;
    };

    for w in pattern.split_whitespace() {
        let clean_w = w.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_');
        if is_code_identifier(clean_w)
            && clean_w
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            record(clean_w, true);
            continue;
        }
        for sub in w.split(|c: char| !c.is_ascii_alphanumeric()) {
            if sub.len() >= 2
                && sub
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
                && sub.chars().any(|c| c.is_ascii_uppercase())
            {
                record(sub, true);
            } else if sub.len() >= 4 {
                let lower = sub.to_lowercase();
                if !is_phrase_stopword(&lower) {
                    record(sub, false);
                }
            }
        }
    }

    let mut ranked: Vec<(bool, usize, usize, usize, String)> = freq
        .into_iter()
        .map(|(tok, (is_code, cnt, ord))| (is_code, cnt, tok.len(), ord, tok))
        .collect();
    ranked.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| a.3.cmp(&b.3))
    });
    ranked.truncate(8);
    if ranked.len() < 2 {
        return None;
    }

    let tokens: Vec<String> = ranked.into_iter().map(|(_, _, _, _, t)| t).collect();
    let mut pairs = Vec::new();
    for i in 0..tokens.len() {
        let a = regex_escape(&tokens[i]);
        for j in (i + 1)..tokens.len() {
            let b = regex_escape(&tokens[j]);
            pairs.push(format!("{a}.*{b}"));
            pairs.push(format!("{b}.*{a}"));
        }
    }
    Some(Relaxation {
        query: ExploreQuery::Regex {
            pattern: pairs.join("|"),
            path: path.clone(),
            glob: glob.clone(),
            case_sensitive: Some(false),
            word: None,
            output_mode: None,
            max_results: Some(12),
        },
        suffix: format!(
            "showing lines matching >=2 keywords from: {}",
            tokens.join(", ")
        ),
        carry: false,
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
        return relax_multiword_phrase(q, pattern);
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

const SMALL_DEF_INLINE_MAX_LINES: usize = 6;
const SMALL_DEF_INLINE_MAX_MATCHES: usize = 12;
const SMALL_DEF_INLINE_MAX_CHARS: usize = 220;
const DECISIVE_QUERY_MAX_MATCHES: usize = 6;
const DECISIVE_DEF_MIN_LINES: usize = 7;
const DECISIVE_DEF_MAX_LINES: usize = 60;
const DECISIVE_CALLSITE_MAX: usize = 3;

fn collapse_small_definition(lines: &[&str]) -> Option<String> {
    if lines.len() < 2 || lines.len() > SMALL_DEF_INLINE_MAX_LINES {
        return None;
    }
    let joined = lines
        .iter()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    if joined.is_empty() || joined.len() > SMALL_DEF_INLINE_MAX_CHARS {
        return None;
    }
    Some(joined)
}

fn is_decisive_symbol_pattern(pattern: &str) -> bool {
    let trimmed = pattern.trim();
    if trimmed.len() < 3 || trimmed.len() > 80 {
        return false;
    }
    let core = trimmed
        .strip_prefix("fn ")
        .or_else(|| trimmed.strip_prefix("struct "))
        .or_else(|| trimmed.strip_prefix("enum "))
        .or_else(|| trimmed.strip_prefix("trait "))
        .or_else(|| trimmed.strip_prefix("const "))
        .or_else(|| trimmed.strip_prefix("type "))
        .or_else(|| trimmed.strip_prefix("def "))
        .or_else(|| trimmed.strip_prefix("func "))
        .or_else(|| trimmed.strip_prefix("class "))
        .or_else(|| trimmed.strip_prefix("function "))
        .map(str::trim)
        .unwrap_or(trimmed);
    if core.len() < 3 {
        return false;
    }
    let mut chars = core.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ':'))
}

/// Collects bounded `SliceRequest`s for decisive symbol/identifier queries (`<= 6` hits,
/// `<= 2` definitions) so 7–60 line definitions and `±2`-line callsites are returned in 1 turn.
pub(super) fn collect_decisive_match_slice_specs(results: &[ExploreResultItem]) -> Vec<SliceRequest> {
    let mut by_path: std::collections::BTreeMap<String, Vec<(usize, usize)>> =
        std::collections::BTreeMap::new();
    let mut path_order: Vec<String> = Vec::new();
    let mut record = |path: &str, start: usize, end: usize| {
        if !by_path.contains_key(path) {
            path_order.push(path.to_string());
        }
        by_path.entry(path.to_string()).or_default().push((start, end));
    };

    for item in results {
        let ExploreResultItem::Matches {
            pattern,
            total_matches,
            count_truncated,
            matches,
            files,
            ..
        } = item
        else {
            continue;
        };
        if *count_truncated
            || !files.is_empty()
            || matches.is_empty()
            || *total_matches > DECISIVE_QUERY_MAX_MATCHES
            || !is_decisive_symbol_pattern(pattern)
        {
            continue;
        }
        let def_matches: Vec<(&SearchMatch, &MatchScope)> = matches
            .iter()
            .filter_map(|m| {
                m.scope
                    .as_ref()
                    .filter(|sc| sc.start_line == m.line)
                    .map(|sc| (m, sc))
            })
            .collect();
        if def_matches.is_empty() || def_matches.len() > 2 {
            continue;
        }
        let mut def_spans: Vec<(&str, usize, usize)> = Vec::new();
        for (m, sc) in &def_matches {
            let span_len = sc.end_line.saturating_sub(sc.start_line) + 1;
            if (DECISIVE_DEF_MIN_LINES..=DECISIVE_DEF_MAX_LINES).contains(&span_len) {
                record(&m.path, sc.start_line, sc.end_line);
                def_spans.push((m.path.as_str(), sc.start_line, sc.end_line));
            }
        }
        let mut call_added = 0usize;
        for m in matches {
            if call_added >= DECISIVE_CALLSITE_MAX {
                break;
            }
            if m.scope.as_ref().is_some_and(|sc| sc.start_line == m.line) {
                continue;
            }
            if def_spans
                .iter()
                .any(|&(dp, ds, de)| dp == m.path && m.line >= ds && m.line <= de)
            {
                continue;
            }
            let s = m.line.saturating_sub(2).max(1);
            let e = m.line + 2;
            record(&m.path, s, e);
            call_added += 1;
        }
    }

    let mut specs = Vec::new();
    for path in path_order {
        let Some(mut ranges) = by_path.remove(&path) else {
            continue;
        };
        ranges.sort_unstable();
        let mut merged: Vec<(usize, usize)> = Vec::new();
        for (s, e) in ranges {
            if let Some(last) = merged.last_mut()
                && s <= last.1.saturating_add(6)
                && e.max(last.1).saturating_sub(last.0) <= DECISIVE_DEF_MAX_LINES
            {
                last.1 = last.1.max(e);
            } else {
                merged.push((s, e));
            }
        }
        for (s, e) in merged {
            specs.push(SliceRequest {
                path: path.clone(),
                start_line: Some(s),
                end_line: Some(e),
                symbol: None,
                fresh: false,
            });
            if specs.len() >= 5 {
                return specs;
            }
        }
    }
    specs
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

        let mut sig_jobs: Vec<(usize, usize, String, usize, usize, bool)> = Vec::new();
        for (item_idx, item) in results.iter_mut().enumerate() {
            if !scope_eligible(item) {
                continue;
            }
            let ExploreResultItem::Matches { matches, .. } = item else {
                continue;
            };
            let allow_small_def_inline = matches.len() <= SMALL_DEF_INLINE_MAX_MATCHES;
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
                if scope.start_line != m.line {
                    continue;
                }
                if paren_delta(&m.text) > 0 {
                    sig_jobs.push((
                        item_idx,
                        match_idx,
                        m.path.clone(),
                        m.line,
                        scope.end_line,
                        false,
                    ));
                } else if allow_small_def_inline {
                    let span_lines = scope.end_line.saturating_sub(scope.start_line) + 1;
                    if (2..=SMALL_DEF_INLINE_MAX_LINES).contains(&span_lines) {
                        sig_jobs.push((
                            item_idx,
                            match_idx,
                            m.path.clone(),
                            m.line,
                            scope.end_line,
                            true,
                        ));
                    }
                }
            }
        }
        if sig_jobs.is_empty() {
            return;
        }
        let docs = Arc::clone(documents);
        let Ok(patches) = self
            .run_explore_blocking(documents, move || {
                let mut patches = Vec::with_capacity(sig_jobs.len());
                for (item_idx, match_idx, path, line, end_line, is_small_body) in sig_jobs {
                    if docs.check_cancelled().is_err() {
                        break;
                    }
                    let Ok(document) = docs.get(Path::new(&path)) else {
                        continue;
                    };
                    let from = line.saturating_sub(1);
                    let cap = if is_small_body {
                        SMALL_DEF_INLINE_MAX_LINES
                    } else {
                        SIGNATURE_MAX_LINES
                    };
                    let to = end_line.min(document.line_count()).min(from + cap);
                    if from >= to {
                        continue;
                    }
                    let window: Vec<&str> = (from..to).filter_map(|i| document.line(i)).collect();
                    let collapsed = if is_small_body {
                        collapse_small_definition(&window)
                    } else {
                        join_multiline_signature(&window)
                    };
                    if let Some(text) = collapsed {
                        patches.push((item_idx, match_idx, redact_secrets(&text).0));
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

    /// Sets `FileSliceResult::scope` on real slices that begin inside a symbol, and (when
    /// `include_micro_defs` is set on MCP requests) appends up to 3 referenced same-file
    /// micro-definitions (`<=6` lines defined outside the slice range) so callers see tiny helper
    /// bodies without an extra round-trip. Any outline failure leaves scopes/footers unset.
    pub(super) async fn annotate_slice_scopes(
        &self,
        root: &Path,
        results: &mut [ExploreResultItem],
        documents: &Arc<ExploreDocuments>,
        include_micro_defs: bool,
    ) {
        let is_real_slice = |s: &FileSliceResult| {
            !s.cache_hit
                && !s.content.is_empty()
                && !s.content.starts_with("[Error]")
                && !s.content.starts_with("[Redirect]")
        };
        let enclosing_eligible = |s: &FileSliceResult| is_real_slice(s) && s.start_line > 1;
        let micro_def_eligible = |s: &FileSliceResult| {
            include_micro_defs
                && is_real_slice(s)
                && !(s.start_line == 1 && s.end_line >= s.total_lines)
        };
        let mut paths: Vec<String> = Vec::new();
        for item in results.iter() {
            if let ExploreResultItem::Slices { slices } = item {
                for s in slices
                    .iter()
                    .filter(|s| enclosing_eligible(s) || micro_def_eligible(s))
                {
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

        let mut micro_jobs: Vec<(usize, usize, String, Vec<(usize, usize)>)> = Vec::new();
        let mut ptr_footers: Vec<(usize, usize, String)> = Vec::new();
        for (item_idx, item) in results.iter_mut().enumerate() {
            let ExploreResultItem::Slices { slices } = item else {
                continue;
            };
            for (slice_idx, s) in slices.iter_mut().enumerate() {
                if enclosing_eligible(s) {
                    s.scope = by_path
                        .get(s.path.as_str())
                        .and_then(|o| enclosing_slice_scope(o, s.start_line, s.end_line));
                }
                if micro_def_eligible(s)
                    && let Some(outline) = by_path.get(s.path.as_str())
                {
                    let mut spans: Vec<(usize, usize)> = Vec::new();
                    let mut larger_ptrs: Vec<String> = Vec::new();
                    let mut larger_bytes = 0usize;
                    let mut seen_names: HashSet<&str> = HashSet::new();
                    for sym in &outline.symbols {
                        if spans.len() >= 3 && larger_ptrs.len() >= 4 {
                            break;
                        }
                        if is_declaration_kind(&sym.kind) || is_container_only_kind(&sym.kind) {
                            continue;
                        }
                        let span_lines = sym.end_line.saturating_sub(sym.start_line) + 1;
                        if span_lines == 0 {
                            continue;
                        }
                        if !(sym.end_line < s.start_line || sym.start_line > s.end_line) {
                            continue;
                        }
                        let short = sym.name.rsplit("::").next().unwrap_or(&sym.name);
                        if short.len() < 4
                            || !seen_names.insert(short)
                            || !contains_ident_token(&s.content, short)
                        {
                            continue;
                        }
                        if span_lines <= SMALL_DEF_INLINE_MAX_LINES {
                            if spans.len() < 3 {
                                spans.push((sym.start_line, sym.end_line));
                            }
                        } else if larger_ptrs.len() < 4 {
                            let ptr = format!("{short} L{}-{}", sym.start_line, sym.end_line);
                            let sep = if larger_ptrs.is_empty() { 0 } else { 2 };
                            if larger_bytes + sep + ptr.len() <= 140 {
                                larger_bytes += sep + ptr.len();
                                larger_ptrs.push(ptr);
                            }
                        }
                    }
                    if !spans.is_empty() {
                        micro_jobs.push((item_idx, slice_idx, s.path.clone(), spans));
                    }
                    if !larger_ptrs.is_empty() {
                        ptr_footers.push((
                            item_idx,
                            slice_idx,
                            format!(
                                "\n[same-file symbols referenced above: {}]",
                                larger_ptrs.join(", ")
                            ),
                        ));
                    }
                }
            }
        }
        if !micro_jobs.is_empty() {
            let docs = Arc::clone(documents);
            if let Ok(footers) = self
                .run_explore_blocking(documents, move || {
                    const MICRO_DEF_LINE_MAX_CHARS: usize = 180;
                    const MICRO_DEF_FOOTER_MAX_BYTES: usize = 380;
                    let mut out: Vec<(usize, usize, String)> = Vec::new();
                    for (item_idx, slice_idx, path, spans) in micro_jobs {
                        if docs.check_cancelled().is_err() {
                            break;
                        }
                        let Ok(document) = docs.get(Path::new(&path)) else {
                            continue;
                        };
                        let mut lines_out: Vec<String> = Vec::new();
                        let mut used = 0usize;
                        for (start_l, end_l) in spans {
                            let from = start_l.saturating_sub(1);
                            let to = end_l
                                .min(document.line_count())
                                .min(from + SMALL_DEF_INLINE_MAX_LINES);
                            if from >= to {
                                continue;
                            }
                            let joined = (from..to)
                                .filter_map(|i| document.line(i))
                                .map(|l| l.trim())
                                .filter(|l| !l.is_empty())
                                .collect::<Vec<_>>()
                                .join(" ");
                            if joined.is_empty() || joined.len() > MICRO_DEF_LINE_MAX_CHARS {
                                continue;
                            }
                            let safe = redact_secrets(&joined).0;
                            let entry = format!("  L{start_l}: {safe}");
                            if used + entry.len() + 1 > MICRO_DEF_FOOTER_MAX_BYTES {
                                break;
                            }
                            used += entry.len() + 1;
                            lines_out.push(entry);
                        }
                        if !lines_out.is_empty() {
                            out.push((
                                item_idx,
                                slice_idx,
                                format!("\n[same-file defs referenced above]\n{}", lines_out.join("\n")),
                            ));
                        }
                    }
                    out
                })
                .await
            {
                for (item_idx, slice_idx, footer) in footers {
                    if let Some(ExploreResultItem::Slices { slices }) = results.get_mut(item_idx)
                        && let Some(s) = slices.get_mut(slice_idx)
                    {
                        s.content.push_str(&footer);
                    }
                }
            }
        }
        for (item_idx, slice_idx, ptr_footer) in ptr_footers {
            if let Some(ExploreResultItem::Slices { slices }) = results.get_mut(item_idx)
                && let Some(s) = slices.get_mut(slice_idx)
            {
                s.content.push_str(&ptr_footer);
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

    #[test]
    fn enclosing_slice_scope_skips_boundary_crossing_and_impl_containers() {
        use olem_proto::SymbolEntry;
        let outline = FileOutline {
            path: "src/engine.rs".into(),
            grammar: GrammarId::Rust,
            total_lines: 120,
            symbols: vec![
                SymbolEntry {
                    name: "OlemEngine".into(),
                    kind: "impl".into(),
                    start_line: 1,
                    end_line: 100,
                    signature: "impl OlemEngine".into(),
                },
                SymbolEntry {
                    name: "OlemEngine::alpha".into(),
                    kind: "fn".into(),
                    start_line: 10,
                    end_line: 50,
                    signature: "fn alpha()".into(),
                },
                SymbolEntry {
                    name: "OlemEngine::beta".into(),
                    kind: "fn".into(),
                    start_line: 55,
                    end_line: 80,
                    signature: "fn beta()".into(),
                },
            ],
        };
        // Fully enclosed interior slice gets exact function scope
        let inside = enclosing_slice_scope(&outline, 20, 40).expect("interior scope");
        assert_eq!(inside.name, "OlemEngine::alpha");
        assert_eq!((inside.start_line, inside.end_line), (10, 50));

        // Boundary-crossing slice spanning alpha->beta must NOT mislabel as alpha or impl OlemEngine
        assert!(enclosing_slice_scope(&outline, 40, 65).is_none());
        // Slice starting at alpha's own signature line needs no `in` header
        assert!(enclosing_slice_scope(&outline, 10, 30).is_none());
    }
}
