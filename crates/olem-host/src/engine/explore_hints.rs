use super::explore::{ExploreDocument, ExploreDocuments};
use super::*;
use crate::followup::is_real_slice;
use olem_proto::{MatchScope, SymbolEntry};

const SCOPE_MAX_MATCHES: usize = 20;
const SCOPE_MAX_FILES: usize = 6;
const SCOPE_MAX_GROUPS: usize = 8;
const WIDEN_MAX_RESULTS: usize = 5;
const WIDEN_LISTED_MATCHES: usize = 5;
const WIDEN_MAX_TOTAL: usize = 20;
const SLICE_SCOPE_MAX_FILES: usize = 8;
const SIGNATURE_MAX_LINES: usize = 16;
const SIGNATURE_MAX_CHARS: usize = 240;
const SMALL_DEF_INLINE_MAX_LINES: usize = 6;
const SMALL_DEF_INLINE_MAX_MATCHES: usize = 12;
const SMALL_DEF_INLINE_MAX_CHARS: usize = 220;
const DECISIVE_QUERY_MAX_MATCHES: usize = 10;
const DECISIVE_DEF_MIN_LINES: usize = 7;
const DECISIVE_DEF_MAX_LINES: usize = 60;
const DECISIVE_CALLSITE_MAX: usize = 3;

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn collect_ident_tokens(text: &str, min_len: usize) -> HashSet<&str> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|token| !token.is_empty() && token.len() >= min_len)
        .collect()
}

fn collect_any_call_tokens(text: &str, min_len: usize) -> HashSet<&str> {
    crate::followup::identifier_contexts(text)
        .filter_map(|(_, token, after)| {
            let after = after.trim_start_matches([' ', '\t']);
            (token.len() >= min_len
                && !matches!(
                    token,
                    "Some" | "None" | "format" | "vec" | "json" | "match" | "while" | "return"
                )
                && (after.starts_with('(') || after.starts_with("::<")))
            .then_some(token)
        })
        .collect()
}

fn collect_called_ident_tokens<'a>(
    def_text: &'a str,
    self_leaf: &str,
    min_len: usize,
) -> HashSet<&'a str> {
    let bytes = def_text.as_bytes();
    let mut body_start = 0usize;
    if let Some(open_p) = def_text.find('(') {
        let mut depth = 0i32;
        let mut close_p = None;
        for (idx, &b) in bytes[open_p..].iter().enumerate() {
            match b {
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        close_p = Some(open_p + idx + 1);
                        break;
                    }
                }
                _ => {}
            }
        }
        if let Some(after_p) = close_p {
            body_start = def_text[after_p..]
                .find('{')
                .map(|rel| after_p + rel + 1)
                .unwrap_or(after_p);
        }
    } else if let Some(brace) = def_text.find('{') {
        body_start = brace + 1;
    }
    let mut out = collect_any_call_tokens(&def_text[body_start..], min_len);
    out.remove(self_leaf);
    out
}

fn extract_fn_param_names(sig_and_body: &str) -> Vec<String> {
    let Some(open_p) = sig_and_body.find('(') else {
        return Vec::new();
    };
    let bytes = sig_and_body.as_bytes();
    let (mut p_depth, mut a_depth, mut b_depth) = (0i32, 0i32, 0i32);
    let mut close_p = None;
    let mut segs = Vec::new();
    let mut seg_start = open_p + 1;
    for (rel, &b) in bytes[open_p..].iter().enumerate() {
        let idx = open_p + rel;
        match b {
            b'(' => p_depth += 1,
            b')' => {
                p_depth -= 1;
                if p_depth == 0 {
                    segs.push(&sig_and_body[seg_start..idx]);
                    close_p = Some(idx);
                    break;
                }
            }
            b'<' if p_depth == 1 => a_depth += 1,
            b'>' if p_depth == 1 && a_depth > 0 => a_depth -= 1,
            b'[' if p_depth == 1 => b_depth += 1,
            b']' if p_depth == 1 && b_depth > 0 => b_depth -= 1,
            b',' if p_depth == 1 && a_depth == 0 && b_depth == 0 => {
                segs.push(&sig_and_body[seg_start..idx]);
                seg_start = idx + 1;
            }
            _ => {}
        }
    }
    if close_p.is_none() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for raw in segs {
        let seg = raw.trim();
        if seg.is_empty() || matches!(seg, "self" | "&self" | "&mut self" | "mut self" | "cls") {
            continue;
        }
        let cand = if let Some((lhs, _)) = seg.split_once(':') {
            lhs.trim()
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .rfind(|t| !t.is_empty() && !matches!(*t, "mut" | "ref"))
        } else if let Some((lhs, _)) = seg.split_once('=') {
            lhs.trim()
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .rfind(|t| !t.is_empty())
        } else {
            seg.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .find(|t| !t.is_empty() && !matches!(*t, "mut" | "ref"))
        };
        if let Some(name) = cand
            && name.len() >= 2
            && name
                .as_bytes()
                .first()
                .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
            && !matches!(name, "self" | "cls" | "mut" | "ref")
            && !out.iter().any(|p| p == name)
        {
            out.push(name.to_string());
        }
    }
    out
}

fn contains_ident_word(line: &str, word: &str) -> bool {
    let bytes = line.as_bytes();
    for (start, _) in line.match_indices(word) {
        let end = start + word.len();
        let prev_ok = start == 0 || (!is_ident_byte(bytes[start - 1]) && bytes[start - 1] != b'.');
        let next_ok = end == bytes.len() || !is_ident_byte(bytes[end]);
        if prev_ok && next_ok {
            return true;
        }
    }
    false
}

fn find_wrapper_param_span(
    doc: &super::explore::ExploreDocument,
    wrapper_text: &str,
    target_start: usize,
    target_end: usize,
) -> Option<(String, usize, usize, Vec<usize>)> {
    let target_lines = target_end.saturating_sub(target_start) + 1;
    if target_lines <= DECISIVE_DEF_MAX_LINES || target_lines > 600 {
        return None;
    }
    let params = extract_fn_param_names(wrapper_text);
    if params.is_empty() {
        return None;
    }
    let max_line = target_end.min(doc.line_count());
    let mut body_start = (target_start + 1).min(max_line);
    for ln in target_start..=max_line.min(target_start + SIGNATURE_MAX_LINES) {
        if let Some(raw) = doc.line(ln - 1) {
            let trimmed = raw.trim_end();
            if trimmed.contains('{') || trimmed.ends_with(':') {
                body_start = (ln + 1).min(max_line);
                break;
            }
        }
    }
    let mut best: Option<(String, usize, usize, Vec<usize>)> = None;
    for param in params {
        let mut hits = Vec::new();
        for ln in body_start..=max_line {
            let Some(raw) = doc.line(ln - 1) else {
                continue;
            };
            let trimmed = raw.trim_start();
            if trimmed.starts_with("//") || trimmed.starts_with('#') || trimmed.starts_with('*') {
                continue;
            }
            if contains_ident_word(trimmed, &param) {
                hits.push(ln);
                if hits.len() > 4 {
                    break;
                }
            }
        }
        if hits.is_empty() || hits.len() > 4 {
            continue;
        }
        let mut max_blk_end = hits[0];
        for &hl in &hits {
            let opens_block = doc.line(hl - 1).is_some_and(|l| l.contains('{'));
            let blk_end = if opens_block {
                let mut bal = 0i32;
                let mut opened = false;
                let mut found = (hl + 8).min(max_line);
                for ln in hl..=max_line {
                    let Some(raw) = doc.line(ln - 1) else {
                        break;
                    };
                    for &b in raw.as_bytes() {
                        if b == b'{' {
                            bal += 1;
                            opened = true;
                        } else if b == b'}' {
                            bal -= 1;
                        }
                    }
                    if opened && bal <= 0 {
                        found = (ln + 2).min(max_line);
                        break;
                    }
                }
                found
            } else {
                (hl + 8).min(max_line)
            };
            max_blk_end = max_blk_end.max(blk_end);
        }
        let s_start = hits[0];
        let s_end = max_blk_end.max(s_start);
        let span = s_end.saturating_sub(s_start);
        if best
            .as_ref()
            .is_none_or(|(_, bs, be, _)| span < be.saturating_sub(*bs))
        {
            best = Some((param, s_start, s_end, hits));
        }
    }
    best
}

fn extract_wrapper_note_slice(note_text: &str) -> Option<(&str, usize, usize)> {
    let rest = note_text
        .strip_prefix("[same-file wrapper in ")
        .or_else(|| note_text.strip_prefix("[same-file callee in "))?;
    let (path, tail) = rest.split_once(": ")?;
    if let Some((_, after_uses)) = tail.rsplit_once("; uses '") {
        let (_, at_range) = after_uses.split_once(" at L")?;
        let span = at_range.strip_suffix(")]")?;
        let (s_str, e_str) = span.split_once('-')?;
        let (s, e) = (s_str.parse::<usize>().ok()?, e_str.parse::<usize>().ok()?);
        if s > 0 && e >= s && e - s < DECISIVE_DEF_MAX_LINES {
            return Some((path, s, e));
        }
        return None;
    }
    let (_, last_paren) = tail.rsplit_once(" (L")?;
    let span = last_paren.strip_suffix(")]")?;
    let (s_str, e_str) = span.split_once('-')?;
    let (s, e) = (s_str.parse::<usize>().ok()?, e_str.parse::<usize>().ok()?);
    if s > 0 && e >= s && (DECISIVE_DEF_MIN_LINES..=DECISIVE_DEF_MAX_LINES).contains(&(e - s + 1)) {
        return Some((path, s, e));
    }
    None
}

fn is_declaration_kind(kind: &str) -> bool {
    matches!(kind, "mod" | "imports" | "import")
}

fn is_container_only_kind(kind: &str) -> bool {
    matches!(
        kind,
        "impl" | "trait" | "interface" | "namespace" | "module"
    )
}

fn pick_tightest_scope(
    outline: &FileOutline,
    pred: impl Fn(&olem_proto::SymbolEntry) -> bool,
) -> Option<MatchScope> {
    outline
        .symbols
        .iter()
        .filter(|s| !is_declaration_kind(&s.kind) && pred(s))
        .min_by_key(|s| (s.end_line - s.start_line, std::cmp::Reverse(s.start_line)))
        .map(|s| MatchScope {
            name: s.name.clone(),
            start_line: s.start_line,
            end_line: s.end_line,
        })
}

fn paren_delta(line: &str) -> i32 {
    line.bytes()
        .fold(0, |d, b| d + i32::from(b == b'(') - i32::from(b == b')'))
}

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
        let joined = joined
            .trim_end()
            .strip_suffix('{')
            .unwrap_or(joined.trim_end())
            .trim_end();
        return Some(match joined.char_indices().nth(SIGNATURE_MAX_CHARS) {
            Some((cut, _)) => format!("{}…", &joined[..cut]),
            None => joined.to_string(),
        });
    }
    None
}

fn scope_eligible(item: &ExploreResultItem) -> bool {
    let ExploreResultItem::Matches { matches, files, .. } = item else {
        return false;
    };
    files.is_empty()
        && !matches.is_empty()
        && matches.len() <= SCOPE_MAX_MATCHES
        && matches
            .iter()
            .map(|m| m.path.as_str())
            .collect::<HashSet<_>>()
            .len()
            <= SCOPE_MAX_FILES
}

pub(super) enum MissHint {
    Wider(String),
    Regex,
}

// Probe a likely regex only after a literal miss. Never replace a literal result.
pub(super) fn regex_probe(query: &ExploreQuery) -> Option<ExploreQuery> {
    let ExploreQuery::Lexical {
        pattern,
        path,
        glob,
        case_sensitive,
        word,
        ..
    } = query
    else {
        return None;
    };
    let alternative = pattern.split_once('|').is_some_and(|(left, right)| {
        !left.ends_with('\\')
            && !right.starts_with('|')
            && !left.trim().is_empty()
            && !right.trim().is_empty()
    });
    if !(alternative || pattern.contains(".*") && pattern.len() > 2) {
        return None;
    }
    Some(ExploreQuery::Regex {
        pattern: pattern.clone(),
        path: path.clone(),
        glob: glob.clone(),
        case_sensitive: *case_sensitive,
        word: *word,
        output_mode: None,
        max_results: Some(3),
    })
}

pub(super) fn widen_query(mut query: ExploreQuery) -> Option<(ExploreQuery, MissHint)> {
    let (path, glob, max_results) = match &mut query {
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
        } => (path, glob, max_results),
        _ => return None,
    };
    let mut parts = Vec::new();
    if let Some(p) = path
        .take()
        .filter(|p| !matches!(p.as_str(), "" | "." | "./"))
    {
        parts.push(format!("path=\"{p}\""));
    }
    if let Some(g) = glob.take().filter(|g| !g.is_empty()) {
        parts.push(format!("glob=\"{g}\""));
    }
    *max_results = Some(WIDEN_MAX_RESULTS);
    (!parts.is_empty()).then(|| (query, MissHint::Wider(parts.join(" "))))
}

fn small_definition_source(lines: &[&str]) -> Option<String> {
    if !(2..=SMALL_DEF_INLINE_MAX_LINES).contains(&lines.len()) {
        return None;
    }
    // Search results can be copied into an exact edit target.
    let source = lines.join("\n");
    (source.len() <= SMALL_DEF_INLINE_MAX_CHARS).then_some(source)
}

#[test]
fn short_definition_preserves_edit_target() {
    let source = "def page_count(total, size):\n    return total // size + 1";
    assert_eq!(
        small_definition_source(&source.lines().collect::<Vec<_>>()).as_deref(),
        Some(source)
    );
}

fn is_decisive_symbol_pattern(pattern: &str) -> bool {
    let mut trimmed = pattern.trim();
    if !(3..=80).contains(&trimmed.len()) {
        return false;
    }
    trimmed = trimmed.strip_prefix('^').unwrap_or(trimmed).trim_start();
    trimmed = trimmed.strip_prefix(r"\b").unwrap_or(trimmed).trim_start();
    trimmed = trimmed.strip_suffix('$').unwrap_or(trimmed).trim_end();
    trimmed = trimmed.strip_suffix(r"\b").unwrap_or(trimmed).trim_end();
    trimmed = trimmed.strip_suffix(r"\(").unwrap_or(trimmed).trim_end();
    trimmed = trimmed.strip_suffix('(').unwrap_or(trimmed).trim_end();
    loop {
        let mut stripped = None;
        for mod_prefix in [
            "pub(crate) ",
            "pub(super) ",
            "pub ",
            "export ",
            "default ",
            "async ",
            "unsafe ",
        ] {
            if let Some(rest) = trimmed.strip_prefix(mod_prefix) {
                stripped = Some(rest.trim_start());
                break;
            }
        }
        if stripped.is_none()
            && let Some(rest) = trimmed
                .strip_prefix("const ")
                .or_else(|| trimmed.strip_prefix("static "))
            && ["fn ", "func ", "def "]
                .iter()
                .any(|kw| rest.trim_start().starts_with(kw))
        {
            stripped = Some(rest.trim_start());
        }
        if let Some(next) = stripped {
            trimmed = next;
        } else {
            break;
        }
    }
    let core = [
        "fn ",
        "struct ",
        "enum ",
        "trait ",
        "const ",
        "static ",
        "type ",
        "def ",
        "func ",
        "class ",
        "function ",
        "interface ",
    ]
    .iter()
    .find_map(|p| trimmed.strip_prefix(p))
    .map(str::trim)
    .unwrap_or(trimmed);
    let mut chars = core.chars();
    core.len() >= 3
        && chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ':'))
}

pub(super) fn collect_decisive_match_slice_specs(
    results: &[ExploreResultItem],
) -> Vec<SliceRequest> {
    let mut by_path: BTreeMap<String, Vec<(usize, usize)>> = BTreeMap::new();
    let mut path_order = Vec::new();
    let mut record = |path: &str, start: usize, end: usize| {
        if !by_path.contains_key(path) {
            path_order.push(path.to_string());
        }
        by_path
            .entry(path.to_string())
            .or_default()
            .push((start, end));
    };

    let mut pending_callsites: Vec<(&str, usize, usize)> = Vec::new();

    // Pass 1: record all decisive symbol definitions across every query first so
    // non-code/host-config callsites never crowd out real source definitions.
    for (item_idx, item) in results.iter().enumerate() {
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
            .filter(|m| !olem_graph::map::is_agent_host_config_rel(&m.path))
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
        let all_single_line_consts = def_matches.iter().all(|(m, sc)| {
            sc.end_line <= sc.start_line && {
                let t = m.text.trim_start();
                t.contains("const ") || t.contains("static ") || t.contains("type ")
            }
        });
        if all_single_line_consts {
            continue;
        }
        let mut def_spans = Vec::new();
        let mut has_small_wrapper = false;
        for (m, sc) in &def_matches {
            let span_lines = sc.end_line.saturating_sub(sc.start_line) + 1;
            if (DECISIVE_DEF_MIN_LINES..=DECISIVE_DEF_MAX_LINES).contains(&span_lines) {
                record(&m.path, sc.start_line, sc.end_line);
                def_spans.push((m.path.as_str(), sc.start_line, sc.end_line));
            } else if (2..=SMALL_DEF_INLINE_MAX_LINES).contains(&span_lines) {
                has_small_wrapper = true;
            }
        }
        if has_small_wrapper {
            for next in &results[item_idx + 1..] {
                let ExploreResultItem::Note { text } = next else {
                    break;
                };
                if let Some((w_path, ws, we)) = extract_wrapper_note_slice(text)
                    && def_matches.iter().any(|(m, _)| m.path == w_path)
                {
                    record(w_path, ws, we);
                    def_spans.push((w_path, ws, we));
                }
            }
        }
        if def_spans.is_empty() {
            continue;
        }
        let mut call_added = 0usize;
        for m in matches {
            if call_added >= DECISIVE_CALLSITE_MAX {
                break;
            }
            let mt = m.text.trim_start();
            if olem_graph::map::is_agent_host_config_rel(&m.path)
                || mt.starts_with("use ")
                || mt.starts_with("pub use ")
                || mt.starts_with("import ")
                || m.scope.as_ref().is_some_and(|sc| sc.start_line == m.line)
                || def_spans
                    .iter()
                    .any(|&(dp, ds, de)| dp == m.path && m.line >= ds && m.line <= de)
            {
                continue;
            }
            pending_callsites.push((&m.path, m.line.saturating_sub(2).max(1), m.line + 2));
            call_added += 1;
        }
    }

    // Pass 2: append callsites after all definitions have secured path slots.
    for (path, start, end) in pending_callsites {
        record(path, start, end);
    }

    let mut specs = Vec::new();
    for path in path_order {
        let Some(mut ranges) = by_path.remove(&path) else {
            continue;
        };
        super::explore::merge_ranges(&mut ranges, 6, DECISIVE_DEF_MAX_LINES);
        for (s, e) in ranges {
            specs.push(SliceRequest {
                path: path.clone(),
                start_line: Some(s),
                end_line: Some(e),
                ..Default::default()
            });
            if specs.len() >= 5 {
                return specs;
            }
        }
    }
    specs
}

fn append_referenced_symbols(
    s: &mut FileSliceResult,
    doc: &ExploreDocument,
    requested: &[(usize, usize)],
) {
    let content_idents = collect_ident_tokens(&s.content, 4);
    let called_idents = collect_any_call_tokens(&s.content, 4);
    let (mut spans, mut larger_ptrs, mut larger_bytes, mut seen) =
        (Vec::new(), Vec::new(), 0usize, HashSet::new());
    for sym in &doc.outline.get().unwrap().symbols {
        if spans.len() >= 3 && larger_ptrs.len() >= 4 {
            break;
        }
        let span_lines = sym.end_line.saturating_sub(sym.start_line) + 1;
        let short = sym
            .name
            .rsplit_once("::")
            .map_or(sym.name.as_str(), |(_, leaf)| leaf);
        let identifier = content_idents.contains(short);
        let called = called_idents.contains(short);
        if !identifier && !called {
            continue;
        }
        let requires_call = matches!(sym.kind.as_str(), "fn" | "function" | "method" | "def")
            || sym.name.contains("::")
            || sym.name.contains('.');
        if is_declaration_kind(&sym.kind)
            || is_container_only_kind(&sym.kind)
            || !(sym.end_line < s.start_line || sym.start_line > s.end_line)
            || requested
                .iter()
                .any(|&(start, end)| start <= sym.start_line && end >= sym.end_line)
            || !seen.insert(short)
            || !(if requires_call { called } else { identifier })
        {
            continue;
        }
        if span_lines <= SMALL_DEF_INLINE_MAX_LINES {
            if spans.len() < 3 {
                spans.push(sym);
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

    let mut footer = String::new();
    for sym in spans {
        let line = compact_source(doc, sym);
        if line.is_empty() || line.len() > 180 {
            continue;
        }
        let entry = format!("\n  L{}: {}", sym.start_line, redact_secrets(&line).0);
        if footer.len() + entry.len() > 380 {
            break;
        }
        footer.push_str(&entry);
    }
    if !footer.is_empty() {
        s.content.push_str("\n[same-file defs referenced above]");
        s.content.push_str(&footer);
    }
    if !larger_ptrs.is_empty() {
        s.content.push_str(&format!(
            "\n[same-file symbols referenced above: {}]",
            larger_ptrs.join(", ")
        ));
    }
}

fn compact_source(doc: &ExploreDocument, symbol: &SymbolEntry) -> String {
    (symbol.start_line.saturating_sub(1)..symbol.end_line.min(doc.line_count()))
        .filter_map(|line| doc.line(line))
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

fn leaf(name: &str) -> &str {
    name.rsplit("::")
        .next()
        .unwrap()
        .rsplit('.')
        .next()
        .unwrap()
}

fn target_range(doc: &ExploreDocument, text: &str, sym: &SymbolEntry) -> String {
    let (start, end) = (sym.start_line, sym.end_line);
    let mut label = format!("L{start}-{end}");
    if let Some((param, first, last, hits)) = find_wrapper_param_span(doc, text, start, end) {
        let uses = if last.saturating_sub(first) < DECISIVE_DEF_MAX_LINES {
            format!("L{first}-{last}")
        } else {
            hits.iter()
                .map(|line| format!("L{line}"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        label.push_str(&format!("; uses '{param}' at {uses}"));
    }
    label
}

fn callee_notes(
    doc: &ExploreDocument,
    path: &str,
    caller: &MatchScope,
    text: &str,
    item: usize,
    notes: &mut Vec<(usize, String)>,
) {
    let name = &caller.name;
    let (line, end) = (caller.start_line, caller.end_line);
    let caller_leaf = leaf(name);
    let calls = collect_called_ident_tokens(text, caller_leaf, 4);
    if calls.is_empty() {
        return;
    }
    let symbols = &doc.outline.get().unwrap().symbols;
    let eligible = |s: &SymbolEntry| {
        !is_declaration_kind(&s.kind)
            && !is_container_only_kind(&s.kind)
            && s.end_line >= s.start_line
            && (s.end_line < line || end < s.start_line)
            && leaf(&s.name) != caller_leaf
    };
    let mut seen = HashSet::new();
    for callee in symbols
        .iter()
        .filter(|s| {
            let short = leaf(&s.name);
            calls.contains(short) && eligible(s) && seen.insert(short)
        })
        .take(calls.len().min(2))
    {
        if notes.len() == 3 {
            break;
        }
        let (start, stop) = (callee.start_line, callee.end_line);
        let mut kind = "callee";
        let target = if stop - start < SMALL_DEF_INLINE_MAX_LINES {
            let raw = compact_source(doc, callee);
            let safe = redact_secrets(&raw).0;
            let preview = match safe.char_indices().nth(110) {
                Some((cut, _)) => format!("{}…", &safe[..cut]),
                None => safe,
            };
            let mut display = format!("{} (L{start}-{stop}: `{preview}`)", callee.name);
            let next_calls = collect_called_ident_tokens(&raw, leaf(&callee.name), 4);
            if !next_calls.is_empty()
                && let Some(next) = symbols.iter().find(|s| {
                    next_calls.contains(leaf(&s.name))
                        && eligible(s)
                        && (s.end_line < start || stop < s.start_line)
                })
            {
                kind = "wrapper";
                display.push_str(&format!(
                    " -> {} ({})",
                    next.name,
                    target_range(doc, text, next)
                ));
            }
            display
        } else {
            format!("{} ({})", callee.name, target_range(doc, text, callee))
        };
        let note = format!("[same-file {kind} in {path}: {name} (L{line}-{end}) -> {target}]");
        if !notes.iter().any(|(_, prior)| *prior == note) {
            notes.push((item, note));
        }
    }
}

fn annotate_matches(
    item: usize,
    matches: &mut [SearchMatch],
    sources: &HashMap<String, Arc<ExploreDocument>>,
    notes: &mut Vec<(usize, String)>,
) {
    let allow_small = matches.len() <= SMALL_DEF_INLINE_MAX_MATCHES;
    let mut groups = HashSet::new();
    for m in matches {
        let Some(doc) = sources.get(&m.path) else {
            m.scope = None;
            continue;
        };
        m.scope = pick_tightest_scope(doc.outline.get().unwrap(), |s| {
            s.start_line <= m.line && m.line <= s.end_line
        });
        let Some(scope) = &m.scope else { continue };
        if m.line != scope.start_line {
            let key = (&m.path, scope.name.clone(), scope.start_line);
            if groups.len() < SCOPE_MAX_GROUPS {
                groups.insert(key);
            } else if !groups.contains(&key) {
                m.scope = None;
            }
            continue;
        }
        let small = paren_delta(&m.text) <= 0;
        if small
            && !(allow_small
                && (2..=SMALL_DEF_INLINE_MAX_LINES)
                    .contains(&(scope.end_line - scope.start_line + 1)))
        {
            continue;
        }
        let from = m.line.saturating_sub(1);
        let limit = if small {
            SMALL_DEF_INLINE_MAX_LINES
        } else {
            SIGNATURE_MAX_LINES
        };
        let to = scope.end_line.min(doc.line_count()).min(from + limit);
        let lines: Vec<_> = (from..to).filter_map(|i| doc.line(i)).collect();
        let text = if small {
            small_definition_source(&lines)
        } else {
            join_multiline_signature(&lines)
        };
        if let Some(text) = text {
            if small && notes.len() < 3 {
                callee_notes(doc, &m.path, scope, &text, item, notes);
            }
            m.text = redact_secrets(&text).0;
        }
    }
}

impl OlemEngine {
    async fn scope_documents(
        &self,
        paths: Vec<String>,
        documents: &Arc<ExploreDocuments>,
    ) -> Result<HashMap<String, Arc<ExploreDocument>>> {
        let (outlines, ..) = self.outline_documents(&paths, documents, true).await?;
        Ok(outlines.into_iter().collect())
    }

    pub(super) async fn annotate_match_scopes(
        &self,
        mut results: Vec<ExploreResultItem>,
        documents: &Arc<ExploreDocuments>,
    ) -> Result<Vec<ExploreResultItem>> {
        let mut paths = BTreeSet::new();
        for item in &results {
            if let ExploreResultItem::Matches { matches, .. } = item
                && scope_eligible(item)
            {
                paths.extend(matches.iter().map(|m| m.path.clone()));
            }
        }
        if paths.is_empty() {
            return Ok(results);
        }
        let sources = self
            .scope_documents(paths.into_iter().collect(), documents)
            .await?;
        documents
            .run(move |docs| {
                let mut notes = Vec::new();
                for (idx, item) in results.iter_mut().enumerate() {
                    docs.check_cancelled()?;
                    if scope_eligible(item)
                        && let ExploreResultItem::Matches { matches, .. } = item
                    {
                        annotate_matches(idx, matches, &sources, &mut notes);
                    }
                }
                for (idx, text) in notes.into_iter().rev() {
                    results.insert(idx + 1, ExploreResultItem::Note { text });
                }
                Ok(results)
            })
            .await
    }

    pub(super) async fn annotate_slice_scopes(
        &self,
        slices: &mut [FileSliceResult],
        documents: &Arc<ExploreDocuments>,
        include_micro_defs: bool,
    ) -> Result<()> {
        let enclosing_ok = |s: &FileSliceResult| is_real_slice(s) && s.start_line > 1;
        let micro_ok = |s: &FileSliceResult| {
            include_micro_defs
                && is_real_slice(s)
                && !(s.start_line == 1 && s.end_line >= s.total_lines)
        };
        let mut paths = Vec::new();
        for s in slices.iter().filter(|s| enclosing_ok(s) || micro_ok(s)) {
            if !paths.contains(&s.path) {
                paths.push(s.path.clone());
                if paths.len() == SLICE_SCOPE_MAX_FILES {
                    break;
                }
            }
        }
        let sources = self.scope_documents(paths, documents).await?;
        let mut requested = HashMap::<String, Vec<(usize, usize)>>::new();
        if include_micro_defs && slices.len() > 1 {
            for s in slices.iter().filter(|s| is_real_slice(s)) {
                requested
                    .entry(s.path.clone())
                    .or_default()
                    .push((s.start_line, s.end_line));
            }
        }
        for s in slices {
            let Some(doc) = sources.get(&s.path) else {
                continue;
            };
            if enclosing_ok(s) {
                s.scope = pick_tightest_scope(doc.outline.get().unwrap(), |sym| {
                    !is_container_only_kind(&sym.kind)
                        && sym.start_line < s.start_line
                        && sym.end_line >= s.end_line
                        && sym.end_line >= s.start_line + 3
                });
            }
            if micro_ok(s) {
                let ranges = requested.get(&s.path).map_or(&[][..], Vec::as_slice);
                append_referenced_symbols(s, doc, ranges);
            }
        }
        Ok(())
    }
}

pub(super) fn miss_note(
    item: ExploreResultItem,
    labels: &HashMap<usize, MissHint>,
) -> Option<(usize, ExploreResultItem)> {
    let ExploreResultItem::Matches {
        query_index,
        total_matches,
        count_truncated,
        matches,
        ..
    } = item
    else {
        return None;
    };
    let label = labels.get(&query_index)?;
    if matches!(label, MissHint::Wider(_)) && (total_matches == 0 || matches.is_empty()) {
        return None;
    }
    let listed: Vec<String> = matches
        .iter()
        .take(WIDEN_LISTED_MATCHES)
        .map(|m| format!("{}:{}", m.path, m.line))
        .collect();
    let MissHint::Wider(label) = label else {
        let count = if count_truncated { "at least " } else { "" };
        let mut text = format!(
            "[q#{query_index}: no literal match. For | or .* use kind=regex (same scope, total={count}{total_matches}"
        );
        if !listed.is_empty() {
            text.push_str(", e.g. ");
            text.push_str(&listed.join(", "));
        }
        text.push_str(")]");
        return Some((query_index, ExploreResultItem::Note { text }));
    };
    if total_matches > WIDEN_MAX_TOTAL || count_truncated {
        return None;
    }
    let more = total_matches.saturating_sub(listed.len());
    let mut text = format!(
        "[q#{query_index}: 0 matches under {label}; elsewhere: {}",
        listed.join(", ")
    );
    if more > 0 {
        text.push_str(&format!(" (+{more} more)"));
    }
    text.push(']');
    if total_matches <= WIDEN_MAX_RESULTS {
        for m in matches.iter().take(WIDEN_MAX_RESULTS) {
            let snippet = m.text.trim();
            let scope_tag = match m.scope.as_ref() {
                Some(sc) if sc.start_line == m.line && sc.end_line > m.line => {
                    format!(" [→L{}]", sc.end_line)
                }
                Some(sc) if sc.start_line != m.line => {
                    format!(
                        " [in {} def L{}, L{}-{}]",
                        sc.name, sc.start_line, sc.start_line, sc.end_line
                    )
                }
                _ => String::new(),
            };
            text.push_str(&format!(
                "\n  {}:{}{}: {}",
                m.path, m.line, scope_tag, snippet
            ));
        }
    }
    Some((query_index, ExploreResultItem::Note { text }))
}
