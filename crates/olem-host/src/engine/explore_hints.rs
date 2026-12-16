use super::explore::{ExploreDocuments, ExploreFallbackBudget};
use super::*;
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

fn collect_ident_tokens(haystack: &str, min_len: usize) -> HashSet<&str> {
    let bytes = haystack.as_bytes();
    let mut out = HashSet::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if is_ident_byte(bytes[i]) {
            let start = i;
            i += 1;
            while i < bytes.len() && is_ident_byte(bytes[i]) {
                i += 1;
            }
            if i - start >= min_len {
                out.insert(&haystack[start..i]);
            }
        } else {
            i += 1;
        }
    }
    out
}

fn collect_any_call_tokens(haystack: &str, min_len: usize) -> HashSet<&str> {
    let bytes = haystack.as_bytes();
    let mut out = HashSet::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && is_ident_byte(bytes[i]) {
                i += 1;
            }
            let tok = &haystack[start..i];
            if tok.len() >= min_len
                && !matches!(
                    tok,
                    "Some" | "None" | "format" | "vec" | "json" | "match" | "while" | "return"
                )
            {
                let mut j = i;
                while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                    j += 1;
                }
                if bytes.get(j) == Some(&b'(') || bytes[j..].starts_with(b"::<") {
                    out.insert(tok);
                }
            }
        } else {
            i += 1;
        }
    }
    out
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
        if s > 0 && e >= s && e - s + 1 <= DECISIVE_DEF_MAX_LINES {
            return Some((path, s, e));
        }
        return None;
    }
    let (_, last_paren) = tail.rsplit_once(" (L")?;
    let span = last_paren.strip_suffix(")]")?;
    let (s_str, e_str) = span.split_once('-')?;
    let (s, e) = (s_str.parse::<usize>().ok()?, e_str.parse::<usize>().ok()?);
    if s > 0
        && e >= s
        && (DECISIVE_DEF_MIN_LINES..=DECISIVE_DEF_MAX_LINES).contains(&(e - s + 1))
    {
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

fn restricted_query_label(q: &ExploreQuery) -> Option<(ExploreQuery, String)> {
    let (path, glob) = match q {
        ExploreQuery::Lexical { path, glob, .. }
        | ExploreQuery::Regex { path, glob, .. }
        | ExploreQuery::Ast { path, glob, .. } => (path, glob),
        _ => return None,
    };
    let path_label = path.as_deref().filter(|p| !matches!(*p, "" | "." | "./"));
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
    if let ExploreQuery::Lexical {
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
    } = &mut widened
    {
        *path = None;
        *glob = None;
        *max_results = Some(WIDEN_MAX_RESULTS);
    }
    Some((widened, parts.join(" ")))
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
                ..Default::default()
            });
            if specs.len() >= 5 {
                return specs;
            }
        }
    }
    specs
}

impl OlemEngine {
    pub(super) async fn annotate_match_scopes(
        &self,
        _root: &Path,
        results: &mut Vec<ExploreResultItem>,
        documents: &Arc<ExploreDocuments>,
    ) {
        let paths: Vec<String> = results
            .iter()
            .filter(|i| scope_eligible(i))
            .filter_map(|i| match i {
                ExploreResultItem::Matches { matches, .. } => Some(matches),
                _ => None,
            })
            .flatten()
            .map(|m| m.path.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if paths.is_empty() {
            return;
        }
        let Ok((outlines, _)) = self.resolve_cached_outlines(&paths, documents, true).await else {
            return;
        };
        let by_path: HashMap<&str, &FileOutline> =
            outlines.iter().map(|o| (o.path.as_str(), o)).collect();

        let mut sig_jobs = Vec::new();
        for (item_idx, item) in results.iter_mut().enumerate() {
            if !scope_eligible(item) {
                continue;
            }
            let ExploreResultItem::Matches { matches, .. } = item else {
                continue;
            };
            let allow_small = matches.len() <= SMALL_DEF_INLINE_MAX_MATCHES;
            for m in matches.iter_mut() {
                m.scope = by_path.get(m.path.as_str()).and_then(|o| {
                    pick_tightest_scope(o, |s| s.start_line <= m.line && m.line <= s.end_line)
                });
            }
            let mut allowed_groups: HashSet<(String, String, usize)> = HashSet::new();
            for m in matches.iter_mut() {
                let keep = match m.scope.as_ref() {
                    Some(s) if m.line != s.start_line => {
                        let gkey = (m.path.clone(), s.name.clone(), s.start_line);
                        if allowed_groups.contains(&gkey) {
                            true
                        } else if allowed_groups.len() < SCOPE_MAX_GROUPS {
                            allowed_groups.insert(gkey);
                            true
                        } else {
                            false
                        }
                    }
                    _ => true,
                };
                if !keep {
                    m.scope = None;
                }
            }
            for (match_idx, m) in matches.iter().enumerate() {
                let Some(sc) = m.scope.as_ref().filter(|s| s.start_line == m.line) else {
                    continue;
                };
                if paren_delta(&m.text) > 0 {
                    sig_jobs.push((
                        item_idx,
                        match_idx,
                        m.path.clone(),
                        m.line,
                        sc.end_line,
                        false,
                        sc.name.clone(),
                    ));
                } else if allow_small
                    && (2..=SMALL_DEF_INLINE_MAX_LINES)
                        .contains(&(sc.end_line.saturating_sub(sc.start_line) + 1))
                {
                    sig_jobs.push((
                        item_idx,
                        match_idx,
                        m.path.clone(),
                        m.line,
                        sc.end_line,
                        true,
                        sc.name.clone(),
                    ));
                }
            }
        }
        if sig_jobs.is_empty() {
            return;
        }
        let mut outline_syms: HashMap<String, Vec<(String, String, usize, usize)>> = HashMap::new();
        if sig_jobs.iter().any(|j| j.5) {
            for o in &outlines {
                let syms: Vec<(String, String, usize, usize)> = o
                    .symbols
                    .iter()
                    .filter(|s| {
                        !is_declaration_kind(&s.kind)
                            && !is_container_only_kind(&s.kind)
                            && s.end_line >= s.start_line
                    })
                    .map(|s| {
                        let short = s
                            .name
                            .rsplit("::")
                            .next()
                            .unwrap_or(&s.name)
                            .rsplit('.')
                            .next()
                            .unwrap_or(&s.name)
                            .to_string();
                        (s.name.clone(), short, s.start_line, s.end_line)
                    })
                    .collect();
                if !syms.is_empty() {
                    outline_syms.insert(o.path.clone(), syms);
                }
            }
        }
        let docs = Arc::clone(documents);
        let Ok((patches, wrapper_notes)) = self
            .run_explore_blocking(documents, move || {
                let mut patches = Vec::with_capacity(sig_jobs.len());
                let mut wrapper_notes: Vec<(usize, String)> = Vec::new();
                let mut seen_notes: HashSet<String> = HashSet::new();
                for (item_idx, match_idx, path, line, end_line, is_small, sc_name) in sig_jobs {
                    if docs.check_cancelled().is_err() {
                        break;
                    }
                    let Ok(doc) = docs.get(Path::new(&path)) else {
                        continue;
                    };
                    let from = line.saturating_sub(1);
                    let to = end_line.min(doc.line_count()).min(
                        from + if is_small {
                            SMALL_DEF_INLINE_MAX_LINES
                        } else {
                            SIGNATURE_MAX_LINES
                        },
                    );
                    if from >= to {
                        continue;
                    }
                    let window: Vec<&str> = (from..to).filter_map(|i| doc.line(i)).collect();
                    let collapsed = if is_small {
                        small_definition_source(&window)
                    } else {
                        join_multiline_signature(&window)
                    };
                    if let Some(text) = collapsed {
                        if is_small
                            && wrapper_notes.len() < 3
                            && let Some(syms) = outline_syms.get(&path)
                        {
                            let sc_leaf = sc_name
                                .rsplit("::")
                                .next()
                                .unwrap_or(&sc_name)
                                .rsplit('.')
                                .next()
                                .unwrap_or(&sc_name);
                            let idents = collect_called_ident_tokens(&text, sc_leaf, 4);
                            let mut hop1_seen: HashSet<&str> = HashSet::new();
                            let mut hop1_count = 0usize;
                            let format_target_range = |t_start: usize, t_end: usize| -> String {
                                if let Some((param, s_start, s_end, hits)) =
                                    find_wrapper_param_span(&doc, &text, t_start, t_end)
                                {
                                    if s_end.saturating_sub(s_start) + 1 <= DECISIVE_DEF_MAX_LINES {
                                        return format!(
                                            "L{t_start}-{t_end}; uses '{param}' at L{s_start}-{s_end}"
                                        );
                                    }
                                    let list = hits
                                        .iter()
                                        .map(|h| format!("L{h}"))
                                        .collect::<Vec<_>>()
                                        .join(", ");
                                    return format!("L{t_start}-{t_end}; uses '{param}' at {list}");
                                }
                                format!("L{t_start}-{t_end}")
                            };
                            for (c_full, c_short, c_start, c_end) in syms {
                                if hop1_count >= 2 || wrapper_notes.len() >= 3 {
                                    break;
                                }
                                if c_short.len() < 4
                                    || c_short == sc_leaf
                                    || c_full == &sc_name
                                    || (*c_start <= end_line && *c_end >= line)
                                    || !idents.contains(c_short.as_str())
                                    || !hop1_seen.insert(c_short.as_str())
                                {
                                    continue;
                                }
                                hop1_count += 1;
                                let c_lines = c_end.saturating_sub(*c_start) + 1;
                                let note = if c_lines <= SMALL_DEF_INLINE_MAX_LINES {
                                    let cf = c_start.saturating_sub(1);
                                    let ct = (*c_end).min(doc.line_count());
                                    let c_raw = (cf..ct)
                                        .filter_map(|i| doc.line(i))
                                        .map(str::trim)
                                        .filter(|l| !l.is_empty())
                                        .collect::<Vec<_>>()
                                        .join(" ");
                                    let c_safe = redact_secrets(&c_raw).0;
                                    let preview = match c_safe.char_indices().nth(110) {
                                        Some((cut, _)) => format!("{}…", &c_safe[..cut]),
                                        None => c_safe.clone(),
                                    };
                                    let idents2 = collect_called_ident_tokens(&c_raw, c_short, 4);
                                    let hop2 = syms.iter().find(|(c2_full, c2_short, c2_s, c2_e)| {
                                        c2_short.len() >= 4
                                            && c2_short != sc_leaf
                                            && c2_short != c_short
                                            && c2_full != &sc_name
                                            && c2_full != c_full
                                            && !(*c2_s <= end_line && *c2_e >= line)
                                            && !(*c2_s <= *c_end && *c2_e >= *c_start)
                                            && idents2.contains(c2_short.as_str())
                                    });
                                    if let Some((c2_full, _, c2_s, c2_e)) = hop2 {
                                        let target_range = format_target_range(*c2_s, *c2_e);
                                        format!(
                                            "[same-file wrapper in {path}: {sc_name} (L{line}-{end_line}) -> {c_full} (L{c_start}-{c_end}: `{preview}`) -> {c2_full} ({target_range})]"
                                        )
                                    } else {
                                        format!(
                                            "[same-file callee in {path}: {sc_name} (L{line}-{end_line}) -> {c_full} (L{c_start}-{c_end}: `{preview}`)]"
                                        )
                                    }
                                } else {
                                    let target_range = format_target_range(*c_start, *c_end);
                                    format!(
                                        "[same-file callee in {path}: {sc_name} (L{line}-{end_line}) -> {c_full} ({target_range})]"
                                    )
                                };
                                if seen_notes.insert(note.clone()) {
                                    wrapper_notes.push((item_idx, note));
                                }
                            }
                        }
                        patches.push((item_idx, match_idx, redact_secrets(&text).0));
                    }
                }
                (patches, wrapper_notes)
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
        if !wrapper_notes.is_empty() {
            let mut by_item: BTreeMap<usize, Vec<String>> = BTreeMap::new();
            for (item_idx, note) in wrapper_notes {
                by_item.entry(item_idx).or_default().push(note);
            }
            for (item_idx, notes) in by_item.into_iter().rev() {
                let insert_at = (item_idx + 1).min(results.len());
                for (offset, text) in notes.into_iter().enumerate() {
                    results.insert(insert_at + offset, ExploreResultItem::Note { text });
                }
            }
        }
    }

    pub(super) async fn annotate_slice_scopes(
        &self,
        _root: &Path,
        slices: &mut [FileSliceResult],
        documents: &Arc<ExploreDocuments>,
        include_micro_defs: bool,
    ) {
        let is_real = |s: &FileSliceResult| {
            !s.cache_hit
                && !s.content.is_empty()
                && !s.content.starts_with("[Error]")
                && !s.content.starts_with("[Redirect]")
        };
        let enclosing_ok = |s: &FileSliceResult| is_real(s) && s.start_line > 1;
        let micro_ok = |s: &FileSliceResult| {
            include_micro_defs && is_real(s) && !(s.start_line == 1 && s.end_line >= s.total_lines)
        };
        let mut paths = Vec::new();
        for s in slices.iter().filter(|s| enclosing_ok(s) || micro_ok(s)) {
            if paths.len() < SLICE_SCOPE_MAX_FILES && !paths.contains(&s.path) {
                paths.push(s.path.clone());
            }
        }
        if paths.is_empty() {
            return;
        }
        let Ok((outlines, _)) = self.resolve_cached_outlines(&paths, documents, true).await else {
            return;
        };
        let by_path: HashMap<&str, &FileOutline> =
            outlines.iter().map(|o| (o.path.as_str(), o)).collect();

        let (mut micro_jobs, mut ptr_footers) = (Vec::new(), Vec::new());
        for (slice_idx, s) in slices.iter_mut().enumerate() {
            if enclosing_ok(s) {
                s.scope = by_path.get(s.path.as_str()).and_then(|o| {
                    pick_tightest_scope(o, |sym| {
                        !is_container_only_kind(&sym.kind)
                            && sym.start_line < s.start_line
                            && sym.end_line >= s.end_line
                            && sym.end_line >= s.start_line + 3
                    })
                });
            }
            if micro_ok(s)
                && let Some(outline) = by_path.get(s.path.as_str())
            {
                let content_idents = collect_ident_tokens(&s.content, 4);
                let called_idents = collect_any_call_tokens(&s.content, 4);
                let (mut spans, mut larger_ptrs, mut larger_bytes, mut seen) =
                    (Vec::new(), Vec::new(), 0usize, HashSet::new());
                for sym in &outline.symbols {
                    if spans.len() >= 3 && larger_ptrs.len() >= 4 {
                        break;
                    }
                    let span_lines = sym.end_line.saturating_sub(sym.start_line) + 1;
                    let short = sym.name.rsplit("::").next().unwrap_or(&sym.name);
                    let requires_call = matches!(
                        sym.kind.as_str(),
                        "fn" | "function" | "method" | "def"
                    ) || sym.name.contains("::")
                        || sym.name.contains('.');
                    let referenced = if requires_call {
                        called_idents.contains(short)
                    } else {
                        content_idents.contains(short)
                    };
                    if is_declaration_kind(&sym.kind)
                        || is_container_only_kind(&sym.kind)
                        || span_lines == 0
                        || !(sym.end_line < s.start_line || sym.start_line > s.end_line)
                        || short.len() < 4
                        || !seen.insert(short)
                        || !referenced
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
                    micro_jobs.push((slice_idx, s.path.clone(), spans));
                }
                if !larger_ptrs.is_empty() {
                    ptr_footers.push((
                        slice_idx,
                        format!(
                            "\n[same-file symbols referenced above: {}]",
                            larger_ptrs.join(", ")
                        ),
                    ));
                }
            }
        }
        let mut all_footers = Vec::new();
        if !micro_jobs.is_empty() {
            const LINE_MAX: usize = 180;
            const FOOTER_MAX: usize = 380;
            let build_footer = |doc: &super::explore::ExploreDocument,
                                spans: &[(usize, usize)]|
             -> Option<String> {
                let (mut lines_out, mut used) = (Vec::new(), 0usize);
                for &(start_l, end_l) in spans {
                    let from = start_l.saturating_sub(1);
                    let to = end_l
                        .min(doc.line_count())
                        .min(from + SMALL_DEF_INLINE_MAX_LINES);
                    if from >= to {
                        continue;
                    }
                    let joined = (from..to)
                        .filter_map(|i| doc.line(i))
                        .map(str::trim)
                        .filter(|l| !l.is_empty())
                        .collect::<Vec<_>>()
                        .join(" ");
                    if joined.is_empty() || joined.len() > LINE_MAX {
                        continue;
                    }
                    let entry = format!("  L{start_l}: {}", redact_secrets(&joined).0);
                    if used + entry.len() + 1 > FOOTER_MAX {
                        break;
                    }
                    used += entry.len() + 1;
                    lines_out.push(entry);
                }
                (!lines_out.is_empty()).then(|| {
                    format!(
                        "\n[same-file defs referenced above]\n{}",
                        lines_out.join("\n")
                    )
                })
            };

            let mut deferred_jobs = Vec::new();
            for (slice_idx, path, spans) in micro_jobs {
                if let Some(doc) = documents.get_cached(Path::new(&path)) {
                    if let Some(f) = build_footer(&doc, &spans) {
                        all_footers.push((slice_idx, f));
                    }
                } else {
                    deferred_jobs.push((slice_idx, path, spans));
                }
            }
            if !deferred_jobs.is_empty() {
                let docs = Arc::clone(documents);
                if let Ok(footers) = self
                    .run_explore_blocking(documents, move || {
                        let mut out = Vec::new();
                        for (slice_idx, path, spans) in deferred_jobs {
                            if docs.check_cancelled().is_err() {
                                break;
                            }
                            let Ok(doc) = docs.get(Path::new(&path)) else {
                                continue;
                            };
                            if let Some(f) = build_footer(&doc, &spans) {
                                out.push((slice_idx, f));
                            }
                        }
                        out
                    })
                    .await
                {
                    all_footers.extend(footers);
                }
            }
        }
        all_footers.extend(ptr_footers);
        for (slice_idx, footer) in all_footers {
            slices[slice_idx].content.push_str(&footer);
        }
    }

    pub(super) async fn widen_zero_hit_queries(
        &self,
        root: &Path,
        req_queries: &[ExploreQuery],
        results: &[(usize, ExploreResultItem)],
        documents: &Arc<ExploreDocuments>,
        fallback_budget: &Arc<ExploreFallbackBudget>,
    ) -> Vec<(usize, String)> {
        let (mut widened, mut labels) = (Vec::new(), HashMap::new());
        for (_, item) in results {
            if let ExploreResultItem::Matches {
                query_index,
                total_matches: 0,
                files,
                matches,
                ..
            } = item
                && files.is_empty()
                && matches.is_empty()
                && let Some((wq, label)) = req_queries
                    .get(*query_index)
                    .and_then(restricted_query_label)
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
        let (root_owned, active_ref, scan_cancel) = (
            root.to_path_buf(),
            Arc::clone(&self.active_explore_scans),
            documents.scan_cancel(),
        );
        let Ok(Ok(mut resp)) = self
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
            .await
        else {
            return Vec::new();
        };
        self.annotate_match_scopes(root, &mut resp.results, documents)
            .await;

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
            if total_matches <= WIDEN_MAX_RESULTS {
                for m in matches.iter().take(WIDEN_MAX_RESULTS) {
                    let snippet = redact_secrets(m.text.trim()).0;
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
            notes.push((query_index, text));
        }
        notes
    }
}
