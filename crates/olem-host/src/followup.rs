use olem_graph::map::is_test_like_rel_path;
use olem_graph::outline::Tree;
use olem_proto::{
    ApplyRequest, ApplyResponse, ExploreResponse, ExploreResultItem, FileOutline, FileSliceResult,
    GrammarId, ImpactRequest, ImpactResponse, SliceRequest, VerifyResponse,
};
use std::collections::{HashMap, HashSet};
use std::path::Path;

const FAILING_TEST_READ_MAX_SPAN: usize = 45;
const FAILING_TEST_READ_TAIL_LINES: usize = 5;

fn is_strict_relative_path(raw: &str) -> bool {
    !raw.is_empty()
        && !raw.starts_with(['/', '\\'])
        && !matches!(raw.as_bytes(), [b'a'..=b'z' | b'A'..=b'Z', b':', ..])
        && !raw.split(['/', '\\']).any(|s| s == "..")
}

/// Builds a `path:start-end` read spec covering the failing test body from verify diagnostics.
pub(crate) fn failing_test_read_spec(
    diag: &olem_proto::FailureDiagnosticSnapshot,
) -> Option<String> {
    let (file, line) = diag.frames.iter().find_map(|f| {
        let file = f.file.as_deref()?;
        Some((file, f.line?))
    })?;
    if !is_strict_relative_path(file) {
        return None;
    }
    let from_frames = diag
        .frames
        .iter()
        .filter(|f| f.file.as_deref() == Some(file))
        .filter_map(|f| f.line);
    let from_slice = diag.source_slice.iter().filter_map(|l| {
        l.trim_start()
            .strip_prefix('L')?
            .split_once(':')?
            .0
            .parse::<usize>()
            .ok()
    });
    let start = from_frames.chain(from_slice).chain([line]).min()?;
    let end = line.checked_add(FAILING_TEST_READ_TAIL_LINES)?;
    (start < line && end - start <= FAILING_TEST_READ_MAX_SPAN)
        .then(|| format!("{file}:{start}-{end}"))
}

pub(crate) const AUTO_ATTACH_SLICE_BUDGET_CAP_BYTES: usize = 8 * 1024;
const AUTO_SLICE_CONFIDENCE_THRESHOLD: u8 = 70;

struct WholeFileLimit {
    bytes: u64,
    lines: usize,
}

const IMPACT_LIMIT: WholeFileLimit = WholeFileLimit {
    bytes: 3_600,
    lines: 90,
};
const VERIFY_LIMIT: WholeFileLimit = WholeFileLimit {
    bytes: 2_800,
    lines: 70,
};

fn read_text_regular_file(path: &Path) -> Option<String> {
    String::from_utf8(olem_proto::read_regular_file(path).ok()?).ok()
}

fn is_safe_rel_workspace_file(root: &Path, rel: &str) -> bool {
    is_strict_relative_path(rel)
        && olem_proto::try_normalize_canon_path(&root.join(rel)).is_ok_and(|path| {
            path.is_file()
                && (path.starts_with(root)
                    || path.starts_with(olem_proto::normalize_canon_path(root)))
        })
}

fn is_small_file_candidate_meta(root: &Path, rel: &str, max_bytes: u64) -> bool {
    let Ok(meta) = std::fs::metadata(root.join(rel)) else {
        return false;
    };
    meta.is_file() && meta.len() > 0 && meta.len() <= max_bytes
}

fn push_slices(
    out: &mut Vec<SliceRequest>,
    root: &Path,
    path: &str,
    limit: WholeFileLimit,
    ranges: Vec<(usize, usize)>,
    symbol: Option<&str>,
    fresh: bool,
) -> bool {
    let small = is_small_file_candidate_meta(root, path, limit.bytes);
    if small || (ranges.is_empty() && symbol.is_some()) {
        out.push(SliceRequest {
            path: path.into(),
            fresh,
            symbol: symbol.map(str::to_owned),
            max_whole_file_lines: small.then_some(limit.lines),
            fallback_ranges: ranges,
            ..Default::default()
        });
    } else if ranges.is_empty() {
        return false;
    } else {
        out.extend(ranges.into_iter().map(|(start, end)| SliceRequest {
            path: path.into(),
            fresh,
            start_line: Some(start),
            end_line: Some(end),
            ..Default::default()
        }));
    }
    true
}

fn merge_line_windows(
    lines: &[usize],
    before: usize,
    after: usize,
    merge_gap: usize,
    max_span: usize,
    max_windows: usize,
) -> Vec<(usize, usize)> {
    let mut sorted: Vec<usize> = lines.iter().copied().filter(|&l| l > 0).collect();
    if sorted.is_empty() || max_windows == 0 {
        return Vec::new();
    }
    sorted.sort_unstable();
    sorted.dedup();
    let mut windows: Vec<(usize, usize)> = Vec::new();
    for line in sorted {
        let s = line.saturating_sub(before).max(1);
        let e = line.saturating_add(after);
        if let Some((cur_s, last_e)) = windows.last_mut()
            && s <= last_e.saturating_add(merge_gap)
        {
            let candidate_e = (*last_e).max(e);
            if candidate_e.saturating_sub(*cur_s) <= max_span {
                *last_e = candidate_e;
                continue;
            }
        }
        let s = windows
            .last()
            .map_or(s, |&(_, last_e)| s.max(last_e.saturating_add(1)));
        if s > e {
            continue;
        }
        if windows.len() >= max_windows {
            break;
        }
        windows.push((s, e));
    }
    windows
}

#[derive(Default)]
struct LineSites<'a> {
    order: Vec<&'a str>,
    lines: HashMap<&'a str, Vec<usize>>,
}

impl<'a> LineSites<'a> {
    fn record(&mut self, file: &'a str, line: usize) {
        let lines = self.lines.entry(file).or_insert_with(|| {
            self.order.push(file);
            Vec::new()
        });
        if line > 0 {
            lines.push(line);
        }
    }
}

pub(crate) fn is_hop2_detail(detail: &str) -> bool {
    detail == "hop2" || detail.starts_with("hop2|")
}

fn edge_slice_confidence(edge: &olem_proto::SemanticEdge) -> u8 {
    if edge.source.is_exact() {
        100
    } else if edge.source == olem_proto::EdgeSource::SyntaxInferred {
        // Syntax-inferred callers still have a concrete source location. Keep
        // hop2 edges eligible so every reported caller can receive context.
        75
    } else {
        0
    }
}

/// Keep target, callers, tests and module edges in that order. Whole-file
/// eligibility uses metadata only so the actual read can share ExploreDocument.
pub(crate) fn impact_followup_slice_requests(
    root: &Path,
    req: &ImpactRequest,
    resp: &ImpactResponse,
) -> Vec<SliceRequest> {
    let mut external = LineSites::default();
    let mut internal = LineSites::default();
    let mut modules = LineSites::default();
    let eligible_links: Vec<&olem_proto::SemanticEdge> = resp
        .exact_edges
        .iter()
        .chain(&resp.inferred_edges)
        .filter(|e| {
            !e.source.is_co_change() && edge_slice_confidence(e) >= AUTO_SLICE_CONFIDENCE_THRESHOLD
        })
        .collect();
    let definition = resp
        .analysis
        .as_ref()
        .and_then(|a| {
            a.targets
                .iter()
                .find(|t| {
                    t.status == olem_proto::SymbolStatus::Found
                        && olem_proto::impact_query::ScopedSymbol::parse(&t.query).is_some()
                })
                .and_then(|t| t.candidates.first())
        })
        .filter(|c| is_safe_rel_workspace_file(root, &c.file));
    let target = if let Some(c) = definition {
        Some(&c.file)
    } else if req.paths.is_empty() {
        eligible_links
            .iter()
            .copied()
            .find(|e| !is_hop2_detail(&e.detail) && is_safe_rel_workspace_file(root, &e.to_file))
            .map(|e| &e.to_file)
    } else {
        req.paths
            .iter()
            .find(|p| is_safe_rel_workspace_file(root, p))
    };
    let target_paths: HashSet<_> = req.paths.iter().chain(target).map(String::as_str).collect();
    let mut direct = HashSet::new();
    for edge in eligible_links.iter().copied() {
        let path = edge.from_file.as_str();
        let outside = edge.from_file != edge.to_file && !target_paths.contains(path);
        if outside && !is_hop2_detail(&edge.detail) && edge.from_line > 0 {
            direct.insert(path);
        }
        let sites = match (outside, edge.from_symbol.as_str()) {
            (false, "<module>") => continue,
            (true, "<module>") => &mut modules,
            (true, _) => &mut external,
            (false, _) => &mut internal,
        };
        sites.record(path, edge.from_line);
    }

    // A broad impact result can fill the entire source budget with examples
    // and second-hop callers before the first production call site.
    external.order.sort_by_key(|&path| {
        (
            !direct.contains(path),
            path.split('/').any(|p| matches!(p, "examples" | "benches")),
            is_test_like_rel_path(path),
        )
    });
    let mut requests = Vec::new();
    let selected_target = target.and_then(|target| {
        let mut lines = Vec::new();
        lines.extend(req.line);
        lines.extend(definition.map(|c| c.line));
        if let Some(slice) = &resp.slice
            && &slice.path == target
        {
            lines.push(slice.target_line);
        }
        lines.extend(
            eligible_links
                .iter()
                .copied()
                .filter(|e| &e.to_file == target && !is_hop2_detail(&e.detail))
                .map(|e| e.to_line),
        );
        // Reserve windows for the definitions first. A distant same-file
        // caller can use the second window when only one definition is shown.
        let mut ranges = merge_line_windows(&lines, 12, 22, 12, 90, 2);
        if let Some(callers) = internal.lines.remove(target.as_str()) {
            if ranges.is_empty() {
                ranges = merge_line_windows(&callers, 12, 22, 12, 90, 2);
            } else if let [(lo, hi)] = ranges.as_slice()
                && let Some(&caller) = callers.iter().find(|&&line| line < *lo || line > *hi)
            {
                lines.push(caller);
                ranges = merge_line_windows(&lines, 12, 22, 12, 90, 2);
            }
        }
        push_slices(
            &mut requests,
            root,
            target,
            IMPACT_LIMIT,
            ranges,
            definition
                .map(|c| c.symbol.as_str())
                .or_else(|| req.symbols.first().map(String::as_str)),
            false,
        )
        .then_some(target.as_str())
    });
    let mut seen: HashSet<_> = selected_target.into_iter().collect();
    let direct_test = resp.affected_tests.iter().any(|test| {
        let path = test.split_once("::").map_or(test.as_str(), |(p, _)| p);
        direct.contains(path) && external.lines.contains_key(path)
    });
    let mut tests = resp
        .affected_tests
        .iter()
        .filter(|test| !test.contains("(inline unit tests)"))
        .filter_map(|test| {
            let (path, symbol) =
                test.split_once("::")
                    .map_or((test.trim(), None), |(path, rest)| {
                        (
                            path.trim(),
                            rest.rsplit("::")
                                .next()
                                .map(str::trim)
                                .filter(|s| !s.is_empty()),
                        )
                    });
            if direct_test && !direct.contains(path) && symbol.is_none() {
                return None;
            }
            let max = if symbol.is_some() {
                256 * 1024
            } else {
                IMPACT_LIMIT.bytes
            };
            if direct.contains(path)
                && let Some(lines) = external.lines.get(path)
                && is_safe_rel_workspace_file(root, path)
            {
                return Some((path, symbol, merge_line_windows(lines, 12, 18, 10, 60, 1)));
            }
            (Some(path) != selected_target
                && is_safe_rel_workspace_file(root, path)
                && is_small_file_candidate_meta(root, path, max))
            .then(|| {
                let fallback = if symbol.is_some() {
                    Vec::new()
                } else {
                    vec![(1, 60)]
                };
                (path, symbol, fallback)
            })
        })
        .peekable();

    // Check paths only as we consume each group. Invalid paths do not use
    // a caller slot, and a valid affected test keeps one slot before modules.
    let mut add = |out: &mut Vec<_>, path, symbol, ranges| {
        !seen.contains(path)
            && push_slices(out, root, path, IMPACT_LIMIT, ranges, symbol, false)
            && seen.insert(path)
    };
    let caller_cap = if tests.peek().is_some() { 5 } else { 6 };
    for (group, count) in [(&external, 4), (&internal, 1)] {
        let eligible = group
            .order
            .iter()
            .filter(|p| is_safe_rel_workspace_file(root, p));
        for &path in eligible.take(count) {
            if requests.len() >= caller_cap {
                break;
            }
            if let Some(lines) = group.lines.get(path) {
                add(
                    &mut requests,
                    path,
                    None,
                    merge_line_windows(lines, 12, 18, 10, 60, 2),
                );
            }
        }
    }
    requests.truncate(caller_cap);

    tests
        .by_ref()
        .any(|(path, symbol, fallback)| add(&mut requests, path, symbol, fallback));
    for path in modules.order {
        if requests.len() >= 6 {
            break;
        }
        if is_safe_rel_workspace_file(root, path) {
            let ranges = merge_line_windows(&modules.lines[path], 10, 14, 8, 40, 1);
            add(&mut requests, path, None, ranges);
        }
    }
    while requests.len() < 6
        && let Some((path, symbol, fallback)) = tests.next()
    {
        add(&mut requests, path, symbol, fallback);
    }

    let attach_cochanges = req.symbols.is_empty()
        || req.symbols.iter().any(|s| {
            let name =
                olem_proto::impact_query::ScopedSymbol::parse(s).map_or(s.as_str(), |q| q.name);
            olem_proto::symbol_tail_name(name).starts_with(char::is_uppercase)
        })
        || eligible_links.iter().any(|e| {
            matches!(
                e.kind,
                olem_proto::EdgeKind::TypeRef | olem_proto::EdgeKind::ImplementsTrait
            )
        })
        || resp.co_changes.iter().any(|c| c.examples.is_empty());
    if attach_cochanges {
        let cap = requests.len() + 2;
        for path in resp
            .co_changes
            .iter()
            .filter(|c| c.confidence >= 0.5 && c.support >= 2)
            .filter(|c| {
                target_paths.is_empty()
                    || target_paths.contains(c.target_file.as_str())
                    || target_paths.contains(c.co_file.as_str())
            })
            .flat_map(|c| [&c.co_file, &c.target_file])
        {
            if requests.len() == cap {
                break;
            }
            if !target_paths.contains(path.as_str())
                && seen.insert(path)
                && is_safe_rel_workspace_file(root, path)
            {
                push_slices(
                    &mut requests,
                    root,
                    path,
                    IMPACT_LIMIT,
                    Vec::new(),
                    None,
                    false,
                );
            }
        }
    }
    requests
}

fn is_warning_header_line(trimmed: &str) -> bool {
    trimmed.starts_with("warning:") || trimmed.starts_with("warning[")
}

fn is_failure_or_error_header_line(trimmed: &str) -> bool {
    trimmed.starts_with("error:")
        || trimmed.starts_with("error[")
        || trimmed.starts_with("thread '")
        || trimmed.starts_with("panicked at")
        || trimmed.contains("panicked at ")
        || trimmed.starts_with("failures:")
        || trimmed.starts_with("---- ")
        || trimmed.starts_with("FAILED")
        || trimmed.starts_with("FAIL ")
        || trimmed.starts_with("Traceback")
        || trimmed.starts_with("=== ")
        || trimmed.starts_with("Running ")
        || trimmed.starts_with("test result:")
}

fn is_diagnostic_continuation_line(raw: &str, trimmed: &str) -> bool {
    trimmed.is_empty()
        || trimmed.starts_with("-->")
        || trimmed.starts_with("|")
        || trimmed.starts_with("=")
        || trimmed.starts_with("note:")
        || trimmed.starts_with("help:")
        || raw.starts_with(' ')
        || raw.starts_with('\t')
        || trimmed
            .split_once('|')
            .is_some_and(|(lhs, _)| lhs.trim().chars().all(|c| c.is_ascii_digit()))
}

fn extract_output_file_line_sites(root: &Path, output: &str) -> Vec<(String, usize)> {
    let mut sites = Vec::new();
    let mut in_warning_block = false;
    let canon_root = olem_proto::normalize_canon_path(root);
    for raw_line in output.lines() {
        if raw_line.starts_with("$ ") {
            continue;
        }
        let trimmed = raw_line.trim();
        if is_warning_header_line(trimmed) {
            in_warning_block = true;
            continue;
        }
        if is_failure_or_error_header_line(trimmed) {
            in_warning_block = false;
        } else if in_warning_block {
            if !is_diagnostic_continuation_line(raw_line, trimmed) {
                in_warning_block = false;
            } else {
                continue;
            }
        }
        for raw_tok in trimmed.split_whitespace() {
            let tok = raw_tok.trim_matches(|c: char| {
                matches!(
                    c,
                    '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | '"' | '\'' | ':' | '`'
                )
            });
            if tok.is_empty() || tok.contains("://") {
                continue;
            }
            // Skip Windows drive colon `C:\...` or `C:/...` before splitting `path:line[:col]`.
            let colon_search_start = if tok.len() >= 3
                && tok.as_bytes()[0].is_ascii_alphabetic()
                && tok.as_bytes()[1] == b':'
                && matches!(tok.as_bytes()[2], b'\\' | b'/')
            {
                2
            } else {
                0
            };
            let Some(rel_colon) = tok[colon_search_start..].find(':') else {
                continue;
            };
            let colon_idx = colon_search_start + rel_colon;
            let raw_path = &tok[..colon_idx];
            let rest = &tok[colon_idx + 1..];
            let line_part = rest.split(':').next().unwrap_or("");
            let Ok(line) = line_part.parse::<usize>() else {
                continue;
            };
            if line == 0 {
                continue;
            }
            let stripped = raw_path
                .strip_prefix("./")
                .or_else(|| raw_path.strip_prefix(r".\"))
                .unwrap_or(raw_path);
            let rel_candidate = if Path::new(stripped).is_absolute()
                || (stripped.len() >= 3
                    && stripped.as_bytes()[0].is_ascii_alphabetic()
                    && stripped.as_bytes()[1] == b':'
                    && matches!(stripped.as_bytes()[2], b'\\' | b'/'))
            {
                let norm_abs = olem_proto::strip_windows_verbatim_prefix_str(stripped)
                    .unwrap_or_else(|| stripped.to_string());
                let Some(rel) =
                    olem_proto::strip_prefix_platform(Path::new(&norm_abs), &canon_root)
                        .or_else(|| olem_proto::strip_prefix_platform(Path::new(&norm_abs), root))
                else {
                    continue;
                };
                rel.to_string_lossy().replace('\\', "/")
            } else {
                stripped.replace('\\', "/")
            };
            if !rel_candidate.contains('.') {
                continue;
            }
            if is_safe_rel_workspace_file(root, &rel_candidate) {
                sites.push((rel_candidate, line));
            }
        }
    }
    sites
}

fn diagnostic_outline(rel: &str, text: &str) -> Option<(FileOutline, Option<Tree>)> {
    let grammar = GrammarId::from_path(Path::new(rel));
    if grammar == GrammarId::PlainText || text.len() > 256 * 1024 {
        return None;
    }
    let tree = olem_graph::parse_tree(grammar, text);
    let outline = olem_graph::outline::extract_outline_with_tree(rel, grammar, text, tree.as_ref());
    Some((outline, tree))
}

// A call-shaped token in a test string or comment is data, not a dependency.
fn is_literal_or_comment(tree: &Tree, at: usize, len: usize) -> bool {
    tree.root_node()
        .named_descendant_for_byte_range(at, at + len)
        .is_some_and(|node| {
            let kind = node.kind();
            kind.contains("string")
                || kind.contains("comment")
                || matches!(kind, "regex" | "regex_pattern")
        })
}

fn align_file_windows_to_symbols(
    source: Option<(&str, &FileOutline)>,
    lines: &[usize],
    max_windows: usize,
) -> Vec<(usize, usize)> {
    if let Some((text, outline)) = source {
        let all_lines: Vec<&str> = text.lines().collect();
        let mut aligned: Vec<(usize, usize)> = Vec::new();
        for &line in lines {
            if let Some(sym) = outline
                .symbols
                .iter()
                .filter(|s| {
                    !matches!(s.kind.as_str(), "mod" | "imports" | "import" | "impl")
                        && s.start_line <= line
                        && line <= s.end_line
                        && s.end_line.saturating_sub(s.start_line) < 75
                })
                .min_by_key(|s| s.end_line.saturating_sub(s.start_line))
            {
                let mut s = sym.start_line;
                if s > 1
                    && all_lines
                        .get(s - 2)
                        .is_some_and(|l| l.trim_start().starts_with("#["))
                {
                    s -= 1;
                }
                let range = (s, sym.end_line);
                if !aligned.contains(&range) {
                    aligned.push(range);
                }
            }
        }
        if !aligned.is_empty() {
            aligned.sort_unstable();
            let mut merged: Vec<(usize, usize)> = Vec::new();
            for (s, e) in aligned {
                if let Some((cur_s, last_e)) = merged.last_mut()
                    && s <= last_e.saturating_add(4)
                    && e.max(*last_e).saturating_sub(*cur_s) <= 85
                {
                    *last_e = (*last_e).max(e);
                    continue;
                }
                if merged.len() >= max_windows {
                    break;
                }
                merged.push((s, e));
            }
            if !merged.is_empty() {
                return merged;
            }
        }
    }
    merge_line_windows(lines, 15, 15, 10, 45, max_windows)
}

fn is_ignorable_test_callee(ident: &str) -> bool {
    ident.len() < 3
        || matches!(
            ident,
            "assert"
                | "assert_eq"
                | "assert_ne"
                | "debug_assert"
                | "panic"
                | "println"
                | "eprintln"
                | "print"
                | "format"
                | "vec"
                | "Some"
                | "None"
                | "Ok"
                | "Err"
                | "len"
                | "is_empty"
                | "unwrap"
                | "expect"
                | "clone"
                | "into"
                | "from"
                | "iter"
                | "into_iter"
                | "collect"
                | "push"
                | "pop"
                | "get"
                | "contains"
                | "to_string"
                | "to_vec"
                | "as_str"
                | "as_slice"
                | "min"
                | "max"
                | "abs"
                | "default"
                | "new"
                | "test"
                | "fn"
                | "let"
                | "mut"
                | "for"
                | "while"
                | "match"
                | "if"
                | "else"
                | "return"
                | "true"
                | "false"
        )
}

// Keep the surrounding text so exploration can include methods while failure
// diagnostics focus on standalone calls and ignore member access.
pub(crate) fn identifier_contexts(text: &str) -> impl Iterator<Item = (&str, &str, &str)> {
    let mut cursor = 0;
    std::iter::from_fn(move || {
        let start = cursor + text[cursor..].find(|c: char| c.is_ascii_alphabetic() || c == '_')?;
        cursor = text[start..]
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .map_or(text.len(), |len| start + len);
        Some((&text[..start], &text[start..cursor], &text[cursor..]))
    })
}

// Only infer calls between files that can share source-level names.
fn diagnostic_language(grammar: GrammarId) -> GrammarId {
    match grammar {
        GrammarId::Tsx | GrammarId::TypeScript | GrammarId::Svelte | GrammarId::Vue => {
            GrammarId::JavaScript
        }
        GrammarId::Cpp => GrammarId::C,
        GrammarId::Kotlin => GrammarId::Java,
        other => other,
    }
}

#[derive(Default)]
struct CallHints {
    names: HashSet<String>,
    modules: HashSet<String>,
}

impl CallHints {
    fn collect(
        &mut self,
        text: &str,
        ranges: &[(usize, usize)],
        excluded: &HashSet<String>,
        outline: Option<&FileOutline>,
        tree: Option<&Tree>,
    ) -> Vec<(usize, usize)> {
        let mut local = Vec::new();
        for &(start, end) in ranges {
            let mut lines = text.split_inclusive('\n');
            let from: usize = lines
                .by_ref()
                .take(start.saturating_sub(1))
                .map(str::len)
                .sum();
            let size: usize = lines
                .take(end.saturating_sub(start).saturating_add(1))
                .map(str::len)
                .sum();
            let mut seen = HashSet::new();
            for (before, name, after) in identifier_contexts(&text[from..from + size]) {
                let after = after.trim_start_matches(|c: char| c.is_ascii_whitespace());
                if !before.ends_with('.')
                    && (after.starts_with('(') || after.starts_with("::<"))
                    && !is_ignorable_test_callee(name)
                    && !tree.is_some_and(|tree| {
                        is_literal_or_comment(tree, from + before.len(), name.len())
                    })
                    && seen.insert(name)
                {
                    if let Some(def) = outline.and_then(|outline| {
                        outline.symbols.iter().find(|s| {
                            s.name == name
                                && !matches!(s.kind.as_str(), "mod" | "impl" | "import" | "imports")
                        })
                    }) {
                        // A helper defined by the test itself shadows repository-wide homonyms.
                        if local.len() < 2
                            && !ranges
                                .iter()
                                .any(|&(lo, hi)| (lo..=hi).contains(&def.start_line))
                        {
                            let range = (def.start_line, def.end_line.min(def.start_line + 39));
                            if !local.contains(&range) {
                                local.push(range);
                            }
                        }
                    } else if !excluded.contains(name) {
                        self.names.insert(name.to_string());
                    }
                    if seen.len() == 16 {
                        break;
                    }
                }
            }
        }
        for line in text.lines().take(80).map(str::trim) {
            if !["use ", "import ", "from "]
                .iter()
                .any(|prefix| line.starts_with(prefix))
                || !self.names.iter().any(|name| line.contains(name))
            {
                continue;
            }
            for word in line.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
                if word.len() >= 2
                    && !matches!(
                        word,
                        "use" | "pub" | "crate" | "super" | "self" | "import" | "from" | "as"
                    )
                    && !self.names.contains(word)
                {
                    self.modules.insert(word.into());
                }
            }
        }
        local
    }
}

fn failure_hint_tokens(resp: &VerifyResponse) -> Vec<String> {
    const STOP: &[&str] = &[
        "test",
        "tests",
        "assert",
        "assertion",
        "failed",
        "failure",
        "error",
        "expected",
        "actual",
        "left",
        "right",
        "line",
        "must",
        "with",
        "from",
        "into",
        "that",
        "this",
        "true",
        "false",
        "none",
        "some",
        "thread",
        "panicked",
        "running",
        "result",
        "cargo",
        "target",
        "debug",
        "deps",
        "exit",
        "code",
        "status",
        "output",
        "warning",
    ];
    let mut raw = String::new();
    if let Some(ft) = resp
        .diagnostic_snapshot
        .as_ref()
        .and_then(|d| d.failed_test.as_deref())
    {
        raw.push_str(ft);
        raw.push(' ');
    }
    for line in resp.output.lines() {
        let t = line.trim();
        if t.contains("panicked at")
            || t.contains("assertion")
            || t.starts_with("left:")
            || t.starts_with("right:")
            || t.contains("FAILED")
            || (t.len() <= 220 && t.contains("must "))
        {
            raw.push_str(t);
            raw.push(' ');
            if raw.len() >= 1_200 {
                break;
            }
        }
    }
    let mut out = Vec::new();
    for tok in raw.split(|c: char| !c.is_ascii_alphanumeric()) {
        if tok.len() < 4 {
            continue;
        }
        let low = tok.to_ascii_lowercase();
        if STOP.contains(&low.as_str()) || out.contains(&low) {
            continue;
        }
        out.push(low);
        if out.len() >= 32 {
            break;
        }
    }
    out
}

fn candidate_failure_hint_hits(stem: &str, sym_name: &str, hint_tokens: &[String]) -> usize {
    if hint_tokens.is_empty() {
        return 0;
    }
    let mut words: Vec<String> = Vec::new();
    for src in [stem, sym_name] {
        for part in src.split(|c: char| !c.is_ascii_alphanumeric()) {
            if part.len() < 4 {
                continue;
            }
            let low = part.to_ascii_lowercase();
            if !words.contains(&low) {
                words.push(low);
            }
        }
    }
    words
        .iter()
        .filter(|w| {
            hint_tokens.iter().any(|t| {
                t == *w
                    || (t.len() >= 4 && w.starts_with(t.as_str()))
                    || (w.len() >= 4 && t.starts_with(w.as_str()))
            })
        })
        .count()
}

// Both hops operate on the same repository walk and file contents. A module
// imported by a test or its wrapper must rank before the 120-file read limit.
fn suspect_production_slices(
    root: &Path,
    mut hints: CallHints,
    language: GrammarId,
    known: &[&str],
    failure_tokens: &[String],
) -> Vec<SliceRequest> {
    use std::cmp::Reverse;
    if hints.names.is_empty() {
        return Vec::new();
    }
    let mut files = Vec::new();
    for (_, path) in olem_graph::map::walk_repo_files(root, root, Some(5), true) {
        let grammar = olem_proto::GrammarId::from_path(&path);
        if diagnostic_language(grammar) != language || olem_proto::is_sensitive_path(&path) {
            continue;
        }
        let Ok(rel) = path.strip_prefix(root) else {
            continue;
        };
        let rel = rel.to_string_lossy().replace('\\', "/");
        if is_test_like_rel_path(&rel)
            || rel.split('/').any(|s| matches!(s, "dist" | "build"))
            || olem_graph::map::is_aux_or_archive_rel(&rel)
            || known.contains(&rel.as_str())
        {
            continue;
        }
        if let Ok(meta) = path.metadata()
            && (1..=128 * 1024).contains(&meta.len())
        {
            files.push((meta.len(), rel, grammar));
        }
    }

    let mut requests: Vec<SliceRequest> = Vec::new();
    let mut sources = HashMap::new();
    for limit in [2, 1] {
        let mut order: Vec<_> = files
            .iter()
            .filter(|(_, path, _)| !requests.iter().any(|r| r.path == *path))
            .map(|(len, path, grammar)| {
                let stem = Path::new(path)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("");
                (
                    (!hints.modules.contains(stem), *len, path.as_str()),
                    stem,
                    *grammar,
                )
            })
            .collect();
        if order.len() > 120 {
            order.select_nth_unstable_by_key(120, |v| v.0);
            order.truncate(120);
        }
        let mut matches = Vec::new();
        for ((unhinted, bytes, path), stem, grammar) in order {
            let Some((text, outline)) = sources.entry(path).or_insert_with(|| {
                read_text_regular_file(&root.join(path)).map(|text| (text, None))
            }) else {
                continue;
            };
            if !hints.names.iter().any(|name| text.contains(name)) {
                continue;
            }
            let outline = outline
                .get_or_insert_with(|| olem_graph::outline::extract_outline(path, grammar, text));
            let Some(sym) = outline.symbols.iter().find(|s| {
                !matches!(s.kind.as_str(), "mod" | "imports" | "import" | "impl")
                    && (hints.names.contains(s.name.as_str())
                        || hints.names.contains(s.name.rsplit("::").next().unwrap()))
            }) else {
                continue;
            };
            let hits = candidate_failure_hint_hits(stem, &sym.name, failure_tokens);
            let span = sym.end_line.saturating_sub(sym.start_line);
            let mut request = SliceRequest {
                path: path.into(),
                ..Default::default()
            };
            if bytes > VERIFY_LIMIT.bytes || outline.total_lines > VERIFY_LIMIT.lines {
                let start = sym.start_line.max(1);
                request.start_line = Some(start);
                request.end_line = Some(sym.end_line.min(start.saturating_add(59)));
            }
            matches.push(((unhinted, Reverse(hits), bytes, span, path), request));
        }
        matches.sort_unstable_by_key(|(rank, _)| *rank);
        let mut next = CallHints::default();
        for ((_, _, _, _, path), request) in matches.into_iter().take(limit) {
            if limit == 2
                && let Some((text, _)) = &sources[path]
            {
                let range = (
                    request.start_line.unwrap_or(1),
                    request.end_line.unwrap_or(usize::MAX),
                );
                let tree = olem_graph::parse_tree(GrammarId::from_path(Path::new(path)), text);
                next.collect(text, &[range], &hints.names, None, tree.as_ref());
            }
            requests.push(request);
        }
        if next.names.is_empty() {
            break;
        }
        hints = next;
    }
    requests
}

pub(crate) fn verify_failure_slice_requests(
    root: &Path,
    resp: &VerifyResponse,
) -> Vec<SliceRequest> {
    let output_sites = extract_output_file_line_sites(root, &resp.output);
    let mut sites = LineSites::default();
    if let Some(diag) = &resp.diagnostic_snapshot {
        for frame in &diag.frames {
            if let (Some(file), Some(line)) = (frame.file.as_deref(), frame.line)
                && line > 0
                && is_safe_rel_workspace_file(root, file)
            {
                sites.record(file, line);
            }
        }
    }
    for (file, line) in &output_sites {
        sites.record(file, *line);
    }
    let (mut tests, production): (Vec<_>, Vec<_>) = sites
        .order
        .into_iter()
        .partition(|p| is_test_like_rel_path(p));
    if let Some(spec) = resp
        .diagnostic_snapshot
        .as_ref()
        .and_then(failing_test_read_spec)
        && let Some((primary, _)) = spec.split_once(':')
        && let Some(pos) = tests.iter().position(|&path| path == primary)
    {
        tests[..=pos].rotate_right(1);
    }

    let mut requests = Vec::new();
    for &path in production.iter().take(2) {
        let lines = &sites.lines[path];
        let ranges = if is_small_file_candidate_meta(root, path, VERIFY_LIMIT.bytes) {
            merge_line_windows(lines, 15, 15, 10, 45, 2)
        } else {
            let text = is_small_file_candidate_meta(root, path, 256 * 1024)
                .then(|| read_text_regular_file(&root.join(path)))
                .flatten();
            let outline = text.as_deref().and_then(|s| diagnostic_outline(path, s));
            align_file_windows_to_symbols(
                text.as_deref().zip(outline.as_ref().map(|(o, _)| o)),
                lines,
                2,
            )
        };
        push_slices(&mut requests, root, path, VERIFY_LIMIT, ranges, None, false);
    }
    if requests.len() >= 4 || tests.is_empty() {
        return requests;
    }

    let mut test_slices = Vec::new();
    let mut suspects = Vec::new();
    let mut by_language: Vec<(GrammarId, CallHints)> = Vec::new();
    for &path in tests.iter().take(2) {
        let text = read_text_regular_file(&root.join(path));
        let syntax = text.as_deref().and_then(|s| diagnostic_outline(path, s));
        let outline = syntax.as_ref().map(|(outline, _)| outline);
        let mut windows =
            align_file_windows_to_symbols(text.as_deref().zip(outline), &sites.lines[path], 2);
        let language = diagnostic_language(GrammarId::from_path(Path::new(path)));
        if language.is_primary_code()
            && let Some(text) = text.as_deref()
        {
            let hints = match by_language.iter_mut().find(|(lang, _)| *lang == language) {
                Some((_, hints)) => hints,
                None => &mut by_language.push_mut((language, CallHints::default())).1,
            };
            let tree = syntax.as_ref().and_then(|(_, tree)| tree.as_ref());
            let local = hints.collect(text, &windows, &HashSet::new(), outline, tree);
            windows.extend(local);
        }
        push_slices(
            &mut test_slices,
            root,
            path,
            VERIFY_LIMIT,
            windows,
            None,
            false,
        );
    }
    // Reserve room for the reported site before spending the budget on inferred callees.
    let remaining = 4usize.saturating_sub(requests.len() + test_slices.len());
    if remaining > 0 {
        let tokens = failure_hint_tokens(resp);
        for (language, hints) in by_language {
            suspects.extend(suspect_production_slices(
                root,
                hints,
                language,
                &production,
                &tokens,
            ));
        }
        requests.extend(suspects.into_iter().take(remaining));
    }
    requests.extend(test_slices);
    requests.truncate(4);
    requests
}

#[derive(Default)]
pub(crate) struct EditLocations {
    lines: Vec<usize>,
    anchors: HashSet<String>,
}

/// Retain only the locations needed to reread a failed edit. Large file
/// contents and replacement bodies move into the backend request once.
pub(crate) fn edit_locations(req: &ApplyRequest) -> HashMap<String, EditLocations> {
    use olem_proto::FileEdit;
    let mut files = HashMap::<String, EditLocations>::new();
    for edit in &req.edits {
        match edit {
            FileEdit::ReplaceLines {
                path,
                start_line,
                end_line,
                ..
            } => {
                files
                    .entry(path.clone())
                    .or_default()
                    .lines
                    .extend([*start_line, *end_line]);
            }
            FileEdit::ReplaceBlocks { path, blocks, .. } => {
                let file = files.entry(path.clone()).or_default();
                for block in blocks {
                    file.lines.extend(block.start_line);
                    file.lines.extend(block.end_line);
                    if block.start_line.is_none()
                        && block.end_line.is_none()
                        && let Some(line) =
                            block.target.lines().map(str::trim).find(|s| !s.is_empty())
                        && line.len() <= 256 * 1024
                    {
                        file.anchors.insert(line.to_owned());
                    }
                }
            }
            _ => {}
        }
    }
    files
}

fn anchor_lines(root: &Path, rel: &str, locations: &mut EditLocations) {
    if locations.anchors.is_empty() || !is_small_file_candidate_meta(root, rel, 256 * 1024) {
        return;
    }
    let Some(content) = read_text_regular_file(&root.join(rel)) else {
        return;
    };
    for (i, line) in content.lines().enumerate() {
        if locations.anchors.remove(line.trim()) {
            locations.lines.push(i + 1);
            if locations.anchors.is_empty() {
                return;
            }
        }
    }
    for anchor in &locations.anchors {
        if anchor.len() >= 12
            && let Some(i) = content.lines().position(|line| line.contains(anchor))
        {
            locations.lines.push(i + 1);
        }
    }
}

/// Builds bounded `SliceRequest`s for failed `olem_apply` files (with `fresh: true` so current
/// numbered lines and `rev` are returned even when an earlier hash or identical file was read),
/// or falls back to `verify_failure_slice_requests` when edits committed but inline verification failed.
pub(crate) fn apply_failure_slice_requests(
    root: &Path,
    mut locations: HashMap<String, EditLocations>,
    resp: &ApplyResponse,
) -> Vec<SliceRequest> {
    let mut seen = HashSet::new();
    let mut requests = Vec::new();
    if !resp.failed_files.is_empty() {
        for failed in &resp.failed_files {
            if seen.len() == 2 {
                break;
            }
            let file = &failed.path;
            if !is_safe_rel_workspace_file(root, file) || !seen.insert(file.clone()) {
                continue;
            }
            let mut focus = locations.remove(file).unwrap_or_default();
            if let Some(diag) = failed
                .ast_diagnostic
                .as_ref()
                .or_else(|| resp.ast_diagnostics.iter().find(|d| d.path == *file))
            {
                // The syntax error refers to the staged file. The follow-up reads from disk.
                let line = diag.original_line.unwrap_or(diag.line);
                focus.lines.retain(|l| l.abs_diff(line) <= 12);
                focus.lines.push(line);
            } else {
                anchor_lines(root, file, &mut focus);
            }
            let mut windows = merge_line_windows(&focus.lines, 12, 16, 10, 55, 2);
            if windows.is_empty() {
                windows.push((1, 60));
            }
            push_slices(&mut requests, root, file, IMPACT_LIMIT, windows, None, true);
        }
        return requests;
    }

    if let Some(ref vr) = resp.verify_report
        && !vr.passed
    {
        for f in resp.files.iter().take(2) {
            if !is_safe_rel_workspace_file(root, &f.path) || !seen.insert(f.path.clone()) {
                continue;
            }
            let focus_lines: Vec<_> = f
                .changed_ranges
                .iter()
                .flat_map(|range| range.split('-'))
                .filter_map(|s| s.trim().trim_start_matches('L').parse().ok())
                .collect();
            let mut windows = merge_line_windows(&focus_lines, 10, 12, 10, 50, 2);
            if windows.is_empty() {
                windows.push((1, 50));
            }
            push_slices(
                &mut requests,
                root,
                &f.path,
                VERIFY_LIMIT,
                windows,
                None,
                true,
            );
        }
        for sr in verify_failure_slice_requests(root, vr) {
            if seen.insert(sr.path.clone()) {
                requests.push(sr);
            }
        }
        requests.truncate(4);
    }
    requests
}

pub(crate) fn is_real_slice(s: &FileSliceResult) -> bool {
    !s.cache_hit
        && !s.content.is_empty()
        && !["[Error]", "[Redirect]", "[Cache Hit]"]
            .iter()
            .any(|p| s.content.starts_with(p))
}

// A gap between cached ranges can contain just numbered blank lines.
// Leave explicit reads unchanged and confirm only useful attachments.
pub(crate) fn has_slice_content(content: &str) -> bool {
    content.lines().any(|line| match line.split_once('|') {
        Some((number, code)) if number.trim().parse::<usize>().is_ok() => !code.trim().is_empty(),
        _ => !line.trim().is_empty(),
    })
}

pub(crate) fn attachable_slices(resp: ExploreResponse) -> Vec<FileSliceResult> {
    resp.results
        .into_iter()
        .filter_map(|item| match item {
            ExploreResultItem::Slices { slices } => Some(slices),
            _ => None,
        })
        .flatten()
        .filter(is_real_slice)
        .filter(|s| has_slice_content(&s.content))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_project::write_file;
    use olem_proto::{EditStatus, VerifyStatus};
    use tempfile::tempdir;

    fn failed_verify(output: String) -> VerifyResponse {
        VerifyResponse {
            passed: false,
            commands_succeeded: false,
            exit_code: 101,
            scope: olem_proto::VerifyScope::Full,
            verified_scope: olem_proto::VerifiedCoverage::Uncovered,
            toolchain: "cargo".into(),
            executed_targets: vec!["cargo test".into()],
            executed_test_count: Some(3),
            zero_tests_executed: false,
            selection_rationale: "full".into(),
            uncovered_scope: vec![],
            shell_checks: vec![],
            rule_results: vec![],
            raw_bytes: output.len(),
            folded_bytes: output.len(),
            output,
            spill_id: None,
            input_snapshot_id: String::new(),
            plan_id: String::new(),
            sandbox_backend: String::new(),
            tainted_by_concurrent_edit: false,
            workspace_cloned: true,
            write_fenced: false,
            network_isolated: false,
            snapshot_isolated: true,
            queue_wait_ms: 0,
            duration_ms: 10,
            diagnostic_snapshot: None,
            mutation_report: None,
            persistence_warning: None,
            phase_timings: None,
        }
    }

    #[test]
    fn followups_omit_only_blank_windows_and_keep_source_line_numbers() {
        let slices = [
            "99|",
            "99| \r\n100|\t",
            "99|\n100|    return a | b",
            "101||",
        ]
        .map(|content| FileSliceResult {
            path: "links.py".into(),
            content: content.into(),
            ..Default::default()
        });
        assert!(is_real_slice(&slices[0]));
        let response = ExploreResponse {
            results: vec![ExploreResultItem::Slices {
                slices: slices.to_vec(),
            }],
            ..Default::default()
        };
        let kept = attachable_slices(response);
        assert_eq!(kept.len(), 2);
        assert_eq!(kept[0].content, slices[2].content);
        assert_eq!(kept[1].content, slices[3].content);
    }

    #[test]
    fn automatic_edge_confidence_rejects_dynamic_candidates() {
        let edge = |source| {
            olem_proto::SemanticEdge::new(
                ("src/caller.rs", "caller", 0),
                ("src/target.rs", "target", 1),
                olem_proto::EdgeKind::Calls,
                source,
                "",
            )
        };
        assert_eq!(
            edge_slice_confidence(&edge(olem_proto::EdgeSource::Scip)),
            100
        );
        let inferred = edge_slice_confidence(&edge(olem_proto::EdgeSource::SyntaxInferred));
        let dynamic = edge_slice_confidence(&edge(olem_proto::EdgeSource::DynamicCandidate));
        assert_eq!(inferred, 75);
        assert_eq!(dynamic, 0);
        assert!(inferred >= AUTO_SLICE_CONFIDENCE_THRESHOLD);
        assert!(dynamic < AUTO_SLICE_CONFIDENCE_THRESHOLD);
    }

    #[test]
    fn unknown_edge_lines_cannot_consume_the_same_caller_slot_twice() {
        let tmp = tempdir().unwrap();
        let root = tmp.path();
        std::fs::create_dir(root.join("src")).unwrap();
        let mut impact = synthetic_impact(5);
        for edge in &mut impact.inferred_edges {
            std::fs::write(root.join(&edge.from_file), "fn call() {}").unwrap();
            edge.from_line = 0;
        }
        impact.inferred_edges[1].from_file = impact.inferred_edges[0].from_file.clone();
        let requests = impact_followup_slice_requests(root, &ImpactRequest::default(), &impact);
        assert!(requests.iter().any(|r| r.path == "src/caller_4.rs"));
    }

    #[test]
    fn verify_honors_the_import_hint_even_when_the_implementation_is_beyond_the_first_120_files() {
        let temp = tempdir().unwrap();
        let root = temp.path();
        std::fs::create_dir(root.join("src")).unwrap();
        std::fs::create_dir(root.join("tests")).unwrap();
        for i in 0..145 {
            std::fs::write(
                root.join(format!("src/m{i}.rs")),
                "pub fn parse_total() {}\n",
            )
            .unwrap();
        }
        let (_, target) = olem_graph::map::walk_repo_files(root, root, Some(5), true)
            .pop()
            .unwrap();
        let module = target.file_stem().unwrap().to_str().unwrap();
        std::fs::write(
            root.join("tests/t.rs"),
            format!(
                "use app::{module}::parse_total;\n#[test]\nfn checks_total() {{ parse_total(); }}\n"
            ),
        )
        .unwrap();
        let result = failed_verify("thread 'checks_total' panicked at tests/t.rs:3:7:\n".into());
        let requests = verify_failure_slice_requests(root, &result);
        assert_eq!(requests.first().unwrap().path, format!("src/{module}.rs"));
    }

    #[test]
    fn failure_prefers_local_helpers_and_excludes_unrelated_languages() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        write_file(
            root.join("tests/impact_paths.rs"),
            &format!(
                "fn fixture() {{}}\n{}#[test]\nfn check_routes() {{ fixture(); submit(); }}\n",
                "// pad\n".repeat(500)
            ),
        );
        write_file(root.join("src/other.rs"), "pub fn fixture() {}\n");
        write_file(
            root.join("scripts/bench.mjs"),
            "function fixture() {}\nfunction submit() {}\n",
        );
        write_file(root.join("app/test/server.mjs"), "function submit() {}\n");
        write_file(root.join("lib/server.test.mjs"), "function submit() {}\n");
        let report = failed_verify(
            "thread 'check_routes' panicked at tests/impact_paths.rs:503:9:\n".into(),
        );
        let requests = verify_failure_slice_requests(root, &report);
        assert_eq!(requests.len(), 2, "{requests:?}");
        assert!(requests.iter().all(|s| s.path == "tests/impact_paths.rs"));
        assert_eq!(requests[0].end_line, Some(503));
        assert_eq!(requests[1].start_line, Some(1));
        assert!(is_test_like_rel_path("app/test/server.mjs"));
        assert!(is_test_like_rel_path("lib/server.test.mjs"));
    }

    #[test]
    fn failure_does_not_resolve_examples_inside_literals_and_comments_as_calls() {
        let temp = tempdir().unwrap();
        let root = temp.path();
        write_file(
            root.join("tests/t.rs"),
            "#[test]\nfn checks() { let s = \"charge()\"; /* debit() */ run_flow(); }\n",
        );
        write_file(
            root.join("src/budget.rs"),
            "fn charge() {}\nfn debit() {}\nfn submit() {}\n",
        );
        write_file(
            root.join("src/flow.rs"),
            "pub fn run_flow() { let s = \"submit()\"; }\n",
        );
        let result = failed_verify("thread 'checks' panicked at tests/t.rs:2:5:\n".into());
        let requests = verify_failure_slice_requests(root, &result);
        assert_eq!(
            requests.iter().map(|s| s.path.as_str()).collect::<Vec<_>>(),
            ["src/flow.rs", "tests/t.rs"]
        );
    }

    #[test]
    fn a_qualified_call_does_not_attach_an_unrelated_namespace_function() {
        let temp = tempdir().unwrap();
        let root = temp.path();
        std::fs::create_dir(root.join("tests")).unwrap();
        write_file(
            root.join("tests/t.rs"),
            "#[test]\nfn checks() { namespace::parse(); }\n",
        );
        write_file(root.join("unrelated.rs"), "pub fn namespace() {}");
        write_file(root.join("parse.rs"), "pub fn parse() {}");
        let result = failed_verify("thread 'checks' panicked at tests/t.rs:2:5:\n".into());
        let requests = verify_failure_slice_requests(root, &result);
        assert!(requests.iter().any(|r| r.path == "parse.rs"));
        assert!(!requests.iter().any(|r| r.path == "unrelated.rs"));
    }

    fn synthetic_impact(inferred: usize) -> ImpactResponse {
        ImpactResponse {
            inferred_edges: (0..inferred)
                .map(|i| {
                    olem_proto::SemanticEdge::new(
                        (format!("src/caller_{i}.rs"), format!("caller_{i}"), i + 1),
                        ("src/mcp.rs", format!("target_{i}"), 10),
                        olem_proto::EdgeKind::Calls,
                        olem_proto::EdgeSource::SyntaxInferred,
                        "",
                    )
                })
                .collect(),
            affected_tests: vec!["tests/a.rs::t1".into(), "tests/b.rs::t2".into()],
            suggested_checks: vec![olem_proto::SuggestedCheck {
                kind: "test".into(),
                target: "olem-host".into(),
                command: Some("cargo test -p olem-host".into()),
                reason: "callers".into(),
            }],
            duration_ms: 1,
            ..Default::default()
        }
    }

    #[test]
    fn failing_test_read_spec_derives_enclosing_range() {
        let frame = |file: Option<&str>, line: Option<usize>| olem_proto::DapFrameView {
            function: "f".into(),
            file: file.map(String::from),
            line,
            locals: vec![],
        };
        let diag = |frames: Vec<olem_proto::DapFrameView>, slice: &[&str]| {
            olem_proto::FailureDiagnosticSnapshot {
                diagnostic_source: olem_proto::DiagnosticSource::FallbackBacktraceSlice,
                adapter: None,
                fallback_reason: None,
                failed_test: None,
                reason: String::new(),
                frames,
                source_slice: slice.iter().map(|s| s.to_string()).collect(),
                source_file: None,
                source_start_line: None,
                source_end_line: None,
                source_total_lines: None,
                source_rev: None,
                redacted_fields: 0,
                serialized_bytes: 0,
                truncated: false,
            }
        };
        let both = diag(
            vec![
                frame(Some("tests/t.rs"), Some(204)),
                frame(Some("tests/t.rs"), Some(184)),
            ],
            &[],
        );
        assert_eq!(
            failing_test_read_spec(&both).as_deref(),
            Some("tests/t.rs:184-209")
        );
        let sliced = diag(
            vec![frame(Some("tests/t.rs"), Some(204))],
            &["L184: fn t() {", "L204: assert_eq!("],
        );
        assert_eq!(
            failing_test_read_spec(&sliced).as_deref(),
            Some("tests/t.rs:184-209")
        );
        let abs = diag(vec![frame(Some("/x/t.rs"), Some(10))], &["L2: fn t() {"]);
        assert_eq!(failing_test_read_spec(&abs), None);
        let win_drive = diag(
            vec![frame(Some("C:\\x\\t.rs"), Some(10))],
            &["L2: fn t() {"],
        );
        assert_eq!(failing_test_read_spec(&win_drive), None);
        let win_root = diag(vec![frame(Some("\\x\\t.rs"), Some(10))], &["L2: fn t() {"]);
        assert_eq!(failing_test_read_spec(&win_root), None);
        let wide = diag(vec![frame(Some("t.rs"), Some(204))], &["L100: fn t() {"]);
        assert_eq!(failing_test_read_spec(&wide), None);
        let lone = diag(vec![frame(Some("t.rs"), Some(204))], &[]);
        assert_eq!(failing_test_read_spec(&lone), None);
        let extreme = diag(vec![frame(Some("tests/t.rs"), Some(usize::MAX))], &[]);
        assert_eq!(failing_test_read_spec(&extreme), None);
    }

    #[test]
    fn impact_followup_read_specs_selects_external_callers_and_cochanges() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("crates/core/src")).unwrap();
        std::fs::create_dir_all(root.join("crates/api/src")).unwrap();
        std::fs::create_dir_all(root.join("crates/worker/src")).unwrap();
        std::fs::create_dir_all(root.join("web/types")).unwrap();
        std::fs::write(
            root.join("crates/core/src/settlement.rs"),
            "pub fn compute_net() -> i64 { 42 }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("crates/api/src/handlers.rs"),
            "pub fn handle() -> i64 { compute_net() }\n",
        )
        .unwrap();
        let mut big_worker = String::new();
        for i in 1..=140 {
            big_worker.push_str(&format!("pub fn worker_line_{i}() {{}}\n"));
        }
        std::fs::write(root.join("crates/worker/src/batch.rs"), big_worker).unwrap();
        std::fs::write(
            root.join("web/types/settlement.ts"),
            "export interface Settlement { net: number; }\n",
        )
        .unwrap();

        let req = ImpactRequest {
            symbols: vec!["compute_net".into()],
            paths: vec!["crates/core/src/settlement.rs".into()],
            ..Default::default()
        };
        let mut resp = synthetic_impact(0);
        resp.exact_edges = vec![
            olem_proto::SemanticEdge::new(
                ("crates/api/src/handlers.rs", "handle", 1),
                ("crates/core/src/settlement.rs", "compute_net", 1),
                olem_proto::EdgeKind::Calls,
                olem_proto::EdgeSource::SyntaxInferred,
                "",
            ),
            olem_proto::SemanticEdge::new(
                ("crates/worker/src/batch.rs", "run_batch", 80),
                ("crates/core/src/settlement.rs", "compute_net", 1),
                olem_proto::EdgeKind::Calls,
                olem_proto::EdgeSource::SyntaxInferred,
                "",
            ),
        ];
        resp.co_changes = vec![olem_proto::CoChangeMatch {
            source: olem_proto::EdgeSource::GitCoChange,
            target_file: "crates/core/src/settlement.rs".into(),
            co_file: "web/types/settlement.ts".into(),
            support: 3,
            total_target_commits: 4,
            confidence: 0.75,
            examples: vec![],
        }];

        let reqs = impact_followup_slice_requests(root, &req, &resp);
        let paths: Vec<&str> = reqs.iter().map(|r| r.path.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                "crates/core/src/settlement.rs",
                "crates/api/src/handlers.rs",
                "crates/worker/src/batch.rs",
                "web/types/settlement.ts",
            ]
        );
        assert_eq!(reqs[0].max_whole_file_lines, Some(IMPACT_LIMIT.lines));
        assert_eq!(reqs[0].symbol.as_deref(), Some("compute_net"));
        assert_eq!(reqs[1].max_whole_file_lines, Some(IMPACT_LIMIT.lines));
        assert_eq!((reqs[2].start_line, reqs[2].end_line), (Some(68), Some(98)));
        assert_eq!(reqs[3].max_whole_file_lines, Some(IMPACT_LIMIT.lines));
    }

    #[test]
    fn verify_failure_read_specs_prioritizes_production_and_test_files() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join("tests")).unwrap();
        std::fs::write(
            root.join("src/pagination.rs"),
            "pub fn paginate() -> usize { 0 }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/rollup.rs"),
            "pub fn rollup(v: &[i32]) -> i32 { v[10] }\n",
        )
        .unwrap();
        let mut suite = String::new();
        for i in 1..=150 {
            suite.push_str(&format!("// suite line {i}\n"));
        }
        std::fs::write(root.join("tests/suite.rs"), suite).unwrap();

        let output = "thread 't_page' panicked at tests/suite.rs:118:9:\nassertion failed\n\
            thread 't_rollup' panicked at src/rollup.rs:34:21:\nindex out of bounds\n\
            error: bad type\n  --> src/pagination.rs:18:5\n"
            .to_string();
        let resp = failed_verify(output);

        let reqs = verify_failure_slice_requests(root, &resp);
        let paths: Vec<&str> = reqs.iter().map(|r| r.path.as_str()).collect();
        assert_eq!(
            paths,
            vec!["src/rollup.rs", "src/pagination.rs", "tests/suite.rs"]
        );
        assert_eq!(reqs[0].max_whole_file_lines, Some(VERIFY_LIMIT.lines));
        assert_eq!(reqs[1].max_whole_file_lines, Some(VERIFY_LIMIT.lines));
        assert_eq!(reqs[2].fallback_ranges, vec![(103, 133)]);
    }

    #[test]
    fn apply_failure_read_specs_attaches_fresh_slices_for_failed_edits_and_inline_verify_failures()
    {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/small.rs"), "pub fn ok() -> i32 { 1 }\n").unwrap();
        let mut big = String::new();
        for i in 1..=140 {
            if i == 80 {
                big.push_str("pub fn target_anchor_fn() -> i32 { 80 }\n");
            } else {
                big.push_str(&format!("// line {i}\n"));
            }
        }
        std::fs::write(root.join("src/big.rs"), big).unwrap();

        let req = ApplyRequest {
            edits: vec![
                olem_proto::FileEdit::ReplaceLines {
                    path: "src/small.rs".into(),
                    start_line: 1,
                    end_line: 1,
                    replacement: "pub fn ok() -> i32 { 2 }".into(),
                    rev: Some("deadbe".into()),
                },
                olem_proto::FileEdit::ReplaceBlocks {
                    path: "src/big.rs".into(),
                    blocks: vec![olem_proto::TextBlock {
                        target: "pub fn target_anchor_fn() -> i32 { 80 }\n// stale".into(),
                        replacement: "pub fn target_anchor_fn() -> i32 { 81 }".into(),
                        start_line: None,
                        end_line: None,
                        replace_all: false,
                    }],
                    rev: None,
                },
            ],
            ..Default::default()
        };
        let failed_resp = ApplyResponse {
            op_id: Some("op-1".into()),
            edit_status: EditStatus::AbortedConflict,
            verify_status: VerifyStatus::SkippedEditAborted,
            files: vec![],
            failed_files: vec![
                olem_proto::FailedFileEdit {
                    path: "src/small.rs".into(),
                    error: "stale rev".into(),
                    ast_diagnostic: None,
                },
                olem_proto::FailedFileEdit {
                    path: "src/big.rs".into(),
                    error: "target not found".into(),
                    ast_diagnostic: None,
                },
            ],
            ast_diagnostics: vec![],
            error: None,
            verify_report: None,
        };
        let failed_reqs = apply_failure_slice_requests(root, edit_locations(&req), &failed_resp);
        assert_eq!(failed_reqs.len(), 2);
        assert_eq!(failed_reqs[0].path, "src/small.rs");
        assert!(failed_reqs[0].fresh);
        assert_eq!(
            failed_reqs[0].max_whole_file_lines,
            Some(IMPACT_LIMIT.lines)
        );
        assert_eq!(failed_reqs[1].path, "src/big.rs");
        assert!(failed_reqs[1].fresh);
        assert_eq!(
            failed_reqs[1].fallback_ranges,
            vec![(68, 96)],
            "small-byte >90-line file must still center fallback_ranges on target anchor at L80"
        );

        // Case B: edits committed cleanly, inline verify failed -> delegates to verify_failure_read_specs
        let verify_failed_resp = ApplyResponse {
            op_id: Some("op-2".into()),
            edit_status: EditStatus::Committed,
            verify_status: VerifyStatus::Failed,
            files: vec![],
            failed_files: vec![],
            ast_diagnostics: vec![],
            error: None,
            verify_report: Some(VerifyResponse {
                scope: olem_proto::VerifyScope::Affected,
                executed_test_count: Some(1),
                selection_rationale: "affected".into(),
                raw_bytes: 50,
                folded_bytes: 50,
                duration_ms: 5,
                ..failed_verify("thread 't' panicked at src/small.rs:1:1:\nfailed".into())
            }),
        };
        let vf_reqs = apply_failure_slice_requests(
            root,
            edit_locations(&ApplyRequest::default()),
            &verify_failed_resp,
        );
        assert_eq!(
            vf_reqs.iter().map(|r| r.path.as_str()).collect::<Vec<_>>(),
            vec!["src/small.rs"]
        );
    }

    #[test]
    fn b3_a3_verify_failure_skips_warnings_aligns_tests_and_attaches_suspect_prod() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join("tests")).unwrap();
        std::fs::write(
            root.join("src/telemetry_legacy.rs"),
            "pub fn unused_metric() -> usize {\n    42\n}\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/pagination.rs"),
            "pub fn paginate_items(items: &[i32], page: usize, size: usize) -> &[i32] {\n    let start = page * size;\n    let end = (start + size).min(items.len());\n    &items[start..end]\n}\n",
        )
        .unwrap();
        let mut suite = String::from("use mycrate::pagination::paginate_items;\n\n");
        for i in 0..18 {
            suite.push_str(&format!(
                "#[test]\nfn ok_test_{i}() {{\n    assert_eq!(1, 1);\n}}\n"
            ));
        }
        suite.push_str("\n#[test]\nfn pagination_first_page_fails() {\n    let got = paginate_items(&[1, 2, 3, 4], 1, 2);\n    assert_eq!(got, &[1, 2]);\n}\n");
        std::fs::write(root.join("tests/suite.rs"), &suite).unwrap();
        let output = "\
warning: function `unused_metric` is never used
  --> src/telemetry_legacy.rs:1:8
   |
 1 | pub fn unused_metric() -> usize {
   |        ^^^^^^^^^^^^^
   |
   = note: `#[warn(dead_code)]` on by default

thread 'pagination_first_page_fails' panicked at tests/suite.rs:79:5:
assertion `left == right` failed
  left: [3, 4]
 right: [1, 2]
";
        let resp = VerifyResponse {
            executed_test_count: Some(2),
            ..failed_verify(output.into())
        };
        let reqs = verify_failure_slice_requests(root, &resp);
        assert!(
            !reqs.iter().any(|r| r.path.contains("telemetry_legacy.rs")),
            "warning-only file must not be attached: {reqs:?}"
        );
        assert!(
            reqs.iter().any(|r| r.path == "src/pagination.rs"),
            "1-hop suspect production file must be attached: {reqs:?}"
        );
        assert!(
            reqs.iter()
                .any(|r| r.path == "tests/suite.rs" && !r.fallback_ranges.is_empty()),
            "failing test slice must be attached with aligned fallback window: {reqs:?}"
        );
    }

    #[test]
    fn b5_impact_followup_includes_small_module_edge() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        write_file(root.join("src/core.rs"), "pub fn fee() -> i64 { 1 }\n");
        write_file(
            root.join("src/audit.rs"),
            "use crate::core::fee;\npub fn log_fee() -> i64 { fee() }\n",
        );
        let req = ImpactRequest {
            paths: vec!["src/core.rs".into()],
            run_checks: false,
            ..Default::default()
        };
        let resp = ImpactResponse {
            exact_edges: vec![olem_proto::SemanticEdge::new(
                ("src/audit.rs", "<module>", 1),
                ("src/core.rs", "fee", 1),
                olem_proto::EdgeKind::References,
                olem_proto::EdgeSource::SyntaxInferred,
                "",
            )],
            suggested_checks: vec![olem_proto::SuggestedCheck {
                kind: "test".into(),
                target: "cargo".into(),
                command: Some("cargo test".into()),
                reason: "unit test".into(),
            }],
            duration_ms: 2,
            ..Default::default()
        };
        let reqs = impact_followup_slice_requests(root, &req, &resp);
        assert!(
            reqs.iter().any(|r| r.path == "src/audit.rs"),
            "small <module>-edge file must be attached: {reqs:?}"
        );
        assert_eq!(
            reqs.first().map(|r| r.path.as_str()),
            Some("src/core.rs"),
            "small edit target must come first: {reqs:?}"
        );
    }

    #[test]
    fn impact_followup_balances_s3_type_cochange_and_s7_fn_signature_compression() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        write_file(
            root.join("crates/core/src/settlement.rs"),
            "pub struct SettlementRecord { pub id: i64 }\npub fn build_settlement_record() -> SettlementRecord { SettlementRecord { id: 1 } }\n",
        );
        write_file(
            root.join("crates/api/src/handlers.rs"),
            "pub fn h() { let _ = build_settlement_record(); }\n",
        );
        write_file(root.join("tests/api_test.rs"), "#[test] fn t() {}\n");
        write_file(
            root.join("web/types/settlement.ts"),
            "export interface SettlementRecordDto { id: number; }\n",
        );

        let mut resp = synthetic_impact(0);
        resp.exact_edges = vec![olem_proto::SemanticEdge::new(
            ("crates/api/src/handlers.rs", "h", 1),
            (
                "crates/core/src/settlement.rs",
                "build_settlement_record",
                2,
            ),
            olem_proto::EdgeKind::Calls,
            olem_proto::EdgeSource::SyntaxInferred,
            "",
        )];
        resp.affected_tests = vec!["tests/api_test.rs".into()];
        resp.co_changes = vec![olem_proto::CoChangeMatch {
            source: olem_proto::EdgeSource::GitCoChange,
            target_file: "crates/core/src/settlement.rs".into(),
            co_file: "web/types/settlement.ts".into(),
            support: 6,
            total_target_commits: 6,
            confidence: 1.0,
            examples: vec![olem_proto::CoChangeExample {
                commit: "ee75013".into(),
                subject: "feat: init".into(),
                lines: vec!["+ id: number;".into()],
            }],
        }];

        // S7-style function-only signature change with commit examples -> target + caller + test attached, co-change TS body skipped
        let s7_req = ImpactRequest {
            symbols: vec!["build_settlement_record".into()],
            paths: vec!["crates/core/src/settlement.rs".into()],
            ..Default::default()
        };
        let s7_reqs = impact_followup_slice_requests(root, &s7_req, &resp);
        assert_eq!(
            s7_reqs.iter().map(|r| r.path.as_str()).collect::<Vec<_>>(),
            vec![
                "crates/core/src/settlement.rs",
                "crates/api/src/handlers.rs",
                "tests/api_test.rs",
            ]
        );

        // S3-style struct/data change -> co-change TS body IS attached after target + caller + test
        let s3_req = ImpactRequest {
            symbols: vec!["build_settlement_record".into(), "SettlementRecord".into()],
            paths: vec!["crates/core/src/settlement.rs".into()],
            ..Default::default()
        };
        let s3_reqs = impact_followup_slice_requests(root, &s3_req, &resp);
        assert!(
            s3_reqs.iter().any(|r| r.path == "web/types/settlement.ts"),
            "{s3_reqs:?}"
        );
    }

    #[test]
    fn inline_verify_failure_attaches_committed_edited_region_fresh() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join("tests")).unwrap();
        let mut prod = String::new();
        for i in 1..=120 {
            prod.push_str(&format!("pub fn f_{i}() -> i32 {{ {i} }}\n"));
        }
        std::fs::write(root.join("src/firewall.rs"), prod).unwrap();
        std::fs::write(
            root.join("tests/fw_test.rs"),
            "#[test]\nfn blocks_secret() {\n    assert_eq!(1, 2);\n}\n",
        )
        .unwrap();

        let req = ApplyRequest {
            edits: vec![olem_proto::FileEdit::ReplaceLines {
                path: "src/firewall.rs".into(),
                start_line: 40,
                end_line: 45,
                replacement: "pub fn f_40() -> i32 { 400 }".into(),
                rev: Some("abc123".into()),
            }],
            ..Default::default()
        };
        let resp = ApplyResponse {
            op_id: Some("op-inline".into()),
            edit_status: EditStatus::Committed,
            verify_status: VerifyStatus::Failed,
            files: vec![olem_proto::EditedFileSummary {
                path: "src/firewall.rs".into(),
                encoding: String::new(),
                line_ending: String::new(),
                old_hash: "0".into(),
                new_hash: "1".into(),
                bytes_before: 1000,
                bytes_after: 1005,
                changed_ranges: vec!["L40-L45".into()],
                modified_symbols: vec![],
                notes: vec![],
            }],
            failed_files: vec![],
            ast_diagnostics: vec![],
            error: None,
            verify_report: Some(VerifyResponse {
                scope: olem_proto::VerifyScope::Affected,
                executed_test_count: Some(1),
                selection_rationale: "affected".into(),
                raw_bytes: 60,
                folded_bytes: 60,
                duration_ms: 5,
                ..failed_verify(
                    "thread 'blocks_secret' panicked at tests/fw_test.rs:3:5:\nfailed".into(),
                )
            }),
        };
        let reqs = apply_failure_slice_requests(root, edit_locations(&req), &resp);
        assert!(
            reqs.iter()
                .any(|r| r.path == "src/firewall.rs" && r.fresh && r.start_line.is_some()),
            "committed edited region must be attached with fresh=true: {reqs:?}"
        );
        assert!(
            reqs.iter().any(|r| r.path == "tests/fw_test.rs"),
            "failing test must also be attached: {reqs:?}"
        );
    }

    #[test]
    fn verify_failure_attaches_two_hop_helper_callee_from_wrapper_pipeline() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write_file(
            root.join("src/cap.rs"),
            "pub fn clamp_val(v: i64) -> i64 { v }\n",
        );
        write_file(
            root.join("src/rounding.rs"),
            "pub fn round_half_even(v: i64) -> i64 {\n    let q = v / 2;\n    q * 2\n}\n",
        );
        write_file(
            root.join("src/pipeline.rs"),
            "use crate::cap::clamp_val;\nuse crate::rounding::round_half_even;\npub fn process_batch(v: i64) -> i64 {\n    clamp_val(round_half_even(v))\n}\n",
        );
        write_file(
            root.join("tests/noisy.rs"),
            "use demo::pipeline::process_batch;\n#[test]\nfn checks_credit_memo() {\n    assert_eq!(process_batch(-5), -2, \"must round half-to-even\");\n}\n",
        );
        let resp = VerifyResponse {
executed_test_count: Some(1),
raw_bytes: 120,
folded_bytes: 120,
duration_ms: 5,
..failed_verify("thread 'checks_credit_memo' panicked at tests/noisy.rs:4:5:\nassertion `left == right` failed: must round half-to-even".into())
};
        let reqs = verify_failure_slice_requests(root, &resp);
        assert!(
            reqs.iter().any(|r| r.path == "src/pipeline.rs"),
            "1-hop pipeline missing: {reqs:?}"
        );
        assert!(
            reqs.iter().any(|r| r.path == "src/rounding.rs"),
            "2-hop rounding helper must outrank smaller cap.rs via failure context: {reqs:?}"
        );
        assert!(
            reqs.iter().any(|r| r.path == "tests/noisy.rs"),
            "failing test missing: {reqs:?}"
        );
    }

    #[test]
    fn apply_failure_small_bytes_over_90_lines_attaches_anchor_window() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        let mut tall_small = String::new();
        for i in 1..=100 {
            if i == 85 {
                tall_small.push_str("pub fn anchor_at_line_85() -> i32 { 85 }\n");
            } else {
                tall_small.push_str(&format!("// L{i}\n"));
            }
        }
        assert!(tall_small.len() < IMPACT_LIMIT.bytes as usize);
        std::fs::write(root.join("src/tall_small.rs"), tall_small).unwrap();

        let req = ApplyRequest {
            edits: vec![olem_proto::FileEdit::ReplaceBlocks {
                path: "src/tall_small.rs".into(),
                blocks: vec![olem_proto::TextBlock {
                    target: "pub fn anchor_at_line_85() -> i32 { 85 }\n// stale".into(),
                    replacement: "pub fn anchor_at_line_85() -> i32 { 86 }".into(),
                    start_line: None,
                    end_line: None,
                    replace_all: false,
                }],
                rev: None,
            }],
            ..Default::default()
        };
        let resp = ApplyResponse {
            op_id: Some("op-g5".into()),
            edit_status: EditStatus::AbortedConflict,
            verify_status: VerifyStatus::SkippedEditAborted,
            files: vec![],
            failed_files: vec![olem_proto::FailedFileEdit {
                path: "src/tall_small.rs".into(),
                error: "target mismatch".into(),
                ast_diagnostic: None,
            }],
            ast_diagnostics: vec![],
            error: None,
            verify_report: None,
        };
        let reqs = apply_failure_slice_requests(root, edit_locations(&req), &resp);
        assert_eq!(reqs.len(), 1);
        assert!(reqs[0].fresh);
        let &(s, e) = reqs[0]
            .fallback_ranges
            .first()
            .expect("expected fallback window");
        assert!(
            s <= 85 && e >= 85,
            "fallback range ({s}, {e}) must include anchor line 85"
        );
    }

    #[test]
    fn impact_followup_prefers_direct_test_sites_over_unrelated_helpers() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        for path in [
            "src/mcp.rs",
            "tests/common.rs",
            "src/client.rs",
            "examples/bench.rs",
            "other.rs",
        ] {
            write_file(root.join(path), "fn caller() {}\n");
        }
        write_file(root.join("tests/real.rs"), &"// test line\n".repeat(500));
        let mut resp = synthetic_impact(3);
        for (edge, path) in resp.inferred_edges.iter_mut().zip([
            "examples/bench.rs",
            "tests/real.rs",
            "src/client.rs",
        ]) {
            edge.from_file = path.into();
            edge.from_line = 120;
        }
        resp.affected_tests = vec!["tests/common.rs".into(), "tests/real.rs".into()];
        resp.co_changes.push(olem_proto::CoChangeMatch {
            source: olem_proto::EdgeSource::GitCoChange,
            target_file: "examples/bench.rs".into(),
            co_file: "other.rs".into(),
            support: 5,
            total_target_commits: 5,
            confidence: 1.0,
            examples: vec![],
        });
        let slices = impact_followup_slice_requests(root, &ImpactRequest::default(), &resp);
        let paths: Vec<_> = slices.iter().map(|s| s.path.as_str()).collect();
        assert_eq!(
            paths,
            [
                "src/mcp.rs",
                "src/client.rs",
                "tests/real.rs",
                "examples/bench.rs"
            ]
        );
        assert_eq!(slices[2].start_line, Some(108));
    }

    #[test]
    fn impact_followup_large_test_file_with_symbol_attaches_test_symbol_request() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join("tests")).unwrap();
        std::fs::write(root.join("src/lib.rs"), "pub fn core_api() -> i32 { 1 }\n").unwrap();
        let mut big_it = String::new();
        for i in 1..=220 {
            big_it.push_str(&format!(
                "#[test] fn filler_case_{i}() {{ assert_eq!({i}, {i}); }}\n"
            ));
        }
        big_it.push_str("#[test]\nfn core_api_roundtrip() {\n    assert_eq!(1, 1);\n}\n");
        assert!(big_it.len() > IMPACT_LIMIT.bytes as usize);
        std::fs::write(root.join("tests/big_it.rs"), big_it).unwrap();

        let req = ImpactRequest {
            symbols: vec!["core_api".into()],
            paths: vec!["src/lib.rs".into()],
            ..Default::default()
        };
        let mut resp = synthetic_impact(0);
        resp.affected_tests = vec!["tests/big_it.rs::core_api_roundtrip".into()];

        let reqs = impact_followup_slice_requests(root, &req, &resp);
        let test_req = reqs
            .iter()
            .find(|r| r.path == "tests/big_it.rs")
            .expect("expected >3600B affected test with symbol to be attached");
        assert_eq!(test_req.symbol.as_deref(), Some("core_api_roundtrip"));
    }

    #[test]
    fn merge_line_windows_keeps_adjacent_unmerged_windows_strictly_disjoint() {
        // Lines [12, 42, 62] with max_span=70: (1, 64) cannot merge with (50, 84) since 84-1=83>70,
        // so the second window must be clamped to (65, 84) with zero overlap.
        let wins = merge_line_windows(&[12, 42, 62], 12, 22, 12, 70, 2);
        assert_eq!(wins, vec![(1, 64), (65, 84)]);
        assert!(wins[0].1 < wins[1].0);

        // With max_span=90, [12, 42, 62, 375] merges the header group into (1, 84) and reserves slot 2 for tests (363, 397).
        let wins90 = merge_line_windows(&[12, 42, 62, 375], 12, 22, 12, 90, 2);
        assert_eq!(wins90, vec![(1, 84), (363, 397)]);
    }
}
