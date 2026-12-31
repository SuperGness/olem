//! Symbol lookup and bounded, directed call queries over immutable index revisions.
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::Instant;

use anyhow::Result;
use olem_proto::{
    CallAnalysis, CallDirection, CallQuery, CallStep, CallTraversal, CompactEdge, CompactExport,
    EdgeKind, EdgeSource, ImpactRequest, ImpactResponse, SegmentedSemanticGraph, SemanticEdge,
    StringArena, SymbolCandidate, SymbolResolution, SymbolStatus,
    impact_query::{ScopedSymbol, normalized_targets, path_in_scope},
    norm_rel_path,
};

use crate::impact::is_test_path;

mod outgoing;
mod pages;
mod paths;
pub(crate) use paths::impact_paths;

const MAX_CANDIDATES: usize = 32;
const MAX_VISITS: usize = 16_384;

fn canonical_chars(name: &str) -> impl Iterator<Item = char> + '_ {
    let mut chars = name.chars().peekable();
    std::iter::from_fn(move || {
        Some(match chars.next()? {
            '\\' => '.',
            ':' if chars.next_if_eq(&':').is_some() => '.',
            c => c,
        })
    })
}

fn canonical(name: &str) -> std::borrow::Cow<'_, str> {
    if name.contains('\\') || name.contains("::") {
        let mut normalized = String::with_capacity(name.len());
        normalized.extend(canonical_chars(name));
        normalized.into()
    } else {
        name.into()
    }
}

fn qualified_match(name: &str, requested: &str) -> bool {
    let n = canonical(name);
    n == requested || n.strip_suffix(requested).is_some_and(|p| p.ends_with('.'))
}

// The Rust index may include the crate root where a compiler bridge omits
// it. Both endpoints must still agree on the file and every named owner.
fn unrooted<'a>(file: &str, name: &'a str) -> &'a str {
    if file.ends_with(".rs") {
        name.strip_prefix("crate::").unwrap_or(name)
    } else {
        name
    }
}

fn node_name<'a>(file: &str, name: &'a str) -> std::borrow::Cow<'a, str> {
    canonical(unrooted(file, name))
}

fn node_matcher<'a>(file: &'a str, expected: &'a str) -> impl Fn(&str) -> bool + 'a {
    // Normalizing a separator only produces a dot. The first owner therefore
    // has to match verbatim, even when the remaining separators differ.
    let owner = expected.split_once('.').map(|(owner, _)| owner);
    move |raw| {
        let name = unrooted(file, raw);
        name == expected
            || owner.is_some_and(|part| name.starts_with(part))
                && canonical_chars(name).eq(expected.chars())
    }
}

fn candidate(arena: &StringArena, ex: &CompactExport) -> SymbolCandidate {
    let file = arena.file_str(ex.file);
    let symbol = arena.sym_str(ex.sym);
    let sig = arena.slice(ex.sig_off, ex.sig_len);
    let hash = arena.slice(ex.hash_off, ex.hash_len);
    SymbolCandidate {
        file: file.into(),
        symbol: symbol.into(),
        line: ex.line as usize,
        id: format!("{file}#{symbol}@{}:{hash}", ex.line),
        signature: sig.into(),
    }
}

fn unsupported(paths: &[String]) -> bool {
    !paths.is_empty()
        && paths.iter().all(|p| {
            let path = std::path::Path::new(p);
            path.extension().is_some()
                && !matches!(
                    olem_proto::GrammarId::from_path(path),
                    olem_proto::GrammarId::Rust
                        | olem_proto::GrammarId::TypeScript
                        | olem_proto::GrammarId::Tsx
                        | olem_proto::GrammarId::JavaScript
                        | olem_proto::GrammarId::Go
                        | olem_proto::GrammarId::Java
                        | olem_proto::GrammarId::Python
                        | olem_proto::GrammarId::Php
                        | olem_proto::GrammarId::Gdscript
                        | olem_proto::GrammarId::C
                        | olem_proto::GrammarId::Cpp
                )
        })
}

fn resolve(
    query: &str,
    mut candidates: Vec<SymbolCandidate>,
    unsupported_scope: bool,
    evidence: bool,
    analysis: &mut CallAnalysis,
) -> SymbolResolution {
    candidates.sort_unstable();
    candidates.dedup();
    let status = match candidates.len() {
        0 if evidence => SymbolStatus::Unresolved,
        0 if unsupported_scope => SymbolStatus::Unsupported,
        0 => SymbolStatus::NotFound,
        1 => SymbolStatus::Found,
        _ => SymbolStatus::Ambiguous,
    };
    match status {
        SymbolStatus::Ambiguous => analysis.incomplete("ambiguous_symbol"),
        SymbolStatus::NotFound => analysis.incomplete("definition_not_found"),
        SymbolStatus::Unresolved => analysis.incomplete("unresolved_definition"),
        SymbolStatus::Unsupported => analysis.incomplete("unsupported_language"),
        SymbolStatus::Found => {}
    }
    if candidates.len() > MAX_CANDIDATES {
        candidates.truncate(MAX_CANDIDATES);
        analysis.truncated = true;
        analysis.incomplete("candidate_limit");
    }
    SymbolResolution {
        query: query.into(),
        status,
        candidates,
    }
}

fn count(analysis: &mut CallAnalysis, edge: &SemanticEdge) {
    if let Some(reason) = edge.unresolved_reason() {
        analysis.unresolved_candidates += 1;
        analysis.incomplete(reason);
        return;
    }
    if edge.kind == EdgeKind::Calls {
        if edge.to_file.is_empty() || edge.source == EdgeSource::DynamicCandidate {
            analysis.unresolved_candidates += 1;
            analysis.incomplete(if edge.to_file.is_empty() {
                "unknown_target"
            } else {
                "dynamic_dispatch"
            });
        } else if edge.source.is_exact() {
            analysis.exact_calls += 1;
        } else {
            analysis.inferred_calls += 1;
        }
    }
}

/// Keep batched impact lookups linear in the number of declarations, not
/// declarations times the number of methods with the same short name.
pub(crate) fn impact_analysis(
    arena: &StringArena,
    definitions: &[&CompactExport],
    symbols: &[String],
    paths: &[String],
    response: &ImpactResponse,
) -> CallAnalysis {
    let mut result = CallAnalysis {
        scan_complete: true,
        scope_limited: !paths.is_empty(),
        ..Default::default()
    };
    let mut queries = HashMap::with_capacity(symbols.len());
    let mut by_file = HashMap::<_, HashMap<_, usize>>::new();
    let mut exact = HashMap::new();
    let unsupported_scope = unsupported(paths);
    let mut slots = Vec::with_capacity(symbols.len());
    result.targets.reserve(symbols.len());
    for sym in symbols.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
        let next = slots.len();
        let index = match ScopedSymbol::parse(sym) {
            Some(selector) if selector.revision.is_some() => exact.entry(selector).or_insert(next),
            Some(selector) => by_file
                .entry(selector.file)
                .or_default()
                .entry(canonical(selector.name))
                .or_insert(next),
            None => queries.entry(canonical(sym)).or_insert(next),
        };
        if *index == next {
            slots.push((sym, Vec::new(), false));
        }
    }
    if !slots.is_empty() {
        result.scope_limited |= !by_file.is_empty() || !exact.is_empty();
        let matched = |file: &str, name: &str, visit: &mut dyn FnMut(usize)| {
            let local = by_file.get(file);
            if queries.is_empty() && local.is_none() {
                return;
            }
            let full = canonical(name);
            let mut s = full.as_ref();
            loop {
                if let Some(&i) = queries.get(s) {
                    visit(i);
                }
                if let Some(&i) = local.and_then(|m| m.get(s)) {
                    visit(i);
                }
                let Some((_, tail)) = s.split_once('.') else {
                    break;
                };
                s = tail;
            }
        };
        for &ex in definitions {
            let file = arena.file_str(ex.file);
            let name = arena.sym_str(ex.sym);
            if !exact.is_empty()
                && let Some(&i) = exact.get(&ScopedSymbol {
                    file: file.into(),
                    name,
                    revision: Some((ex.line, arena.slice(ex.hash_off, ex.hash_len))),
                })
            {
                slots[i].1.push(candidate(arena, ex));
            }
            matched(file, name, &mut |i| {
                let defs = &mut slots[i].1;
                if defs.len() <= MAX_CANDIDATES {
                    defs.push(candidate(arena, ex));
                }
            });
        }
        // Only a missing declaration needs evidence from the returned edges.
        if slots.iter().any(|(_, defs, _)| defs.is_empty()) {
            for edge in response
                .exact_edges
                .iter()
                .chain(&response.inferred_edges)
                .chain(&response.dynamic_candidates)
            {
                if !edge.source.is_co_change() {
                    matched(&edge.to_file, &edge.to_symbol, &mut |i| slots[i].2 = true);
                }
            }
        }
        for (sym, defs, evidence) in slots {
            let item = resolve(sym, defs, unsupported_scope, evidence, &mut result);
            result.targets.push(item);
        }
    }
    for edge in response
        .exact_edges
        .iter()
        .chain(&response.inferred_edges)
        .chain(&response.dynamic_candidates)
    {
        count(&mut result, edge);
    }
    if response.lexical_audit_incomplete {
        result.incomplete("lexical_audit_incomplete");
    }
    if !response.unresolved_lexical_hits.is_empty() {
        result.unresolved_candidates += response.unresolved_lexical_hits.len();
        result.incomplete("unresolved_lexical_reference");
    }
    if response
        .dynamic_candidates
        .iter()
        .any(|e| e.unresolved_reason().is_none())
    {
        result.incomplete("dynamic_dispatch");
    }
    if unsupported_scope && result.targets.is_empty() {
        result.incomplete("unsupported_language");
    }
    result
}

type Graph = Arc<SegmentedSemanticGraph>;

fn select(
    graphs: &[Graph],
    query: &str,
    paths: &[String],
    id: Option<&str>,
    signature: Option<&str>,
    analysis: &mut CallAnalysis,
) -> SymbolResolution {
    let scope: HashSet<_> = paths.iter().map(|s| s.trim_end_matches('/')).collect();
    let selector = ScopedSymbol::parse(query.trim());
    let file_filter = selector.as_ref().map(|s| s.file.as_ref());
    let revision = selector.as_ref().and_then(|s| s.revision);
    // A private endpoint has no exported signature. Reuse the same exact
    // lookup as calls.symbolId when its candidate ID is passed in symbols or to.
    let (raw_name, id) = match selector
        .as_ref()
        .and_then(|s| s.name.strip_suffix("@endpoint"))
    {
        Some(name) if id.is_none() => (name, Some(query.trim())),
        _ => (selector.as_ref().map_or(query.trim(), |s| s.name), id),
    };
    let requested = canonical(raw_name);
    analysis.scope_limited |= file_filter.is_some();
    // An ID with a single separator identifies its file without parsing the
    // signature or guessing where a private member's '#' belongs.
    let file_filter = file_filter.or_else(|| {
        let (file, rest) = id?.split_once('#')?;
        (!rest.contains('#')).then_some(file)
    });
    let mut defs = Vec::new();
    let mut endpoints = BTreeMap::new();
    let in_scope = |file: &str| {
        file_filter.is_none_or(|f| f == file) && (scope.is_empty() || path_in_scope(&scope, file))
    };
    let tail = olem_proto::symbol_tail_name(&requested);
    let tail_filter = (!requested.is_empty()).then_some(tail);
    for graph in graphs {
        graph.visit_exports_by_tail(file_filter, tail_filter, |arena, ex| {
            if defs.len() > MAX_CANDIDATES {
                return false;
            }
            let file = arena.file_str(ex.file);
            if id.is_some_and(|key| {
                !key.strip_prefix(file)
                    .is_some_and(|rest| rest.starts_with('#'))
            }) || !in_scope(file)
                || !requested.is_empty() && !qualified_match(arena.sym_str(ex.sym), &requested)
            {
                return true;
            }
            if revision.is_some_and(|(line, hash)| {
                ex.line != line
                    || arena.sym_str(ex.sym) != raw_name
                    || arena.slice(ex.hash_off, ex.hash_len) != hash
            }) || signature.is_some_and(|s| s != arena.slice(ex.sig_off, ex.sig_len))
            {
                return true;
            }
            let c = candidate(arena, ex);
            if id.is_none_or(|i| i == c.id) {
                defs.push(c);
                if defs.len() > MAX_CANDIDATES {
                    return false;
                }
            }
            true
        });
    }
    // Private functions and compiler-only definitions can be present as
    // endpoints even when the language does not publish an export row.
    if defs.is_empty()
        && revision.is_none()
        && signature.is_none()
        && id.is_none_or(|key| key.ends_with("@endpoint"))
    {
        for graph in graphs {
            let file = file_filter.or_else(|| {
                let [path] = paths else { return None };
                let path = path.trim_end_matches('/');
                graph.is_file_scope(path).then_some(path)
            });
            graph.visit_endpoint_edges(file, tail_filter, |arena, e| {
                if !is_contract(arena, e)
                    && !e.unresolved_call(arena)
                    && (e.kind() != EdgeKind::Calls || e.source() == EdgeSource::DynamicCandidate)
                {
                    return true;
                }
                for (file, sym, line) in [
                    (e.from_file, e.from_sym, 0),
                    (e.to_file, e.to_sym, e.to_line),
                ] {
                    let name = arena.sym_str(sym);
                    let path = arena.file_str(file);
                    if !path.is_empty()
                        && in_scope(path)
                        && (requested.is_empty()
                            || olem_proto::symbol_tail_name(name) == tail
                                && qualified_match(name, &requested))
                        && id.is_none_or(|key| {
                            key.strip_prefix(path)
                                .is_some_and(|rest| rest.starts_with('#'))
                        })
                    {
                        let key = format!("{path}#{name}@endpoint");
                        if id.is_some_and(|i| i != key) {
                            continue;
                        }
                        let hit = endpoints
                            .entry(key.clone())
                            .or_insert_with(|| SymbolCandidate {
                                file: path.into(),
                                symbol: name.into(),
                                id: key,
                                signature: String::new(),
                                line: 0,
                            });
                        if line != 0 {
                            hit.line = line as usize;
                        }
                    }
                }
                endpoints.len() <= MAX_CANDIDATES
            });
            if endpoints.len() > MAX_CANDIDATES {
                break;
            }
        }
        defs.extend(endpoints.into_values());
    }
    let unsupported_scope = defs.is_empty() && unsupported(paths);
    resolve(
        if query.is_empty() {
            id.unwrap_or_default()
        } else {
            query
        },
        defs,
        unsupported_scope,
        false,
        analysis,
    )
}

#[derive(Clone, Debug, Hash, Eq, PartialEq)]
struct Node {
    file: String,
    symbol: String,
    // Use definition line as a discriminator only for overloaded symbols.
    overload: Option<usize>,
}

/// A single breadth-first level can still batch a file when the walk-wide
/// adjacency budget is full, or there are too few hops left to amortize it.
#[derive(Default)]
struct SourceBatch<'a> {
    names: Vec<&'a str>,
    by_graph: HashMap<usize, HashMap<&'a str, Vec<usize>>>,
}

impl<'a> SourceBatch<'a> {
    fn for_level(level: &'a [(Node, bool)]) -> HashMap<&'a str, Self> {
        let mut files = HashMap::<&str, Self>::new();
        if level.len() > 1 {
            for (node, incoming) in level {
                if !incoming {
                    files
                        .entry(&node.file)
                        .or_default()
                        .names
                        .push(&node.symbol);
                }
            }
        }
        files
    }

    fn positions(
        &mut self,
        graph: usize,
        node: &Node,
        arena: &StringArena,
        rows: &[CompactEdge],
    ) -> &[usize] {
        let groups = self.by_graph.entry(graph).or_insert_with(|| {
            let mut groups: HashMap<_, _> = self.names.iter().map(|&s| (s, Vec::new())).collect();
            let mut start = 0;
            let mut normalized = String::new();
            for run in rows.chunk_by(|a, b| a.from_sym == b.from_sym) {
                let raw = unrooted(&node.file, arena.sym_str(run[0].from_sym));
                let name = if raw.contains('\\') || raw.contains("::") {
                    normalized.clear();
                    normalized.extend(canonical_chars(raw));
                    normalized.as_str()
                } else {
                    raw
                };
                let end = start + run.len();
                if let Some(positions) = groups.get_mut(name) {
                    positions.extend(start..end);
                }
                start = end;
            }
            groups
        });
        &groups[node.symbol.as_str()]
    }
}

fn allowed(path: &str, query: &CallQuery, scope: &HashSet<&str>) -> bool {
    (scope.is_empty() || path_in_scope(scope, path))
        && (query.include_tests || !is_test_path(path))
        && (query.include_generated
            || !(path.split('/').any(|p| {
                matches!(
                    p,
                    "generated" | "__generated__" | "gen" | "dist" | "build" | "target"
                )
            }) || path.contains(".generated.")
                || path.ends_with(".pb.go")
                || path.contains(".g.")))
        && (query.include_dependencies
            || !path.split('/').any(|p| {
                matches!(
                    p,
                    "node_modules" | "third_party" | "vendor" | ".venv" | "site-packages"
                )
            }))
}

fn is_contract(arena: &StringArena, e: CompactEdge) -> bool {
    e.kind() == EdgeKind::References && arena.detail_str(e.detail_id).starts_with("contract:")
}

// A direct use and a callback/candidate can share a line and destination.
type SiteKey = (String, String, usize, String, String, usize, EdgeKind, bool);

struct Walk<'a> {
    graphs: &'a [Graph],
    query: &'a CallQuery,
    limit: usize,
    more: bool,
    scope: HashSet<&'a str>,
    overloads: HashMap<String, HashMap<String, Vec<usize>>>,
    outgoing: outgoing::Sources,
    analysis: CallAnalysis,
    result: CallTraversal,
    remaining: usize,
    emitted: HashSet<SiteKey>,
}

fn overload_line(starts: &[usize], line: usize, caller: bool) -> usize {
    if !caller {
        return line;
    }
    let pos = starts.partition_point(|n| *n <= line);
    if pos == 0 { 0 } else { starts[pos - 1] }
}

impl Walk<'_> {
    fn node(&mut self, file: &str, name: &str, line: usize, caller: bool) -> Node {
        if !self.overloads.contains_key(file) {
            let mut lines = HashMap::<String, Vec<usize>>::new();
            for graph in self.graphs {
                graph.visit_sources(Some(file), |arena, exports, _| {
                    for ex in exports {
                        lines
                            .entry(node_name(file, arena.sym_str(ex.sym)).into_owned())
                            .or_default()
                            .push(ex.line as usize);
                    }
                });
            }
            lines.retain(|_, v| {
                v.sort_unstable();
                v.dedup();
                v.len() > 1
            });
            self.overloads.insert(file.into(), lines);
        }
        let symbol = node_name(file, name).into_owned();
        let overload = self.overloads[file]
            .get(&symbol)
            .map(|starts| overload_line(starts, line, caller));
        Node {
            file: file.into(),
            symbol,
            overload,
        }
    }

    fn truncate(&mut self, reason: &str) {
        self.more |= reason != "visit_limit";
        self.analysis.truncated = true;
        self.analysis.incomplete(reason);
    }

    fn neighbors(
        &mut self,
        node: &Node,
        incoming: bool,
        mut batch: Option<&mut SourceBatch<'_>>,
        hops_left: usize,
    ) -> Vec<SemanticEdge> {
        let mut edges = Vec::new();
        let mut exhausted = false;
        let tail = olem_proto::symbol_tail_name(&node.symbol);
        let matches_node = node_matcher(&node.file, &node.symbol);
        let matches_tail = node_matcher(&node.file, tail);
        for (index, graph) in self.graphs.iter().enumerate() {
            let mut add = |arena: &StringArena, e: CompactEdge| {
                let unresolved = e.unresolved_call(arena);
                if !(e.kind() == EdgeKind::Calls
                    || self.query.include_references
                    || unresolved
                    || self.query.include_contracts && is_contract(arena, e))
                {
                    return true;
                }
                if incoming {
                    let name = arena.sym_str(e.to_sym);
                    let matches = if unresolved {
                        matches_tail(name)
                    } else {
                        matches_node(name)
                    };
                    if !matches {
                        return true;
                    }
                }
                let other = arena.file_str(if incoming { e.from_file } else { e.to_file });
                if !other.is_empty() && !allowed(other, self.query, &self.scope) {
                    return true;
                }
                if self.remaining == 0 {
                    exhausted = true;
                    return false;
                }
                self.remaining -= 1;
                edges.push(arena.materialize_edge(e));
                true
            };
            if incoming {
                graph.visit_incoming(&node.file, tail, &mut add);
            } else {
                // A plain name has the same interned tail with or without Rust's
                // crate:: prefix. A leading ':' can overlap that prefix.
                let plain = node.symbol == tail && !tail.starts_with(':');
                graph.visit_sources(Some(&node.file), |arena, _, rows| {
                    let tail_id = if plain && batch.is_none() {
                        let Some(id) = arena.lookup_tail_id(tail) else {
                            return;
                        };
                        Some(id)
                    } else {
                        None
                    };
                    if let Some(runs) =
                        self.outgoing
                            .lookup(index, rows, hops_left, batch.is_some(), tail_id)
                    {
                        runs.visit(node, arena, rows, tail_id, &mut add);
                    } else if let Some(batch) = &mut batch {
                        for &i in batch.positions(index, node, arena, rows) {
                            if !add(arena, rows[i]) {
                                break;
                            }
                        }
                    } else {
                        // Don't scan to the end of a long run before checking the visit limit.
                        let mut previous = None;
                        let mut matches = false;
                        for &edge in rows {
                            if previous != Some(edge.from_sym) {
                                previous = Some(edge.from_sym);
                                matches = tail_id
                                    .is_none_or(|id| id == arena.sym_tail_id(edge.from_sym))
                                    && matches_node(arena.sym_str(edge.from_sym));
                            }
                            if matches && !add(arena, edge) {
                                break;
                            }
                        }
                    }
                });
            }
            if exhausted {
                self.truncate("visit_limit");
                break;
            }
        }
        // Identical sites may be present in both compiler and syntax snapshots.
        edges.sort_unstable_by(|a, b| {
            let key = |e: &SemanticEdge| {
                (
                    !e.source.is_exact(),
                    e.source == EdgeSource::DynamicCandidate,
                    e.kind as u8,
                    e.source as u8,
                )
            };
            (
                &a.from_file,
                a.from_line,
                &a.to_file,
                a.to_line,
                &a.to_symbol,
                key(a),
                &a.from_symbol,
                &a.detail,
            )
                .cmp(&(
                    &b.from_file,
                    b.from_line,
                    &b.to_file,
                    b.to_line,
                    &b.to_symbol,
                    key(b),
                    &b.from_symbol,
                    &b.detail,
                ))
        });
        edges
    }

    // The segment and symbol filters already matched this endpoint. Only an
    // overloaded name needs a second check against its definition line.
    fn follow(
        &mut self,
        current: &Node,
        incoming: bool,
        hop: usize,
        mut edge: SemanticEdge,
    ) -> Option<(Node, CallStep, bool)> {
        if current.overload.is_some() && !(incoming && edge.to_file.is_empty()) {
            let here = if incoming {
                self.node(&edge.to_file, &edge.to_symbol, edge.to_line, false)
            } else {
                self.node(&edge.from_file, &edge.from_symbol, edge.from_line, true)
            };
            if here != *current {
                return None;
            }
        }
        let fresh = self.emitted.insert((
            edge.from_file.clone(),
            edge.from_symbol.clone(),
            edge.from_line,
            edge.to_file.clone(),
            edge.to_symbol.clone(),
            edge.to_line,
            edge.kind,
            edge.source == EdgeSource::DynamicCandidate,
        ));
        let contract = edge.kind == EdgeKind::References && edge.detail.starts_with("contract:");
        if edge.unresolved_reason().is_some() {
            edge.source = EdgeSource::DynamicCandidate;
        } else if edge.kind != EdgeKind::Calls && !(contract && self.query.include_contracts) {
            if fresh {
                self.analysis.references += 1;
                if self.result.references.len() < self.limit {
                    self.result.references.push(CallStep {
                        hop,
                        edge,
                        source_line: None,
                    });
                } else {
                    self.truncate("reference_limit");
                }
            }
            return None;
        }
        let next = if incoming {
            self.node(&edge.from_file, &edge.from_symbol, edge.from_line, true)
        } else {
            self.node(&edge.to_file, &edge.to_symbol, edge.to_line, false)
        };
        if edge.source == EdgeSource::DynamicCandidate
            || edge.to_file.is_empty()
            || next.overload == Some(0)
        {
            if fresh {
                self.analysis.unresolved_candidates += 1;
                self.analysis
                    .incomplete(if let Some(reason) = edge.unresolved_reason() {
                        reason
                    } else if contract {
                        "ambiguous_contract"
                    } else if edge.to_file.is_empty() {
                        "unknown_target"
                    } else {
                        "dynamic_dispatch"
                    });
                if self.result.candidates.len() < self.limit {
                    self.result.candidates.push(edge);
                } else {
                    self.truncate("candidate_limit");
                }
            }
            return None;
        }
        Some((
            next,
            CallStep {
                hop,
                edge,
                source_line: None,
            },
            fresh,
        ))
    }

    fn walk(&mut self, start: &Node, end: Option<&Node>) {
        if end == Some(start) {
            self.result.path_found = Some(true);
            return;
        }
        // Share the breadth-first queue, but never change direction mid-path.
        // The first occurrence of a site is then its nearest hop on either side.
        let mut visited = HashSet::new();
        let mut level = Vec::new();
        let mut parent = HashMap::<Node, (Node, CallStep)>::new();
        for incoming in [true, false] {
            if matches!(
                (self.query.direction, incoming),
                (CallDirection::Callers, false) | (CallDirection::Callees, true)
            ) {
                continue;
            }
            if end.is_none() {
                visited.insert((start.clone(), incoming));
            }
            level.push((start.clone(), incoming));
        }
        for depth in 0..self.query.depth {
            let mut batches = SourceBatch::for_level(&level);
            let mut next_level = Vec::new();
            for (i, (current, incoming)) in level.iter().enumerate() {
                let incoming = *incoming;
                let batch = if incoming {
                    None
                } else {
                    batches
                        .get_mut(current.file.as_str())
                        .filter(|b| b.names.len() > 1)
                };
                for edge in self.neighbors(current, incoming, batch, self.query.depth - depth) {
                    let Some((next, step, fresh)) = self.follow(current, incoming, depth + 1, edge)
                    else {
                        continue;
                    };
                    if let Some(target) = end {
                        // A directed path already records the first parent of each node.
                        if next == *start || parent.contains_key(&next) {
                            continue;
                        }
                        parent.insert(next.clone(), (current.clone(), step));
                        if &next == target {
                            let mut cur = next;
                            while let Some((prev, step)) = parent.remove(&cur) {
                                self.result.edges.push(step);
                                cur = prev;
                            }
                            self.result.edges.reverse();
                            self.result.path_found = Some(true);
                            if self.result.edges.len() > self.limit {
                                self.result.edges.truncate(self.limit);
                                self.truncate("result_limit");
                            }
                            return;
                        }
                    } else {
                        if fresh {
                            if self.result.edges.len() == self.limit {
                                self.truncate("result_limit");
                                return;
                            }
                            self.result.edges.push(step);
                        }
                        if !visited.insert((next.clone(), incoming)) {
                            continue;
                        }
                    }
                    next_level.push((next, incoming));
                }
                if self.remaining == 0
                    && (i + 1 < level.len()
                        || (depth + 1 < self.query.depth && !next_level.is_empty()))
                {
                    self.truncate("visit_limit");
                    return;
                }
            }
            if next_level.is_empty() {
                return;
            }
            level = next_level;
        }
        if end.is_some() {
            self.analysis.incomplete("depth_limit");
        }
    }
}

/// Analyze snapshots alone, without worktree diagnostics.
pub fn analyze_calls(graphs: &[Graph], request: &ImpactRequest) -> Result<ImpactResponse> {
    analyze_indexed_calls(graphs, request, request.worktree_root.as_deref(), None)
}

struct Scan {
    analysis: CallAnalysis,
    result: CallTraversal,
    visited: Arc<[String]>,
    more: bool,
}

fn scan(graphs: &[Graph], request: &ImpactRequest, limit: usize, track_files: bool) -> Scan {
    let query = request.calls.as_ref().expect("call query");
    let paths = normalized_targets(&request.paths);
    let scope = normalized_targets(&query.scope);
    let mut analysis = CallAnalysis {
        scan_complete: true,
        scope_limited: !paths.is_empty()
            || query.to_file.is_some()
            || !scope.is_empty()
            || !query.include_tests
            || !query.include_dependencies
            || !query.include_generated,
        ..Default::default()
    };
    let root = select(
        graphs,
        request.symbols.first().map_or("", String::as_str),
        &paths,
        query.symbol_id.as_deref(),
        query.signature.as_deref(),
        &mut analysis,
    );
    analysis.targets.push(root);
    let path = query.to.is_some() || query.to_id.is_some();
    if path {
        let files = query
            .to_file
            .iter()
            .map(|s| norm_rel_path(s))
            .collect::<Vec<_>>();
        let target = select(
            graphs,
            query.to.as_deref().unwrap_or_default(),
            &files,
            query.to_id.as_deref(),
            query.to_signature.as_deref(),
            &mut analysis,
        );
        analysis.targets.push(target);
    }
    let mut walk = Walk {
        graphs,
        query,
        limit,
        more: false,
        scope: scope.iter().map(|s| s.trim_end_matches('/')).collect(),
        analysis,
        remaining: MAX_VISITS,
        result: CallTraversal::default(),
        overloads: HashMap::new(),
        outgoing: outgoing::Sources::default(),
        emitted: HashSet::new(),
    };
    if walk
        .analysis
        .targets
        .iter()
        .all(|t| t.status == SymbolStatus::Found)
    {
        let mut nodes = Vec::new();
        for index in 0..walk.analysis.targets.len() {
            let c = walk.analysis.targets[index].candidates[0].clone();
            nodes.push(walk.node(&c.file, &c.symbol, c.line, false));
        }
        if nodes.iter().any(|n| !allowed(&n.file, query, &walk.scope)) {
            walk.analysis.incomplete("target_out_of_scope");
        } else {
            walk.walk(&nodes[0], nodes.get(1));
            if path && walk.analysis.scan_complete && walk.result.path_found.is_none() {
                walk.result.path_found = Some(false);
            }
        }
    }
    Scan {
        analysis: walk.analysis,
        result: walk.result,
        visited: if track_files {
            walk.overloads.into_keys().collect()
        } else {
            Arc::default()
        },
        more: walk.more,
    }
}

pub(crate) fn note_parse_issue(response: &mut ImpactResponse, issue: &str) {
    response
        .analysis
        .as_mut()
        .expect("call analysis")
        .incomplete("semantic_parse");
    response.warnings.push(issue.to_owned());
    if let Some(walk) = &mut response.traversal
        && walk.path_found == Some(false)
    {
        walk.path_found = None;
    }
}

fn analyze_indexed_calls(
    graphs: &[Graph],
    request: &ImpactRequest,
    root: Option<&std::path::Path>,
    freshness: Option<&crate::IndexFreshness>,
) -> Result<ImpactResponse> {
    request.validate_calls()?;
    let query = request.calls.as_ref().expect("call query");
    let started = Instant::now();
    let track_files = freshness.is_some_and(|f| !f.stale.is_empty());
    let mut walk = if query.to.is_some() || query.to_id.is_some() {
        scan(graphs, request, query.limit, track_files)
    } else {
        pages::query(graphs, request, root, track_files)?
    };
    for step in &walk.result.edges {
        if step.edge.kind == EdgeKind::Calls {
            count(&mut walk.analysis, &step.edge);
        } else {
            walk.analysis.contract_links += 1;
        }
    }
    let mut response = ImpactResponse {
        analysis: Some(walk.analysis),
        traversal: Some(walk.result),
        duration_ms: started.elapsed().as_millis() as u64,
        ..Default::default()
    };
    for issue in graphs.iter().filter_map(|g| g.parse_issue.as_deref()) {
        note_parse_issue(&mut response, issue);
    }
    if let Some(freshness) = freshness {
        freshness.annotate_with_visits(request, &mut response, walk.visited.iter());
    }
    Ok(response)
}

/// File access is restricted to explicit contract and source requests. Redact
/// the complete file before selecting lines so multiline secrets stay hidden.
pub fn query_calls(
    root: &std::path::Path,
    mut graphs: Vec<Graph>,
    request: &ImpactRequest,
    freshness: &crate::IndexFreshness,
    redact: fn(&str) -> (String, usize),
) -> Result<ImpactResponse> {
    request.validate_calls()?;
    let Some(query) = request.calls.as_ref() else {
        anyhow::bail!("missing call query");
    };
    if query.include_contracts {
        let snapshot = crate::contracts::index_contracts(root)?;
        let csr = olem_proto::CsrSemanticGraph::from_snapshots([&snapshot]);
        graphs.push(Arc::new(SegmentedSemanticGraph::from_legacy_csr(&csr)));
    }
    let mut response = analyze_indexed_calls(&graphs, request, Some(root), Some(freshness))?;
    if query
        .include_source
        .unwrap_or(query.format == olem_proto::CallFormat::Detailed)
    {
        let root = root.canonicalize()?;
        let walk = response.traversal.as_mut().unwrap();
        let mut files = BTreeMap::<String, Vec<&mut CallStep>>::new();
        for step in walk.edges.iter_mut().chain(&mut walk.references) {
            files
                .entry(step.edge.from_file.clone())
                .or_default()
                .push(step);
        }
        for (file, steps) in files {
            let path = match root.join(&file).canonicalize() {
                Ok(path) => path,
                Err(err) => {
                    if err.kind() != std::io::ErrorKind::NotFound {
                        olem_proto::log_daemon_event(
                            "warn",
                            "calls_source_unavailable",
                            &format!("file={file}: {err}"),
                        );
                    }
                    response
                        .analysis
                        .as_mut()
                        .unwrap()
                        .incomplete("source_unavailable");
                    continue;
                }
            };
            if !path.starts_with(&root) || crate::search::is_sensitive_path(&path) {
                response
                    .analysis
                    .as_mut()
                    .unwrap()
                    .incomplete("source_unavailable");
                continue;
            }
            let text = match crate::search::try_load_search_text(&path) {
                Ok(text) => text,
                Err(err) => {
                    olem_proto::log_daemon_event(
                        "warn",
                        "calls_source_unavailable",
                        &format!("file={file}: {err}"),
                    );
                    None
                }
            };
            let Some(text) = text else {
                response
                    .analysis
                    .as_mut()
                    .unwrap()
                    .incomplete("source_unavailable");
                continue;
            };
            let (safe, _) = redact(&text);
            let mut lines = safe.lines().enumerate().peekable();
            let mut steps = steps;
            steps.sort_unstable_by_key(|step| step.edge.from_line);
            for step in steps {
                let line = step.edge.from_line;
                while lines.peek().is_some_and(|(i, _)| i + 1 < line) {
                    lines.next();
                }
                if let Some((i, text)) = lines.peek()
                    && i + 1 == line
                {
                    step.source_line = Some(text.trim().chars().take(360).collect());
                } else {
                    response
                        .analysis
                        .as_mut()
                        .unwrap()
                        .incomplete("source_unavailable");
                }
            }
        }
    }
    Ok(response)
}
