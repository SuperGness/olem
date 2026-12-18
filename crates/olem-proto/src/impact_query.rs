//! Shared matching rules for full graphs and persisted impact candidates.
use crate::{CsrSemanticGraph, EdgeKind, norm_rel_path};
use std::collections::{BTreeSet, HashMap, HashSet};

#[inline]
pub fn path_in_scope(paths: &HashSet<&str>, file: &str) -> bool {
    paths.contains(file)
        || file
            .match_indices('/')
            .any(|(i, _)| paths.contains(&file[..i]))
}

/// Preserve the first requested path for slicing and deduplicate normalized targets.
pub fn normalized_targets(paths: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    paths
        .iter()
        .map(|p| norm_rel_path(p))
        .filter(|p| !p.is_empty() && seen.insert(p.trim_end_matches('/').to_owned()))
        .collect()
}

fn reversed_parts(symbol: &str) -> impl Iterator<Item = &str> {
    symbol
        .trim()
        .rsplit('.')
        .flat_map(|s| s.rsplit("::"))
        .filter(|s| !s.is_empty())
}

/// A reverse trie borrows the query names. Looking up a method visits only its
/// own qualifiers, even if thousands of unrelated types implement that method.
#[derive(Default)]
pub struct SymbolQueries<'a> {
    by_tail: HashMap<&'a str, usize>,
    qualifiers: HashMap<(usize, &'a str), usize>,
    terminal: Vec<bool>,
}

impl<'a> SymbolQueries<'a> {
    pub fn is_empty(&self) -> bool {
        self.by_tail.is_empty()
    }

    pub fn insert(&mut self, symbol: &'a str) {
        let mut parts = reversed_parts(symbol);
        let tail = parts.next().unwrap_or(symbol.trim());
        let mut new_node = || {
            self.terminal.push(false);
            self.terminal.len() - 1
        };
        let mut node = *self.by_tail.entry(tail).or_insert_with(&mut new_node);
        for part in parts {
            node = *self
                .qualifiers
                .entry((node, part))
                .or_insert_with(&mut new_node);
        }
        self.terminal[node] = true;
    }

    pub fn insert_trait_target(&mut self, symbol: &'a str) {
        if let Some((prefix, _)) = symbol.rsplit_once("::") {
            let tail = prefix.rsplit("::").next().unwrap_or(prefix).trim();
            if !tail.is_empty() {
                self.insert(tail);
            }
            self.insert(prefix);
        }
        self.insert(symbol);
    }

    // CSR indexes names ending in a separator under the empty tail.
    pub fn tails(&self) -> impl Iterator<Item = &str> {
        let extra = (!self.by_tail.is_empty() && !self.by_tail.contains_key("")).then_some("");
        self.by_tail.keys().copied().chain(extra)
    }

    pub fn matches(&self, symbol: &str) -> bool {
        let mut parts = reversed_parts(symbol);
        let tail = parts.next().unwrap_or(symbol.trim());
        let Some(&root) = self.by_tail.get(tail) else {
            return false;
        };
        let mut node = root;
        for part in parts {
            if self.terminal[node] {
                return true;
            }
            let Some(&child) = self.qualifiers.get(&(node, part)) else {
                return false;
            };
            node = child;
        }
        // A shorter edge may omit the module, but never the type. A::run
        // matches crate::A::run in either direction. A bare run is ambiguous.
        node != root || (!tail.is_empty() && self.terminal[root])
    }
}

pub fn matching_trait_edges(csr: &CsrSemanticGraph, queries: &SymbolQueries<'_>) -> Vec<u32> {
    if queries.by_tail.is_empty() {
        return Vec::new();
    }

    let mut matched = Vec::new();
    for tail in queries.tails() {
        for &eid in csr.rev_tail_edges_by_name(tail) {
            let edge = &csr.edges[eid as usize];
            if edge.kind() == EdgeKind::ImplementsTrait
                && queries.matches(csr.arena.sym_str(edge.to_sym))
            {
                matched.push(eid);
            }
        }
    }
    matched.sort_unstable();
    matched.dedup();
    matched
}

pub struct FirstHop<'a> {
    pub files: BTreeSet<&'a str>,
    pub symbols: BTreeSet<&'a str>,
    pub edges: Vec<u32>,
}

/// Resolve the same first hop for local analysis and cross-language expansion.
/// Keep the request immutable. A shorter matching name is evidence for one
/// edge, not permission to search for that name in other namespaces.
pub fn first_hop<'a>(
    csr: &'a CsrSemanticGraph,
    paths: &'a [String],
    queries: &SymbolQueries<'_>,
) -> FirstHop<'a> {
    let scope: HashSet<_> = paths.iter().map(|p| p.trim_end_matches('/')).collect();
    let in_scope = |file: &str| paths.is_empty() || path_in_scope(&scope, file);
    let mut files: BTreeSet<_> = paths.iter().map(String::as_str).collect();
    let mut symbols = BTreeSet::new();
    let mut edges = Vec::new();
    let paths_only = queries.is_empty() && !paths.is_empty();
    let mut exports = SymbolQueries::default();
    for exp in &csr.exports {
        let file = csr.arena.file_str(exp.file);
        let symbol = csr.arena.sym_str(exp.sym);
        if in_scope(file) && (paths_only || queries.matches(symbol)) {
            files.insert(file);
            symbols.insert(symbol);
            if paths_only {
                exports.insert(symbol);
            }
        }
    }

    if paths_only {
        files.extend(csr.arena.files_in_scope(&scope));
        // Explicit files first, followed by directory descendants in path order.
        for file in paths
            .iter()
            .map(|p| p.trim_end_matches('/'))
            .chain(files.iter().copied().filter(|f| !scope.contains(f)))
        {
            edges.extend_from_slice(csr.rev_file_edges_by_name(file));
        }
    }
    let by_name = if paths_only { &exports } else { queries };
    let start = edges.len();
    for tail in by_name.tails() {
        for &id in csr.rev_tail_edges_by_name(tail) {
            let edge = csr.edges[id as usize];
            let file = csr.arena.file_str(edge.to_file);
            let symbol = csr.arena.sym_str(edge.to_sym);
            // File lookups already covered resolved edges in a path-only query.
            if !file.is_empty() && (paths_only || !in_scope(file)) {
                continue;
            }
            if by_name.matches(symbol) {
                edges.push(id);
                if !file.is_empty() {
                    files.insert(file);
                }
                if in_scope(file) {
                    symbols.insert(symbol);
                }
            }
        }
    }
    edges[start..].sort_unstable();
    FirstHop {
        files,
        symbols,
        edges,
    }
}

pub fn first_hop_callers(
    csr: &CsrSemanticGraph,
    symbols: &[String],
    paths: &[String],
) -> Vec<(String, String)> {
    let mut queries = SymbolQueries::default();
    for symbol in symbols.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
        queries.insert(symbol);
    }
    let mut callers = BTreeSet::new();
    for id in first_hop(csr, &normalized_targets(paths), &queries).edges {
        let edge = csr.edges[id as usize];
        callers.insert((
            csr.arena.file_str(edge.from_file),
            csr.arena.sym_str(edge.from_sym),
        ));
    }
    callers
        .into_iter()
        .map(|(f, s)| (f.to_owned(), s.to_owned()))
        .collect()
}

/// Use the smaller reverse index per caller file. Both branches must enforce
/// the same file and symbol predicates, even for unresolved targets.
pub fn second_hop_edges<'a>(
    csr: &CsrSemanticGraph,
    callers: impl Iterator<Item = (&'a str, &'a str)>,
) -> Vec<u32> {
    let mut by_file = HashMap::<_, SymbolQueries>::new();
    for (file, symbol) in callers {
        by_file.entry(file).or_default().insert(symbol);
    }
    let mut result = Vec::new();
    for (file, queries) in by_file {
        let incoming = csr.rev_file_edges_by_name(file);
        if incoming.is_empty() {
            continue;
        }
        let mut collect = |ids: &[u32]| {
            for &id in ids {
                let edge = csr.edges[id as usize];
                if csr.arena.file_str(edge.to_file) != file
                    || matches!(edge.kind(), EdgeKind::Imports | EdgeKind::ReExports)
                    || (edge.from_file == edge.to_file && edge.from_sym == edge.to_sym)
                    || !queries.matches(csr.arena.sym_str(edge.to_sym))
                {
                    continue;
                }
                result.push(id);
            }
        };
        let count: usize = queries
            .tails()
            .map(|t| csr.rev_tail_edges_by_name(t).len())
            .sum();
        if incoming.len() <= count {
            collect(incoming);
        } else {
            for tail in queries.tails() {
                collect(csr.rev_tail_edges_by_name(tail));
            }
        }
    }
    result.sort_unstable();
    result.dedup();
    result
}
