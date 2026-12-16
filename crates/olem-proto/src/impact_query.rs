//! Shared matching rules for full graphs and persisted impact candidates.
use crate::{CsrSemanticGraph, EdgeKind, norm_rel_path, symbol_tail_name};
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

fn split_sym_segments(s: &str) -> Vec<&str> {
    s.trim()
        .split('.')
        .flat_map(|part| part.split("::"))
        .filter(|seg| !seg.is_empty())
        .collect()
}

fn symbol_matches(edge_sym: &str, query: &str) -> bool {
    let e = edge_sym.trim();
    let q = query.trim();
    if e.is_empty() || q.is_empty() {
        return false;
    }
    if e == q {
        return true;
    }
    let e_tail = symbol_tail_name(e);
    let q_tail = symbol_tail_name(q);
    if !e_tail.is_empty() && !q_tail.is_empty() && e_tail != q_tail {
        return false;
    }
    if !q.contains("::") && !q.contains('.') && !e_tail.is_empty() {
        return e_tail == q;
    }

    let e_segs = split_sym_segments(e);
    let q_segs = split_sym_segments(q);
    if e_segs.is_empty() || q_segs.is_empty() {
        return false;
    }
    if e_segs == q_segs {
        return true;
    }
    if q_segs.len() == 1 {
        // Unqualified query matches exact bare symbol or trailing method/member name
        return e_segs.last() == Some(&q_segs[0]);
    }
    // Qualified query (e.g. `A::run` or `crate::a::A::run`):
    // NEVER strip the qualifier to compare bare tails (so `A::run` never matches `B::run`!).
    if e_segs.ends_with(&q_segs) {
        return true;
    }
    // Allow fully-qualified query (`crate::a::A::run`) to match type-qualified edge (`A::run`),
    // only when the edge itself carries a qualifier (`e_segs.len() >= 2`).
    e_segs.len() >= 2 && q_segs.ends_with(&e_segs)
}

fn symbol_match_key(symbol: &str) -> &str {
    let tail = symbol_tail_name(symbol);
    if tail.is_empty() {
        split_sym_segments(symbol).last().copied().unwrap_or("")
    } else {
        tail
    }
}

#[derive(Default)]
pub struct SymbolQueries<'a> {
    by_tail: HashMap<&'a str, HashSet<&'a str>>,
}

impl<'a> SymbolQueries<'a> {
    pub fn is_empty(&self) -> bool {
        self.by_tail.is_empty()
    }

    pub fn insert(&mut self, symbol: &'a str) {
        self.by_tail
            .entry(symbol_match_key(symbol))
            .or_default()
            .insert(symbol);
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
        !symbol.trim().is_empty()
            && self
                .by_tail
                .get(symbol_match_key(symbol))
                .is_some_and(|queries| {
                    queries.contains(symbol)
                        || queries.iter().any(|query| symbol_matches(symbol, query))
                })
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

/// Discover 1-hop caller `(file, symbol)` pairs matching the exact scope and
/// symbol rules of `olem-graph`'s impact analysis using O(1) CSR reverse indices.
pub fn first_hop_callers(
    csr: &CsrSemanticGraph,
    symbols: &[String],
    paths: &[String],
) -> Vec<(String, String)> {
    let target_paths = normalized_targets(paths);
    let target_path_set: HashSet<&str> = target_paths
        .iter()
        .map(|p| p.trim_end_matches('/'))
        .collect();
    let in_scope = |file: &str| target_paths.is_empty() || path_in_scope(&target_path_set, file);
    let target_symbols: Vec<&str> = symbols
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if target_paths.is_empty() && target_symbols.is_empty() {
        return Vec::new();
    }
    let mut target_symbol_queries = SymbolQueries::default();
    for &symbol in &target_symbols {
        target_symbol_queries.insert(symbol);
    }

    let mut seed_files: HashSet<&str> = target_paths.iter().map(String::as_str).collect();
    if target_symbols.is_empty() && !target_paths.is_empty() {
        seed_files.extend(csr.arena.files_in_scope(&target_path_set));
    }

    let mut by_file: HashMap<&str, SymbolQueries<'_>> = HashMap::new();
    let mut scoped_all = SymbolQueries::default();

    for ex in &csr.exports {
        let exp_file = csr.arena.file_str(ex.file);
        let exp_sym = csr.arena.sym_str(ex.sym);
        if in_scope(exp_file)
            && ((!target_paths.is_empty() && target_symbols.is_empty())
                || target_symbol_queries.matches(exp_sym))
        {
            seed_files.insert(exp_file);
            by_file.entry(exp_file).or_default().insert(exp_sym);
            scoped_all.insert(exp_sym);
        }
    }

    for tail in target_symbol_queries.tails() {
        for &eid in csr.rev_tail_edges_by_name(tail) {
            let edge = csr.edges[eid as usize];
            let sym = csr.arena.sym_str(edge.to_sym);
            let file = csr.arena.file_str(edge.to_file);
            if target_symbol_queries.matches(sym) && in_scope(file) && !file.is_empty() {
                seed_files.insert(file);
                by_file.entry(file).or_default().insert(sym);
                scoped_all.insert(sym);
            }
        }
    }

    let mut edge_ids = HashSet::new();
    if target_symbols.is_empty() {
        for &tp in &seed_files {
            edge_ids.extend(csr.rev_file_edges_by_name(tp).iter().copied());
        }
    }
    for tail in target_symbol_queries.tails().chain(scoped_all.tails()) {
        edge_ids.extend(csr.rev_tail_edges_by_name(tail).iter().copied());
    }

    let mut callers = BTreeSet::new();
    for eid in edge_ids {
        let ce = csr.edges[eid as usize];
        let to_f = csr.arena.file_str(ce.to_file);
        let to_sym = csr.arena.sym_str(ce.to_sym);
        let hits_path = target_symbols.is_empty() && seed_files.contains(to_f);
        let hits_sym = (to_f.is_empty() && scoped_all.matches(to_sym))
            || by_file.get(to_f).is_some_and(|q| q.matches(to_sym))
            || ((to_f.is_empty() || in_scope(to_f)) && target_symbol_queries.matches(to_sym));
        if hits_path || hits_sym {
            callers.insert((
                csr.arena.file_str(ce.from_file).to_owned(),
                csr.arena.sym_str(ce.from_sym).to_owned(),
            ));
        }
    }
    callers.into_iter().collect()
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
