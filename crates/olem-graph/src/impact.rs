use anyhow::Result;
use olem_proto::{
    CoChangeMatch, CsrSemanticGraph, DecodedFile, EdgeKind, EdgeSource, ExportedSymbolSig,
    GrammarId, ImpactResponse, SemanticEdge, SemanticIndexSnapshot, SuggestedCheck,
    symbol_tail_name,
};
use rayon::prelude::*;
use std::borrow::{Borrow, Cow};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use crate::cochange::compute_cochanges;
use crate::search::{collect_walk_files_cached, load_cached_search_text};
use crate::semantic_rust::diff_exported_signatures_refs;
use crate::slice::backward_slice;

pub struct ImpactInput<'a> {
    pub worktree_root: &'a Path,
    pub snapshots: &'a [SemanticIndexSnapshot],
    pub prev_exports: &'a [ExportedSymbolSig],
    pub symbols: &'a [String],
    pub paths: &'a [String],
    pub line: Option<usize>,
    pub var: Option<&'a str>,
}

fn norm_path(p: &str) -> String {
    p.replace('\\', "/").trim_start_matches("./").to_string()
}

fn norm_path_cow(p: &str) -> Cow<'_, str> {
    if !p.contains('\\') && !p.starts_with("./") {
        Cow::Borrowed(p)
    } else {
        Cow::Owned(norm_path(p))
    }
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
struct SymbolQueries<'a> {
    by_tail: HashMap<&'a str, HashSet<&'a str>>,
}

impl<'a> SymbolQueries<'a> {
    fn insert(&mut self, symbol: &'a str) {
        self.by_tail
            .entry(symbol_match_key(symbol))
            .or_default()
            .insert(symbol);
    }

    fn matches(&self, symbol: &str) -> bool {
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

fn matching_trait_edges(csr: &CsrSemanticGraph, queries: &SymbolQueries<'_>) -> Vec<u32> {
    if queries.by_tail.is_empty() {
        return Vec::new();
    }

    let mut matched = Vec::new();
    // A symbol ending in a separator indexes under an empty tail, but matching uses
    // its last nonempty segment.
    let empty_tail = (!queries.by_tail.contains_key("")).then_some("");
    for tail in queries.by_tail.keys().copied().chain(empty_tail) {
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
    matched
}

#[derive(Default)]
struct ScopedSymbolQueries<'a> {
    by_file: HashMap<&'a str, SymbolQueries<'a>>,
    unscoped: SymbolQueries<'a>,
    scoped_all: SymbolQueries<'a>,
}

impl<'a> ScopedSymbolQueries<'a> {
    fn insert(&mut self, file: Option<&'a str>, symbol: &'a str) {
        if let Some(file) = file {
            self.scoped_all.insert(symbol);
            self.by_file.entry(file).or_default().insert(symbol);
        } else {
            self.unscoped.insert(symbol);
        }
    }

    fn matches(&self, file: &str, symbol: &str, scope_paths: &[String]) -> bool {
        (file.is_empty() && self.scoped_all.matches(symbol))
            || self
                .by_file
                .get(file)
                .is_some_and(|queries| queries.matches(symbol))
            || (self.unscoped.matches(symbol)
                && (scope_paths.is_empty() || scope_paths.iter().any(|p| path_in_scope(p, file))))
    }
}

#[inline]
fn ends_with_ci(s: &str, suffix_lower: &str) -> bool {
    s.len() >= suffix_lower.len()
        && s.as_bytes()[s.len() - suffix_lower.len()..]
            .eq_ignore_ascii_case(suffix_lower.as_bytes())
}

#[inline]
fn starts_with_ci(s: &str, prefix_lower: &str) -> bool {
    s.len() >= prefix_lower.len()
        && s.as_bytes()[..prefix_lower.len()].eq_ignore_ascii_case(prefix_lower.as_bytes())
}

#[inline]
fn contains_ci(s: &str, needle_lower: &str) -> bool {
    let sb = s.as_bytes();
    let nb = needle_lower.as_bytes();
    if nb.is_empty() {
        return true;
    }
    if sb.len() < nb.len() {
        return false;
    }
    sb.windows(nb.len()).any(|w| w.eq_ignore_ascii_case(nb))
}

fn is_test_path(rel: &str) -> bool {
    let basename = rel.rsplit(['/', '\\']).next().unwrap_or(rel);
    let is_java_test = starts_with_ci(rel, "src/test/")
        || contains_ci(rel, "/src/test/")
        || basename.ends_with("Test.java")
        || basename.ends_with("Tests.java")
        || basename.ends_with("IT.java")
        || (basename.starts_with("Test") && basename.ends_with(".java"));
    let is_py_test = ends_with_ci(rel, "_test.py")
        || (starts_with_ci(basename, "test_") && ends_with_ci(basename, ".py"));
    let is_cpp_test = ends_with_ci(rel, "_test.c")
        || ends_with_ci(rel, "_test.cc")
        || ends_with_ci(rel, "_test.cpp")
        || ends_with_ci(rel, "_test.cxx")
        || ends_with_ci(rel, "_unittest.cc")
        || ends_with_ci(rel, "_unittest.cpp")
        || (starts_with_ci(basename, "test_")
            && (ends_with_ci(basename, ".c")
                || ends_with_ci(basename, ".cc")
                || ends_with_ci(basename, ".cpp")
                || ends_with_ci(basename, ".cxx")));
    starts_with_ci(rel, "tests/")
        || contains_ci(rel, "/tests/")
        || contains_ci(rel, "/__tests__/")
        || ends_with_ci(rel, "_test.rs")
        || ends_with_ci(rel, "_tests.rs")
        || ends_with_ci(rel, ".test.ts")
        || ends_with_ci(rel, ".test.tsx")
        || ends_with_ci(rel, ".spec.ts")
        || ends_with_ci(rel, ".spec.tsx")
        || ends_with_ci(rel, ".test.js")
        || ends_with_ci(rel, ".spec.js")
        || ends_with_ci(rel, "_test.go")
        || starts_with_ci(rel, "test_")
        || is_java_test
        || is_py_test
        || is_cpp_test
}

fn is_schema_or_migration_path(rel: &str) -> bool {
    ends_with_ci(rel, ".sql")
        || ends_with_ci(rel, ".prisma")
        || ends_with_ci(rel, ".proto")
        || ends_with_ci(rel, ".graphql")
        || contains_ci(rel, "migration")
        || contains_ci(rel, "schema")
}

fn has_rust_inline_tests(abs_path: &Path) -> bool {
    olem_proto::read_regular_file(abs_path)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .is_some_and(|text| {
            text.contains("#[test]")
                || text.contains("#[tokio::test]")
                || text.contains("#[cfg(test)]")
        })
}

fn discover_affected_tests(
    canon_root: &Path,
    touched_files: &BTreeSet<String>,
    touched_symbols: &BTreeSet<String>,
) -> Vec<String> {
    let mut found: BTreeSet<String> = BTreeSet::new();

    // 1. Any directly touched file that is itself a test file or contains Rust `#[test]`
    let mut rs_candidates: Vec<&String> = Vec::new();
    for rel in touched_files {
        if is_test_path(rel) {
            found.insert(rel.clone());
        } else if rel.ends_with(".rs") {
            rs_candidates.push(rel);
        }
    }
    if rs_candidates.len() >= 16 {
        let inline_hits: Vec<String> = rs_candidates
            .par_iter()
            .filter_map(|rel| {
                has_rust_inline_tests(&canon_root.join(rel))
                    .then(|| format!("{rel} (inline unit tests)"))
            })
            .collect();
        found.extend(inline_hits);
    } else {
        for rel in rs_candidates {
            if has_rust_inline_tests(&canon_root.join(rel)) {
                found.insert(format!("{rel} (inline unit tests)"));
            }
        }
    }

    // Build stems and search tokens for scanning test files
    let mut needles: Vec<String> = touched_symbols
        .iter()
        .filter(|s| s.len() >= 3)
        .map(|s| symbol_tail_name(s).to_string())
        .filter(|s| s.len() >= 3)
        .collect();
    for f in touched_files {
        if let Some(stem) = Path::new(f).file_stem().and_then(|s| s.to_str())
            && stem.len() >= 3
            && !matches!(stem, "lib" | "mod" | "main" | "index")
        {
            needles.push(stem.to_string());
        }
    }
    needles.sort();
    needles.dedup();

    if needles.is_empty() {
        return found.into_iter().collect();
    }

    let walked = collect_walk_files_cached(canon_root).unwrap_or_default();

    let trigram_cands: Option<Vec<(usize, u64)>> =
        if walked.len() >= crate::trigram::TRIGRAM_MIN_FILES && needles.len() <= 64 {
            let per_q: Vec<Vec<u32>> = needles
                .iter()
                .map(|n| {
                    let mut out = Vec::new();
                    crate::trigram::extract_literal_trigrams(n, true, &mut out);
                    out
                })
                .collect();
            if per_q.iter().all(|v| !v.is_empty()) {
                crate::trigram::query_candidate_files(canon_root, &walked, &per_q, None)
            } else {
                None
            }
        } else {
            None
        };

    let matched_tests: Vec<String> = if let Some(cands) = trigram_cands {
        cands
            .par_iter()
            .filter_map(|&(fi, _)| {
                let entry = &walked[fi];
                let rel_s = norm_path_cow(&entry.rel_path);
                if !is_test_path(rel_s.as_ref()) {
                    return None;
                }
                let text = load_cached_search_text(&entry.abs_path)?;
                needles
                    .iter()
                    .any(|n| text.contains(n.as_str()))
                    .then(|| rel_s.into_owned())
            })
            .collect()
    } else {
        walked
            .par_iter()
            .filter_map(|entry| {
                let rel_s = norm_path_cow(&entry.rel_path);
                if !is_test_path(rel_s.as_ref()) {
                    return None;
                }
                let text = load_cached_search_text(&entry.abs_path)?;
                needles
                    .iter()
                    .any(|n| text.contains(n.as_str()))
                    .then(|| rel_s.into_owned())
            })
            .collect()
    };
    found.extend(matched_tests);

    found.into_iter().collect()
}

/// Combines 1-hop & 2-hop static callers (partitioning exact vs inferred), dynamic dispatch
/// candidates (trait/interface impls), Git historical co-change coupling, exported signature diffs,
/// optional intra-procedural backward slice, affected tests, and structured `suggested_checks`.
pub fn analyze_impact(input: ImpactInput<'_>) -> Result<ImpactResponse> {
    analyze_impact_inner(
        input.worktree_root,
        input.snapshots,
        input.prev_exports,
        input.symbols,
        input.paths,
        input.line,
        input.var,
    )
}

/// Zero-copy shared-snapshot variant of `analyze_impact` for daemon in-memory semantic caches.
pub fn analyze_impact_shared(
    worktree_root: &Path,
    snapshots: &[Arc<SemanticIndexSnapshot>],
    prev_exports: &[ExportedSymbolSig],
    symbols: &[String],
    paths: &[String],
    line: Option<usize>,
    var: Option<&str>,
) -> Result<ImpactResponse> {
    analyze_impact_inner(
        worktree_root,
        snapshots,
        prev_exports,
        symbols,
        paths,
        line,
        var,
    )
}

#[inline]
fn path_in_scope(tp: &str, file: &str) -> bool {
    if file == tp {
        return true;
    }
    let base = tp.trim_end_matches('/');
    if base.is_empty() {
        return file.starts_with('/');
    }
    file.strip_prefix(base)
        .is_some_and(|rest| rest.starts_with('/'))
}

struct BitSet(Vec<u64>);

impl BitSet {
    fn new(bits: usize) -> Self {
        Self(vec![0u64; bits.div_ceil(64)])
    }

    #[inline]
    fn insert(&mut self, idx: usize) -> bool {
        let word = idx >> 6;
        let mask = 1u64 << (idx & 63);
        let prev = self.0[word] & mask;
        self.0[word] |= mask;
        prev == 0
    }
}

fn analyze_impact_inner<S: Borrow<SemanticIndexSnapshot>>(
    worktree_root: &Path,
    snapshots: &[S],
    prev_exports: &[ExportedSymbolSig],
    symbols: &[String],
    paths: &[String],
    line: Option<usize>,
    var: Option<&str>,
) -> Result<ImpactResponse> {
    let t0 = Instant::now();
    let canon_root = fs::canonicalize(worktree_root).unwrap_or_else(|_| worktree_root.to_path_buf());
    let mut target_paths: Vec<String> = Vec::new();
    let mut seen_target_paths: HashSet<String> = HashSet::new();
    for p in paths {
        let norm = norm_path(p);
        if !norm.is_empty() && seen_target_paths.insert(norm.clone()) {
            target_paths.push(norm);
        }
    }
    let mut target_symbols: Vec<String> = Vec::new();
    let mut seen_target_symbols: HashSet<String> = HashSet::new();
    for s in symbols {
        let trimmed = s.trim();
        if !trimmed.is_empty() && seen_target_symbols.insert(trimmed.to_string()) {
            target_symbols.push(trimmed.to_string());
        }
    }

    let target_path_set: HashSet<&str> = target_paths.iter().map(String::as_str).collect();
    let mut target_symbol_queries = SymbolQueries::default();
    for symbol in &target_symbols {
        target_symbol_queries.insert(symbol);
    }

    let csr = CsrSemanticGraph::from_snapshots(snapshots.iter().map(Borrow::borrow));
    let all_exports: Vec<&ExportedSymbolSig> = snapshots
        .iter()
        .flat_map(|s| s.borrow().exports.iter())
        .collect();

    struct ClassifiedEdges {
        exact: Vec<SemanticEdge>,
        inferred: Vec<SemanticEdge>,
        dynamic: Vec<SemanticEdge>,
        seen_csr: BitSet,
        seen_synth: HashSet<(String, String, usize, String, String, u8)>,
    }
    impl ClassifiedEdges {
        fn push_classified(&mut self, edge: SemanticEdge) {
            if edge.source == EdgeSource::DynamicCandidate {
                self.dynamic.push(edge);
            } else if edge.source.is_exact() {
                self.exact.push(edge);
            } else {
                self.inferred.push(edge);
            }
        }
        fn push_csr(
            &mut self,
            csr: &CsrSemanticGraph,
            edge_idx: usize,
            detail_override: Option<String>,
        ) {
            if !self.seen_csr.insert(edge_idx) {
                return;
            }
            let mut edge = csr.materialize_edge(edge_idx);
            if let Some(d) = detail_override {
                edge.detail = d;
            }
            self.push_classified(edge);
        }
        fn push_synthetic(&mut self, edge: SemanticEdge) {
            let key = (
                edge.from_file.clone(),
                edge.from_symbol.clone(),
                edge.from_line,
                edge.to_file.clone(),
                edge.to_symbol.clone(),
                edge.source as u8,
            );
            if !self.seen_synth.insert(key) {
                return;
            }
            self.push_classified(edge);
        }
    }

    let mut classified = ClassifiedEdges {
        exact: Vec::new(),
        inferred: Vec::new(),
        dynamic: Vec::new(),
        seen_csr: BitSet::new(csr.edges.len()),
        seen_synth: HashSet::new(),
    };

    // Resolve seed files and file-scoped seed symbols from request + exports so same-name exports
    // in unrelated files never cross-bleed. Explicit `target_paths` are NEVER stripped even if a
    // private/unreferenced symbol has 0 exports and 0 incoming edges in that path!
    let mut seed_files: BTreeSet<String> = target_paths.iter().cloned().collect();
    let mut seed_symbols: BTreeSet<String> = target_symbols.iter().cloned().collect();
    let mut scoped_seeds: BTreeSet<(Option<String>, String)> = if target_paths.is_empty() {
        target_symbols.iter().map(|s| (None, s.clone())).collect()
    } else {
        target_paths
            .iter()
            .flat_map(|tp| target_symbols.iter().map(move |s| (Some(tp.clone()), s.clone())))
            .collect()
    };

    for exp in &all_exports {
        let exp_file = norm_path_cow(&exp.file);
        let in_target_paths = target_path_set.contains(exp_file.as_ref());
        if in_target_paths && target_symbols.is_empty() {
            seed_symbols.insert(exp.symbol.clone());
            scoped_seeds.insert((Some(exp_file.as_ref().to_string()), exp.symbol.clone()));
        }
        if target_symbol_queries.matches(&exp.symbol)
            && (target_paths.is_empty()
                || target_paths
                    .iter()
                    .any(|tp| path_in_scope(tp, exp_file.as_ref())))
        {
            seed_files.insert(exp_file.as_ref().to_string());
            seed_symbols.insert(exp.symbol.clone());
            scoped_seeds.insert((Some(exp_file.into_owned()), exp.symbol.clone()));
        }
    }
    if !target_symbol_queries.by_tail.is_empty() {
        for tail in target_symbol_queries.by_tail.keys() {
            for &edge_id in csr.rev_tail_edges_by_name(tail) {
                let ce = csr.edges[edge_id as usize];
                let to_sym = csr.arena.sym_str(ce.to_sym);
                if target_symbol_queries.matches(to_sym) {
                    let to_f = csr.arena.file_str(ce.to_file);
                    if target_paths.is_empty()
                        || target_paths.iter().any(|tp| path_in_scope(tp, to_f))
                    {
                        let to_owned = if to_f.is_empty() {
                            None
                        } else {
                            seed_files.insert(to_f.to_string());
                            Some(to_f.to_string())
                        };
                        seed_symbols.insert(to_sym.to_string());
                        scoped_seeds.insert((to_owned, to_sym.to_string()));
                    }
                }
            }
        }
    }

    let mut seed_queries = ScopedSymbolQueries::default();
    for (file, symbol) in &scoped_seeds {
        seed_queries.insert(file.as_deref(), symbol);
    }

    // 1-hop static callers & trait/interface implementors via O(1) CSR slices
    let mut hop1_symbols: BTreeSet<(String, String)> = BTreeSet::new();
    let mut hop1_files: BTreeSet<String> = BTreeSet::new();
    let mut trait_queries = SymbolQueries::default();

    let mut hop1_seen = BitSet::new(csr.edges.len());
    let mut hop1_candidates: Vec<u32> = Vec::new();
    if target_symbols.is_empty() {
        for tp in &target_paths {
            for &eid in csr.rev_file_edges_by_name(tp) {
                if hop1_seen.insert(eid as usize) {
                    hop1_candidates.push(eid);
                }
            }
        }
    }
    let tail_candidates_start = hop1_candidates.len();
    for tail in seed_queries
        .scoped_all
        .by_tail
        .keys()
        .chain(seed_queries.unscoped.by_tail.keys())
    {
        for &eid in csr.rev_tail_edges_by_name(tail) {
            if hop1_seen.insert(eid as usize) {
                hop1_candidates.push(eid);
            }
        }
    }
    hop1_candidates[tail_candidates_start..].sort_unstable();

    for eid in hop1_candidates {
        let idx = eid as usize;
        let ce = csr.edges[idx];
        let to_f = csr.arena.file_str(ce.to_file);
        let to_sym = csr.arena.sym_str(ce.to_sym);
        let hits_path = target_symbols.is_empty() && target_path_set.contains(to_f);
        let hits_sym = seed_queries.matches(to_f, to_sym, &target_paths);
        if !hits_path && !hits_sym {
            continue;
        }

        let from_f = csr.arena.file_str(ce.from_file);
        let from_sym = csr.arena.sym_str(ce.from_sym);
        if ce.kind() == EdgeKind::ImplementsTrait {
            trait_queries.insert(to_sym);
            let mut dyn_edge = csr.materialize_edge(idx);
            dyn_edge.source = EdgeSource::DynamicCandidate;
            dyn_edge.detail = if dyn_edge.detail.is_empty() {
                format!("dynamic_impl:{from_sym}->{to_sym}")
            } else {
                format!("dynamic_impl|{}", dyn_edge.detail)
            };
            classified.push_synthetic(dyn_edge);
        }

        let detail = csr.arena.detail_str(ce.detail_id);
        let detail_override = detail.is_empty().then(|| "hop1".to_string());
        hop1_symbols.insert((from_f.to_string(), from_sym.to_string()));
        hop1_files.insert(from_f.to_string());
        classified.push_csr(&csr, idx, detail_override);
    }

    // Seed methods also contribute the trait/type prefix and its unqualified name.
    for s in &seed_symbols {
        if let Some((prefix, _)) = s.rsplit_once("::") {
            let trait_tail = prefix.rsplit("::").next().unwrap_or(prefix).trim();
            if !trait_tail.is_empty() {
                trait_queries.insert(trait_tail);
            }
            trait_queries.insert(prefix);
        }
        trait_queries.insert(s);
    }
    for eid in matching_trait_edges(&csr, &trait_queries) {
        let mut dyn_edge = csr.materialize_edge(eid as usize);
        dyn_edge.source = EdgeSource::DynamicCandidate;
        dyn_edge.detail = format!(
            "dynamic_dispatch_candidate:{} implements {}",
            dyn_edge.from_symbol, dyn_edge.to_symbol
        );
        hop1_files.insert(dyn_edge.from_file.clone());
        classified.push_synthetic(dyn_edge);
    }

    // 2-hop static callers via O(1) CSR slices
    if !hop1_symbols.is_empty() {
        let mut hop1_queries: HashMap<&str, SymbolQueries<'_>> = HashMap::new();
        for (file, symbol) in &hop1_symbols {
            hop1_queries.entry(file).or_default().insert(symbol);
        }
        let mut hop2_seen = BitSet::new(csr.edges.len());
        let mut hop2_candidates: Vec<u32> = Vec::new();
        for (&file, queries) in &hop1_queries {
            let file_idxs = csr.rev_file_edges_by_name(file);
            if file_idxs.is_empty() {
                continue;
            }
            let tail_total: usize = queries
                .by_tail
                .keys()
                .map(|tail| csr.rev_tail_edges_by_name(tail).len())
                .sum();
            if file_idxs.len() <= tail_total {
                for &eid in file_idxs {
                    if hop2_seen.insert(eid as usize) {
                        hop2_candidates.push(eid);
                    }
                }
            } else {
                for tail in queries.by_tail.keys() {
                    for &eid in csr.rev_tail_edges_by_name(tail) {
                        if hop2_seen.insert(eid as usize) {
                            hop2_candidates.push(eid);
                        }
                    }
                }
            }
        }
        hop2_candidates.sort_unstable();
        for eid in hop2_candidates {
            let idx = eid as usize;
            let ce = csr.edges[idx];
            if matches!(ce.kind(), EdgeKind::Imports | EdgeKind::ReExports) {
                continue;
            }
            let to_f = csr.arena.file_str(ce.to_file);
            let to_sym = csr.arena.sym_str(ce.to_sym);
            let hits_hop1 = hop1_queries
                .get(to_f)
                .is_some_and(|queries| queries.matches(to_sym));
            if !hits_hop1 {
                continue;
            }
            let from_f = csr.arena.file_str(ce.from_file);
            let from_sym = csr.arena.sym_str(ce.from_sym);
            if from_f == to_f && from_sym == to_sym {
                continue;
            }
            let raw_detail = csr.arena.detail_str(ce.detail_id);
            let detail_override = Some(if raw_detail.is_empty() {
                "hop2".to_string()
            } else {
                format!("hop2|{raw_detail}")
            });
            classified.push_csr(&csr, idx, detail_override);
        }
    }

    // Git historical co-change coupling on target + 1-hop files
    let cochange_targets: Vec<String> = seed_files
        .iter()
        .chain(hop1_files.iter())
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let co_changes: Vec<CoChangeMatch> =
        compute_cochanges(worktree_root, &cochange_targets).unwrap_or_default();

    for cc in &co_changes {
        classified.push_synthetic(SemanticEdge {
            from_file: cc.co_file.clone(),
            from_symbol: format!("co_change({})", cc.co_file),
            from_line: 1,
            to_file: cc.target_file.clone(),
            to_symbol: cc.target_file.clone(),
            to_line: 1,
            kind: EdgeKind::References,
            source: EdgeSource::GitCoChange,
            detail: format!(
                "support={}/{}, confidence={:.2}",
                cc.support, cc.total_target_commits, cc.confidence
            ),
        });
    }

    let exact_edges = classified.exact;
    let inferred_edges = classified.inferred;
    let dynamic_candidates = classified.dynamic;

    // Exported signature changes relative to previous cached snapshot
    let signature_changes = if prev_exports.is_empty() {
        Vec::new()
    } else {
        diff_exported_signatures_refs(prev_exports, &all_exports)
            .into_iter()
            .filter(|msg| {
                seed_files.is_empty()
                    || seed_files.iter().any(|f| msg.contains(f.as_str()))
                    || seed_symbols.iter().any(|s| msg.contains(s.as_str()))
            })
            .collect()
    };

    // Optional intra-procedural backward slice when `line` is supplied:
    // compute slice, total_lines, and raw-bytes BLAKE3 rev from a single disk read.
    let mut warnings: Vec<String> = Vec::new();
    let slice = if let Some(line_no) = line {
        let slice_path = target_paths
            .first()
            .cloned()
            .or_else(|| seed_files.iter().next().cloned());
        if let Some(rel_p) = slice_path {
            let cand = canon_root.join(&rel_p);
            if let Ok(canon) = fs::canonicalize(&cand)
                && canon.starts_with(&canon_root)
                && !crate::search::is_sensitive_path(&canon)
                && let Some(bytes) = match olem_proto::read_regular_file(&canon) {
                    Ok(bytes) => Some(bytes),
                    Err(err) => {
                        if err.kind() == std::io::ErrorKind::InvalidInput {
                            warnings.push(format!("{err}; no backward slice"));
                        }
                        None
                    }
                }
            {
                let rev = blake3::hash(&bytes).to_hex()[..6].to_string();
                let text = DecodedFile::decode_text(&bytes);
                let grammar = GrammarId::from_path(&canon);
                backward_slice(&rel_p, grammar, &text, line_no, var)
                    .ok()
                    .map(|mut sl| {
                        sl.rev = Some(rev);
                        if sl.total_lines.is_none() {
                            sl.total_lines = Some(text.lines().count());
                        }
                        sl
                    })
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    // Affected tests & structured suggested checks
    let mut all_touched_files: BTreeSet<String> = seed_files.clone();
    all_touched_files.extend(hop1_files.iter().cloned());
    for e in exact_edges.iter().chain(inferred_edges.iter()) {
        all_touched_files.insert(norm_path(&e.from_file));
    }

    let mut all_touched_symbols: BTreeSet<String> = seed_symbols.clone();
    for (_, sym) in &hop1_symbols {
        all_touched_symbols.insert(sym.clone());
    }

    let affected_tests =
        discover_affected_tests(&canon_root, &all_touched_files, &all_touched_symbols);

    let mut suggested_checks = build_offline_suggested_checks(
        worktree_root,
        &all_touched_files,
        &affected_tests,
        &co_changes,
    );
    suggested_checks = deduplicate_suggested_checks(suggested_checks);

    Ok(ImpactResponse {
        exact_edges,
        inferred_edges,
        dynamic_candidates,
        co_changes,
        signature_changes,
        slice,
        caller_slices: vec![],
        affected_tests,
        suggested_checks,
        historical_hints: vec![],
        verify_report: None,
        warnings,
        duration_ms: t0.elapsed().as_millis() as u64,
    })
}

const TS_EXTENSIONS: &[&str] = &[".ts", ".tsx", ".mts", ".cts"];
const JS_TS_EXTENSIONS: &[&str] = &[".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"];
const ESLINT_CONFIG_FILES: &[&str] = &[
    "eslint.config.js",
    "eslint.config.mjs",
    "eslint.config.cjs",
    "eslint.config.ts",
    "eslint.config.mts",
    "eslint.config.cts",
    ".eslintrc",
    ".eslintrc.js",
    ".eslintrc.cjs",
    ".eslintrc.json",
    ".eslintrc.yaml",
    ".eslintrc.yml",
];
const VITEST_CONFIG_FILES: &[&str] = &[
    "vitest.config.ts",
    "vitest.config.mts",
    "vitest.config.cts",
    "vitest.config.js",
    "vitest.config.mjs",
    "vitest.config.cjs",
];
const JEST_CONFIG_FILES: &[&str] = &[
    "jest.config.ts",
    "jest.config.js",
    "jest.config.mjs",
    "jest.config.cjs",
    "jest.config.json",
];

fn has_any_ext(path: &str, exts: &[&str]) -> bool {
    exts.iter().any(|ext| path.ends_with(ext))
}

fn is_dts_path(path: &str) -> bool {
    path.ends_with(".d.ts") || path.ends_with(".d.mts") || path.ends_with(".d.cts")
}

fn shell_quote_simple(arg: &str) -> String {
    if !arg.is_empty()
        && arg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/'))
    {
        arg.to_string()
    } else {
        format!("'{}'", arg.replace('\'', "'\\''"))
    }
}

fn prefix_workdir(rel_dir: &str, cmd: &str) -> String {
    if rel_dir.is_empty() || rel_dir == "." {
        cmd.to_string()
    } else {
        format!("cd {} && {cmd}", shell_quote_simple(rel_dir))
    }
}

fn ancestor_rel_dirs(rel_file: &str) -> Vec<String> {
    let norm = norm_path(rel_file);
    let mut out = Vec::new();
    let mut cur = Path::new(&norm).parent();
    while let Some(p) = cur {
        let s = p.to_string_lossy().replace('\\', "/");
        if s.is_empty() || s == "." {
            break;
        }
        out.push(s);
        cur = p.parent();
    }
    out.push(String::new());
    out
}

#[derive(Default)]
struct ProbeCache {
    is_file: HashMap<std::path::PathBuf, bool>,
    pkg_json: HashMap<String, Option<std::rc::Rc<serde_json::Value>>>,
    node_bins: HashMap<(String, String), Option<String>>,
}

impl ProbeCache {
    fn check_file(&mut self, path: std::path::PathBuf) -> bool {
        if let Some(&hit) = self.is_file.get(&path) {
            return hit;
        }
        let ok = path.is_file();
        self.is_file.insert(path, ok);
        ok
    }

    fn nearest_config(
        &mut self,
        worktree_root: &Path,
        rel_file: &str,
        candidates: &[&str],
    ) -> Option<(String, String)> {
        for dir in ancestor_rel_dirs(rel_file) {
            let base = if dir.is_empty() {
                worktree_root.to_path_buf()
            } else {
                worktree_root.join(&dir)
            };
            for cand in candidates {
                if self.check_file(base.join(cand)) {
                    let rel_cfg = if dir.is_empty() {
                        (*cand).to_string()
                    } else {
                        format!("{dir}/{cand}")
                    };
                    return Some((dir, rel_cfg));
                }
            }
        }
        None
    }

    fn local_node_bin(
        &mut self,
        worktree_root: &Path,
        proj_dir: &str,
        bin_name: &str,
    ) -> Option<String> {
        let key = (proj_dir.to_string(), bin_name.to_string());
        if let Some(hit) = self.node_bins.get(&key) {
            return hit.clone();
        }
        let mut dirs = Vec::new();
        if !proj_dir.is_empty() && proj_dir != "." {
            let mut cur = Some(Path::new(proj_dir));
            while let Some(p) = cur {
                let lossy = p.to_string_lossy();
                let s = if lossy.contains('\\') {
                    lossy.replace('\\', "/")
                } else {
                    lossy.into_owned()
                };
                if s.is_empty() || s == "." {
                    break;
                }
                dirs.push(s);
                cur = p.parent();
            }
        }
        dirs.push(String::new());

        let mut found_bin = None;
        for (up_hops, anc) in dirs.into_iter().enumerate() {
            let bin_dir = if anc.is_empty() {
                worktree_root.join("node_modules/.bin")
            } else {
                worktree_root.join(&anc).join("node_modules/.bin")
            };
            let has_bin = self.check_file(bin_dir.join(bin_name))
                || (cfg!(windows) && self.check_file(bin_dir.join(format!("{bin_name}.cmd"))));
            if has_bin {
                found_bin = Some(if up_hops == 0 {
                    format!("./node_modules/.bin/{bin_name}")
                } else {
                    let ups = std::iter::repeat_n("..", up_hops)
                        .collect::<Vec<_>>()
                        .join("/");
                    format!("{ups}/node_modules/.bin/{bin_name}")
                });
                break;
            }
        }
        self.node_bins.insert(key, found_bin.clone());
        found_bin
    }

    fn package_json(
        &mut self,
        worktree_root: &Path,
        proj_dir: &str,
    ) -> Option<std::rc::Rc<serde_json::Value>> {
        if let Some(cached) = self.pkg_json.get(proj_dir) {
            return cached.clone();
        }
        let path = if proj_dir.is_empty() {
            worktree_root.join("package.json")
        } else {
            worktree_root.join(proj_dir).join("package.json")
        };
        let parsed = self
            .check_file(path.clone())
            .then(|| fs::read_to_string(path).ok())
            .flatten()
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
            .map(std::rc::Rc::new);
        self.pkg_json.insert(proj_dir.to_string(), parsed.clone());
        parsed
    }
}

fn pkg_mentions_tool(pkg: &serde_json::Value, tool: &str) -> bool {
    let in_deps = ["dependencies", "devDependencies"]
        .iter()
        .any(|k| pkg.get(*k).and_then(|v| v.as_object()).is_some_and(|m| m.contains_key(tool)));
    let in_scripts = pkg
        .get("scripts")
        .and_then(|v| v.as_object())
        .is_some_and(|m| m.values().filter_map(|v| v.as_str()).any(|s| s.contains(tool)));
    in_deps || in_scripts
}

fn strip_proj_prefix(rel_path: &str, proj_dir: &str) -> String {
    if proj_dir.is_empty() || proj_dir == "." {
        rel_path.to_string()
    } else {
        rel_path
            .strip_prefix(&format!("{proj_dir}/"))
            .unwrap_or(rel_path)
            .to_string()
    }
}

fn build_offline_suggested_checks(
    worktree_root: &Path,
    all_touched_files: &BTreeSet<String>,
    affected_tests: &[String],
    co_changes: &[olem_proto::CoChangeMatch],
) -> Vec<SuggestedCheck> {
    let mut checks: Vec<SuggestedCheck> = Vec::new();
    let mut probe = ProbeCache::default();
    let fallback_root_probe = all_touched_files.is_empty();
    let root_has_cargo = probe.check_file(worktree_root.join("Cargo.toml"));

    // 1. Rust checks (root workspace or subdirectory Cargo manifests)
    let touched_rs: Vec<&String> = all_touched_files.iter().filter(|f| f.ends_with(".rs")).collect();
    if !touched_rs.is_empty() || (fallback_root_probe && root_has_cargo) {
        if root_has_cargo {
            checks.push(SuggestedCheck {
                kind: "typecheck".to_string(),
                target: "workspace".to_string(),
                command: Some("cargo check --tests".to_string()),
                reason: "verify Rust types, traits, and cross-crate signatures".to_string(),
            });
            checks.push(SuggestedCheck {
                kind: "lint".to_string(),
                target: "workspace".to_string(),
                command: Some("cargo clippy --tests".to_string()),
                reason: "check Rust lints on modified and caller modules".to_string(),
            });
        } else {
            let mut cargo_dirs: BTreeSet<(String, String)> = BTreeSet::new();
            let mut unconfigured_rs: Vec<String> = Vec::new();
            for f in &touched_rs {
                if let Some(found) = probe.nearest_config(worktree_root, f, &["Cargo.toml"]) {
                    cargo_dirs.insert(found);
                } else {
                    unconfigured_rs.push((*f).clone());
                }
            }
            for (cdir, cmanifest) in cargo_dirs {
                checks.push(SuggestedCheck {
                    kind: "typecheck".to_string(),
                    target: cmanifest.clone(),
                    command: Some(prefix_workdir(&cdir, "cargo check --tests")),
                    reason: "verify Rust types, traits, and signatures".to_string(),
                });
                checks.push(SuggestedCheck {
                    kind: "lint".to_string(),
                    target: cmanifest,
                    command: Some(prefix_workdir(&cdir, "cargo clippy --tests")),
                    reason: "check Rust lints on modified and caller modules".to_string(),
                });
            }
            for f in unconfigured_rs {
                checks.push(SuggestedCheck {
                    kind: "typecheck".to_string(),
                    target: f,
                    command: None,
                    reason: "not run: no Cargo.toml manifest found for impacted Rust file".to_string(),
                });
            }
        }
    }

    // 2. TypeScript typecheck (project-scoped tsconfig + offline local tsc only; never `npx tsc`)
    let touched_ts: Vec<&String> = all_touched_files
        .iter()
        .filter(|f| has_any_ext(f, TS_EXTENSIONS))
        .collect();
    let mut ts_projects: BTreeSet<(String, String)> = BTreeSet::new();
    let mut unconfigured_ts: Vec<String> = Vec::new();
    if !touched_ts.is_empty() {
        for f in &touched_ts {
            if let Some(found) = probe.nearest_config(
                worktree_root,
                f,
                &["tsconfig.json", "tsconfig.app.json", "tsconfig.build.json"],
            ) {
                ts_projects.insert(found);
            } else {
                unconfigured_ts.push((*f).clone());
            }
        }
    } else if fallback_root_probe && probe.check_file(worktree_root.join("tsconfig.json")) {
        ts_projects.insert((String::new(), "tsconfig.json".to_string()));
    }

    for (proj_dir, tsconfig_rel) in &ts_projects {
        let cfg_name = Path::new(tsconfig_rel)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("tsconfig.json");
        if let Some(tsc_bin) = probe.local_node_bin(worktree_root, proj_dir, "tsc") {
            let cmd = if cfg_name == "tsconfig.json" {
                prefix_workdir(proj_dir, &format!("{tsc_bin} --noEmit"))
            } else {
                prefix_workdir(
                    proj_dir,
                    &format!("{tsc_bin} --noEmit -p {}", shell_quote_simple(cfg_name)),
                )
            };
            checks.push(SuggestedCheck {
                kind: "typecheck".to_string(),
                target: tsconfig_rel.clone(),
                command: Some(cmd),
                reason: "verify TypeScript types offline with local tsc".to_string(),
            });
        } else {
            checks.push(SuggestedCheck {
                kind: "typecheck".to_string(),
                target: tsconfig_rel.clone(),
                command: None,
                reason: "not run: TypeScript config found, but local node_modules/.bin/tsc is not installed"
                    .to_string(),
            });
        }
    }
    if !unconfigured_ts.is_empty() {
        let all_dts = unconfigured_ts.iter().all(|f| is_dts_path(f));
        let reason = if all_dts {
            "not run: standalone TypeScript declaration file(s) without tsconfig.json"
        } else {
            "not run: no tsconfig.json found for impacted TypeScript file(s)"
        };
        for f in unconfigured_ts {
            checks.push(SuggestedCheck {
                kind: "typecheck".to_string(),
                target: f,
                command: None,
                reason: reason.to_string(),
            });
        }
    }

    // 3. ESLint checks (only when project explicitly configures ESLint; local binary only)
    let touched_jsts: Vec<&String> = all_touched_files
        .iter()
        .filter(|f| has_any_ext(f, JS_TS_EXTENSIONS))
        .collect();
    let mut eslint_projects: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    for f in &touched_jsts {
        if let Some(found) = probe.nearest_config(worktree_root, f, ESLINT_CONFIG_FILES) {
            eslint_projects.entry(found).or_default().insert((*f).clone());
        } else if let Some((pkg_dir, pkg_rel)) = probe.nearest_config(worktree_root, f, &["package.json"])
            && let Some(pkg) = probe.package_json(worktree_root, &pkg_dir)
            && (pkg.get("eslintConfig").is_some() || pkg_mentions_tool(&pkg, "eslint"))
        {
            eslint_projects.entry((pkg_dir, pkg_rel)).or_default().insert((*f).clone());
        }
    }
    for f in all_touched_files {
        let base = Path::new(f.as_str()).file_name().and_then(|s| s.to_str()).unwrap_or("");
        if ESLINT_CONFIG_FILES.contains(&base) {
            let dir = Path::new(f.as_str())
                .parent()
                .and_then(|p| p.to_str())
                .unwrap_or("")
                .to_string();
            eslint_projects.entry((dir, f.clone())).or_default();
        }
    }
    if eslint_projects.is_empty() && fallback_root_probe {
        for cand in ESLINT_CONFIG_FILES {
            if probe.check_file(worktree_root.join(cand)) {
                eslint_projects.entry((String::new(), (*cand).to_string())).or_default();
                break;
            }
        }
    }
    for ((eslint_dir, cfg_target), proj_files) in eslint_projects {
        if let Some(eslint_bin) = probe.local_node_bin(worktree_root, &eslint_dir, "eslint") {
            let config_changed = all_touched_files.contains(&cfg_target)
                || ESLINT_CONFIG_FILES.iter().any(|cfg| {
                    let rel = if eslint_dir.is_empty() {
                        (*cfg).to_string()
                    } else {
                        format!("{eslint_dir}/{cfg}")
                    };
                    all_touched_files.contains(&rel)
                });
            let pkg_requires_full = probe
                .package_json(worktree_root, &eslint_dir)
                .and_then(|pkg| {
                    pkg.get("scripts")?
                        .get("lint")?
                        .as_str()
                        .map(|s| s.contains("--ext") || s.contains("--project"))
                })
                .unwrap_or(false);
            let rel_files: Vec<String> = proj_files
                .iter()
                .filter(|f| {
                    let b = Path::new(f.as_str()).file_name().and_then(|s| s.to_str()).unwrap_or("");
                    !ESLINT_CONFIG_FILES.contains(&b)
                })
                .map(|f| shell_quote_simple(&strip_proj_prefix(f, &eslint_dir)))
                .collect();
            let (eslint_args, reason) = if fallback_root_probe
                || config_changed
                || pkg_requires_full
                || rel_files.is_empty()
                || rel_files.len() > 8
            {
                (".".to_string(), "run local ESLint offline on impacted project")
            } else {
                (rel_files.join(" "), "run local ESLint offline on impacted file(s)")
            };
            checks.push(SuggestedCheck {
                kind: "lint".to_string(),
                target: cfg_target,
                command: Some(prefix_workdir(&eslint_dir, &format!("{eslint_bin} {eslint_args}"))),
                reason: reason.to_string(),
            });
        } else {
            checks.push(SuggestedCheck {
                kind: "lint".to_string(),
                target: cfg_target,
                command: None,
                reason: "not run: ESLint is configured, but local node_modules/.bin/eslint is not installed"
                    .to_string(),
            });
        }
    }

    // 4. Go / Java / C++ build & static checks
    let touched_go = all_touched_files.iter().any(|f| f.ends_with(".go"));
    if (touched_go || fallback_root_probe) && worktree_root.join("go.mod").is_file() {
        checks.push(SuggestedCheck {
            kind: "lint".to_string(),
            target: "go.mod".to_string(),
            command: Some("go vet ./...".to_string()),
            reason: "verify Go package types, signatures, and static vet checks".to_string(),
        });
    }
    let has_maven = worktree_root.join("pom.xml").is_file();
    let has_gradle =
        worktree_root.join("build.gradle").is_file() || worktree_root.join("build.gradle.kts").is_file();
    let touched_java = all_touched_files.iter().any(|f| f.ends_with(".java"));
    let mvn_bin = if worktree_root.join("mvnw").is_file() { "./mvnw" } else { "mvn" };
    let gradle_bin = if worktree_root.join("gradlew").is_file() { "./gradlew" } else { "gradle" };
    if (touched_java || fallback_root_probe) && has_maven {
        checks.push(SuggestedCheck {
            kind: "typecheck".to_string(),
            target: "pom.xml".to_string(),
            command: Some(format!("{mvn_bin} -B -o test-compile")),
            reason: "compile Java main and test sources offline against modified classes".to_string(),
        });
    } else if (touched_java || fallback_root_probe) && has_gradle {
        checks.push(SuggestedCheck {
            kind: "typecheck".to_string(),
            target: "build.gradle".to_string(),
            command: Some(format!("{gradle_bin} --no-daemon --offline testClasses")),
            reason: "compile Java main and test classes offline via Gradle".to_string(),
        });
    }

    let has_cmake = probe.check_file(worktree_root.join("CMakeLists.txt"));
    let pytest_bin = if probe.check_file(worktree_root.join(".venv/bin/pytest")) {
        "./.venv/bin/pytest"
    } else if probe.check_file(worktree_root.join("venv/bin/pytest")) {
        "./venv/bin/pytest"
    } else if cfg!(windows) && probe.check_file(worktree_root.join(".venv/Scripts/pytest.exe")) {
        ".venv/Scripts/pytest.exe"
    } else {
        "pytest"
    };

    // 5. Affected tests (offline local runners only, deduplicated downstream)
    for test_target in affected_tests {
        let mut reason = "affected test referencing target or 1-hop callers".to_string();
        let cmd = if test_target.contains("(inline unit tests)") {
            let src_file = test_target.split(" (inline unit tests)").next().unwrap_or(test_target);
            if root_has_cargo {
                Some("cargo test --lib".to_string())
            } else if let Some((cdir, _)) = probe.nearest_config(worktree_root, src_file, &["Cargo.toml"]) {
                Some(prefix_workdir(&cdir, "cargo test --lib"))
            } else {
                reason = "not run: no Cargo.toml manifest found for affected inline unit tests".to_string();
                None
            }
        } else if test_target.ends_with(".rs") {
            let stem = Path::new(test_target).file_stem().and_then(|s| s.to_str());
            if let Some(stem) = stem {
                if root_has_cargo {
                    Some(format!("cargo test --test {stem}"))
                } else if let Some((cdir, _)) = probe.nearest_config(worktree_root, test_target, &["Cargo.toml"]) {
                    Some(prefix_workdir(&cdir, &format!("cargo test --test {stem}")))
                } else {
                    reason = "not run: no Cargo.toml manifest found for affected Rust test".to_string();
                    None
                }
            } else {
                None
            }
        } else if has_any_ext(test_target, JS_TS_EXTENSIONS) {
            let vitest_cfg = probe.nearest_config(worktree_root, test_target, VITEST_CONFIG_FILES);
            let jest_cfg = probe.nearest_config(worktree_root, test_target, JEST_CONFIG_FILES);
            let proj_dir = vitest_cfg
                .or_else(|| jest_cfg.clone())
                .or_else(|| probe.nearest_config(worktree_root, test_target, &["package.json", "tsconfig.json"]))
                .map(|(d, _)| d)
                .unwrap_or_default();
            let rel_test = strip_proj_prefix(test_target, &proj_dir);
            let pkg = probe.package_json(worktree_root, &proj_dir);
            let prefers_jest = jest_cfg.is_some()
                || pkg.as_ref().is_some_and(|p| pkg_mentions_tool(p, "jest") && !pkg_mentions_tool(p, "vitest"));
            if !prefers_jest && let Some(vitest_bin) = probe.local_node_bin(worktree_root, &proj_dir, "vitest") {
                Some(prefix_workdir(
                    &proj_dir,
                    &format!("{vitest_bin} run {}", shell_quote_simple(&rel_test)),
                ))
            } else if let Some(jest_bin) = probe.local_node_bin(worktree_root, &proj_dir, "jest") {
                Some(prefix_workdir(
                    &proj_dir,
                    &format!("{jest_bin} --runTestsByPath {}", shell_quote_simple(&rel_test)),
                ))
            } else if !has_any_ext(test_target, TS_EXTENSIONS)
                && pkg.as_ref().is_some_and(|p| pkg_mentions_tool(p, "node --test"))
            {
                Some(prefix_workdir(
                    &proj_dir,
                    &format!("node --test {}", shell_quote_simple(&rel_test)),
                ))
            } else {
                reason = "not run: affected JS/TS test found, but local test runner (e.g. node_modules/.bin/vitest) is not installed".to_string();
                None
            }
        } else if test_target.ends_with("_test.go") {
            let dir = Path::new(test_target)
                .parent()
                .and_then(|p| p.to_str())
                .unwrap_or("");
            if dir.is_empty() || dir == "." {
                Some("go test .".to_string())
            } else {
                Some(format!("go test {}", shell_quote_simple(&format!("./{dir}"))))
            }
        } else if test_target.ends_with(".java") {
            let stem = Path::new(test_target)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            if !stem.is_empty() && has_maven {
                Some(format!("{mvn_bin} -B -o test -Dtest={stem}"))
            } else if !stem.is_empty() && has_gradle {
                Some(format!("{gradle_bin} --no-daemon --offline test --tests '*{stem}'"))
            } else {
                None
            }
        } else if test_target.ends_with(".py") {
            Some(format!("{pytest_bin} -q {}", shell_quote_simple(test_target)))
        } else if has_cmake
            && (test_target.ends_with(".c")
                || test_target.ends_with(".cc")
                || test_target.ends_with(".cpp")
                || test_target.ends_with(".cxx"))
        {
            Some("ctest --test-dir build --output-on-failure".to_string())
        } else {
            None
        };
        checks.push(SuggestedCheck {
            kind: "test".to_string(),
            target: test_target.clone(),
            command: cmd,
            reason,
        });
    }

    for cc in co_changes {
        if is_schema_or_migration_path(&cc.co_file) {
            checks.push(SuggestedCheck {
                kind: "schema_sync".to_string(),
                target: cc.co_file.clone(),
                command: None,
                reason: format!(
                    "historical co-change with {} (support={}/{}, confidence={:.2})",
                    cc.target_file, cc.support, cc.total_target_commits, cc.confidence
                ),
            });
        }
    }
    checks
}

fn deduplicate_suggested_checks(checks: Vec<SuggestedCheck>) -> Vec<SuggestedCheck> {
    let mut out: Vec<SuggestedCheck> = Vec::with_capacity(checks.len());
    let mut target_sets: Vec<Vec<String>> = Vec::with_capacity(checks.len());
    let mut cmd_index: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut nocmd_index: std::collections::HashMap<(String, String), usize> =
        std::collections::HashMap::new();

    for check in checks {
        if let Some(ref cmd) = check.command
            && !cmd.trim().is_empty()
        {
            let key = cmd.trim().to_string();
            if let Some(&idx) = cmd_index.get(&key) {
                if !target_sets[idx].contains(&check.target) {
                    target_sets[idx].push(check.target);
                    out[idx].target = target_sets[idx].join(", ");
                }
            } else {
                let idx = out.len();
                cmd_index.insert(key, idx);
                target_sets.push(vec![check.target.clone()]);
                out.push(check);
            }
        } else {
            let key = (check.kind.clone(), check.reason.clone());
            if let Some(&idx) = nocmd_index.get(&key) {
                if !target_sets[idx].contains(&check.target) {
                    target_sets[idx].push(check.target);
                    out[idx].target = target_sets[idx].join(", ");
                }
            } else {
                let idx = out.len();
                nocmd_index.insert(key, idx);
                target_sets.push(vec![check.target.clone()]);
                out.push(check);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[cfg(unix)]
    #[test]
    fn line_slice_on_a_fifo_path_returns_a_warning_instead_of_blocking() {
        let dir = tempdir().unwrap();
        let root = dir.path().to_path_buf();
        assert!(std::process::Command::new("mkfifo").arg(root.join("pipe.fifo")).status().unwrap().success());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let resp = analyze_impact_shared(&root, &[], &[], &[], &["pipe.fifo".to_string()], Some(1), None);
            let _ = tx.send(resp.map_err(|e| e.to_string()));
        });
        let resp = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("impact on a FIFO must not hang")
            .unwrap();
        assert!(resp.slice.is_none());
        assert!(resp.warnings.iter().any(|w| w.contains("not a regular file")), "{:?}", resp.warnings);
    }

    #[test]
    fn impact_edge_order_is_stable_across_repeated_analysis() {
        let dir = tempdir().unwrap();
        let edge = |from_file: String, from_symbol: String, line: usize, to_file: String, to_symbol: String| SemanticEdge {
            from_file,
            from_symbol,
            from_line: line,
            to_file,
            to_symbol,
            to_line: 1,
            kind: EdgeKind::Calls,
            source: EdgeSource::SyntaxInferred,
            detail: String::new(),
        };
        let mut edges = Vec::new();
        for i in 0..8 {
            edges.push(edge(format!("src/f{}.rs", i % 5), format!("c{i}"), 10 + i, "src/target.rs".into(), "target_fn".into()));
        }
        for j in 0..16 {
            edges.push(edge(format!("src/g{}.rs", j % 6), format!("h{j}"), 20 + j, format!("src/f{}.rs", (j % 8) % 5), format!("c{}", j % 8)));
        }
        let snap = SemanticIndexSnapshot {
            worktree_id: "wt".into(),
            lang: "rust".into(),
            config_hash: "cfg".into(),
            tree_stamp: "tree".into(),
            edges,
            exports: Vec::new(),
        };
        let run = || {
            let resp = analyze_impact_shared(
                dir.path(),
                &[Arc::new(snap.clone())],
                &[],
                &["target_fn".to_string()],
                &[],
                None,
                None,
            )
            .unwrap();
            resp.exact_edges
                .iter()
                .chain(resp.inferred_edges.iter())
                .map(|e| (e.from_file.clone(), e.from_symbol.clone(), e.from_line, e.to_symbol.clone()))
                .collect::<Vec<_>>()
        };
        let first = run();
        assert!(first.len() >= 20, "expected 1-hop and 2-hop edges, got {}", first.len());
        for _ in 0..25 {
            assert_eq!(run(), first);
        }
    }

    #[test]
    fn impact_method_seeds_find_implementors_in_snapshot_order() {
        let dir = tempdir().unwrap();
        let snap = SemanticIndexSnapshot {
            worktree_id: "wt".into(),
            lang: "rust".into(),
            config_hash: "cfg".into(),
            tree_stamp: "tree".into(),
            edges: [
                ("First", "crate::iface::Runner", EdgeKind::ImplementsTrait),
                ("Mention", "crate::iface::Runner", EdgeKind::References),
                ("Second", "crate::iface::Writer", EdgeKind::ImplementsTrait),
                ("Other", "crate::iface::Reader", EdgeKind::ImplementsTrait),
                ("Third", "crate.iface.Runner.", EdgeKind::ImplementsTrait),
            ]
            .into_iter()
            .enumerate()
            .map(|(line, (from, to, kind))| SemanticEdge {
                from_file: "src/impl.rs".into(),
                from_symbol: from.into(),
                from_line: line + 1,
                to_file: "src/iface.rs".into(),
                to_symbol: to.into(),
                to_line: 1,
                kind,
                source: EdgeSource::SyntaxInferred,
                detail: String::new(),
            })
            .collect(),
            exports: vec![],
        };

        let response = analyze_impact(ImpactInput {
            worktree_root: dir.path(),
            snapshots: &[snap],
            prev_exports: &[],
            symbols: &[
                "crate::iface::Writer::write".into(),
                "crate::iface::Runner::run".into(),
            ],
            paths: &[],
            line: None,
            var: None,
        })
        .unwrap();

        let implementors: Vec<_> = response
            .dynamic_candidates
            .iter()
            .map(|edge| edge.from_symbol.as_str())
            .collect();
        assert_eq!(implementors, ["First", "Second", "Third"]);
    }

    #[test]
    fn test_impact_strict_path_isolation_for_unreferenced_private_symbol() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let snap = SemanticIndexSnapshot {
            worktree_id: "wt-iso".into(),
            lang: "rust".into(),
            config_hash: "cfg".into(),
            tree_stamp: "t".into(),
            edges: vec![SemanticEdge {
                from_file: "crate_b/src/caller.rs".into(),
                from_symbol: "run_b".into(),
                from_line: 10,
                to_file: "crate_b/src/parser.rs".into(),
                to_symbol: "parse".into(),
                to_line: 1,
                kind: EdgeKind::Calls,
                source: EdgeSource::SyntaxInferred,
                detail: String::new(),
            }],
            exports: vec![ExportedSymbolSig {
                file: "crate_b/src/parser.rs".into(),
                symbol: "parse".into(),
                kind: "fn".into(),
                signature: "pub fn parse()".into(),
                sig_hash: "h1".into(),
                line: 1,
            }],
        };

        // Query private/unreferenced `parse` strictly scoped to `crate_a/src/parser.rs`:
        // MUST return 0 callers from `crate_b`, never silently dropping `paths` scope!
        let resp = analyze_impact(ImpactInput {
            worktree_root: root,
            snapshots: &[snap],
            prev_exports: &[],
            symbols: &["parse".into()],
            paths: &["crate_a/src/parser.rs".into()],
            line: None,
            var: None,
        })
        .unwrap();
        assert!(
            resp.exact_edges.is_empty() && resp.inferred_edges.is_empty(),
            "explicit paths scope leaked callers from crate_b: exact={:?} inferred={:?}",
            resp.exact_edges,
            resp.inferred_edges
        );
    }

    #[test]
    fn suggested_checks_cover_dts_single_subdir_uninstalled_and_deduplicate_commands() {
        // 1. Pure declaration file (.d.ts) without tsconfig or package.json -> never suggests npx
        let dts_dir = tempdir().unwrap();
        fs::create_dir_all(dts_dir.path().join("types")).unwrap();
        fs::write(dts_dir.path().join("types/api.d.ts"), "export interface ApiDto { id: string; }\n").unwrap();
        let dts_resp = analyze_impact(ImpactInput {
            worktree_root: dts_dir.path(),
            snapshots: &[],
            prev_exports: &[],
            symbols: &[],
            paths: &["types/api.d.ts".into()],
            line: None,
            var: None,
        })
        .unwrap();
        assert!(!dts_resp.suggested_checks.iter().any(|c| c.command.as_deref().is_some_and(|s| s.contains("npx"))));
        assert!(dts_resp.suggested_checks.iter().any(|c| {
            c.kind == "typecheck" && c.command.is_none() && c.reason.contains("declaration")
        }));

        // 2. Configured single root project WITHOUT installed node_modules -> reports not run, no npx
        let uninst_dir = tempdir().unwrap();
        fs::write(uninst_dir.path().join("tsconfig.json"), r#"{"compilerOptions":{"strict":true}}"#).unwrap();
        fs::write(uninst_dir.path().join("eslint.config.mjs"), "export default [];\n").unwrap();
        fs::write(uninst_dir.path().join("package.json"), r#"{"devDependencies":{"vitest":"^1.0.0"}}"#).unwrap();
        fs::create_dir_all(uninst_dir.path().join("src")).unwrap();
        fs::write(uninst_dir.path().join("src/math.ts"), "export const add = (a: number, b: number) => a + b;\n").unwrap();
        fs::write(uninst_dir.path().join("src/math.test.ts"), "import { add } from './math';\nadd(1, 2);\n").unwrap();
        let uninst_resp = analyze_impact(ImpactInput {
            worktree_root: uninst_dir.path(),
            snapshots: &[],
            prev_exports: &[],
            symbols: &["add".into()],
            paths: &["src/math.ts".into()],
            line: None,
            var: None,
        })
        .unwrap();
        for c in &uninst_resp.suggested_checks {
            assert!(c.command.is_none(), "missing node_modules/.bin must not emit executable command: {c:?}");
            assert!(c.reason.contains("not run"));
        }

        // 3. Single root project WITH local binaries installed -> recommends offline ./node_modules/.bin/*
        let bin_dir = uninst_dir.path().join("node_modules/.bin");
        fs::create_dir_all(&bin_dir).unwrap();
        for tool in ["tsc", "eslint", "vitest"] {
            fs::write(bin_dir.join(tool), "#!/bin/sh\nexit 0\n").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(bin_dir.join(tool), fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
        let single_resp = analyze_impact(ImpactInput {
            worktree_root: uninst_dir.path(),
            snapshots: &[],
            prev_exports: &[],
            symbols: &["add".into()],
            paths: &["src/math.ts".into()],
            line: None,
            var: None,
        })
        .unwrap();
        assert!(single_resp.suggested_checks.iter().any(|c| c.command.as_deref() == Some("./node_modules/.bin/tsc --noEmit")));
        assert!(single_resp.suggested_checks.iter().any(|c| c.command.as_deref() == Some("./node_modules/.bin/eslint src/math.ts")));
        assert!(single_resp.suggested_checks.iter().any(|c| c.command.as_deref() == Some("./node_modules/.bin/vitest run src/math.test.ts")));

        let cfg_resp = analyze_impact(ImpactInput {
            worktree_root: uninst_dir.path(),
            snapshots: &[],
            prev_exports: &[],
            symbols: &[],
            paths: &["eslint.config.mjs".into()],
            line: None,
            var: None,
        })
        .unwrap();
        assert!(cfg_resp.suggested_checks.iter().any(|c| c.command.as_deref() == Some("./node_modules/.bin/eslint .")));

        // 4. Subdirectory TS project + Rust root workspace with two inline unit test modules -> correct workdir & deduplicated `cargo test --lib`
        let sub_dir = tempdir().unwrap();
        fs::write(sub_dir.path().join("Cargo.toml"), "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n").unwrap();
        fs::create_dir_all(sub_dir.path().join("src")).unwrap();
        fs::write(sub_dir.path().join("src/a.rs"), "pub fn foo() -> i32 { 1 }\n#[cfg(test)] mod tests { use super::*; #[test] fn t1() { assert_eq!(foo(), 1); } }\n").unwrap();
        fs::write(sub_dir.path().join("src/b.rs"), "pub fn bar() -> i32 { crate::a::foo() }\n#[cfg(test)] mod tests { use super::*; #[test] fn t2() { assert_eq!(bar(), 1); } }\n").unwrap();
        fs::create_dir_all(sub_dir.path().join("apps/web/node_modules/.bin")).unwrap();
        fs::write(sub_dir.path().join("apps/web/tsconfig.json"), "{}").unwrap();
        fs::write(sub_dir.path().join("apps/web/node_modules/.bin/tsc"), "#!/bin/sh\nexit 0\n").unwrap();
        fs::create_dir_all(sub_dir.path().join("apps/web/src")).unwrap();
        fs::write(sub_dir.path().join("apps/web/src/dto.ts"), "export type Dto = { v: number };\n").unwrap();

        let sub_snap = SemanticIndexSnapshot {
            worktree_id: "wt-sub".into(),
            lang: "rust".into(),
            config_hash: "c".into(),
            tree_stamp: "t".into(),
            edges: vec![SemanticEdge {
                from_file: "src/b.rs".into(),
                from_symbol: "bar".into(),
                from_line: 1,
                to_file: "src/a.rs".into(),
                to_symbol: "foo".into(),
                to_line: 1,
                kind: EdgeKind::Calls,
                source: EdgeSource::SyntaxInferred,
                detail: String::new(),
            }],
            exports: vec![],
        };
        let sub_resp = analyze_impact(ImpactInput {
            worktree_root: sub_dir.path(),
            snapshots: &[sub_snap],
            prev_exports: &[],
            symbols: &["foo".into()],
            paths: &["src/a.rs".into(), "apps/web/src/dto.ts".into()],
            line: None,
            var: None,
        })
        .unwrap();
        assert!(sub_resp.suggested_checks.iter().any(|c| {
            c.target == "apps/web/tsconfig.json"
                && c.command.as_deref() == Some("cd apps/web && ./node_modules/.bin/tsc --noEmit")
        }));
        let lib_test_checks: Vec<_> = sub_resp
            .suggested_checks
            .iter()
            .filter(|c| c.command.as_deref() == Some("cargo test --lib"))
            .collect();
        assert_eq!(lib_test_checks.len(), 1, "duplicate cargo test --lib commands must be merged: {lib_test_checks:?}");
        assert!(lib_test_checks[0].target.contains("src/a.rs") && lib_test_checks[0].target.contains("src/b.rs"));
    }

    #[test]
    fn impact_backward_slice_populates_rev_and_total_lines_from_single_raw_bytes() {
        let dir = tempdir().unwrap();
        let src_bytes = b"\xEF\xBB\xBFpub fn calc(a: i64) -> i64 {\r\n    let b = a + 2;\r\n    b * 3\r\n}\r\n";
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(dir.path().join("src/calc.rs"), src_bytes).unwrap();
        let expected_rev = blake3::hash(src_bytes).to_hex()[..6].to_string();

        let resp = analyze_impact(ImpactInput {
            worktree_root: dir.path(),
            snapshots: &[],
            prev_exports: &[],
            symbols: &[],
            paths: &["src/calc.rs".into()],
            line: Some(3),
            var: Some("b"),
        })
        .unwrap();
        let sl = resp.slice.expect("expected backward slice");
        assert_eq!(sl.rev.as_deref(), Some(expected_rev.as_str()));
        assert_eq!(sl.total_lines, Some(4));
    }

    #[test]
    fn suggested_checks_quote_go_dir_prefer_local_venv_pytest_and_skip_non_utf8_rs() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("pkg/my svc")).unwrap();
        fs::write(root.join("go.mod"), "module example.com/m\n").unwrap();
        fs::write(root.join("pkg/my svc/handler_test.go"), "package mysvc\n").unwrap();

        fs::create_dir_all(root.join(".venv/bin")).unwrap();
        fs::write(root.join(".venv/bin/pytest"), "#!/bin/sh\n").unwrap();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(root.join("tests/test_worker.py"), "def test_ok(): pass\n").unwrap();

        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/bad.rs"), b"\xFF\xFE#[test]\nfn fake() {}\n").unwrap();

        let resp = analyze_impact(ImpactInput {
            worktree_root: root,
            snapshots: &[],
            prev_exports: &[],
            symbols: &[],
            paths: &[
                "pkg/my svc/handler_test.go".into(),
                "tests/test_worker.py".into(),
                "src/bad.rs".into(),
            ],
            line: None,
            var: None,
        })
        .unwrap();

        assert!(
            !resp.affected_tests.iter().any(|t| t.contains("bad.rs")),
            "non-UTF8 .rs file must not be treated as inline unit tests"
        );
        assert!(resp.suggested_checks.iter().any(|c| {
            c.command.as_deref() == Some("go test './pkg/my svc'")
        }));
        assert!(resp.suggested_checks.iter().any(|c| {
            c.command.as_deref() == Some("./.venv/bin/pytest -q tests/test_worker.py")
        }));
    }
}
