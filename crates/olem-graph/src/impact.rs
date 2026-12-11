use anyhow::Result;
use olem_proto::{
    CoChangeMatch, CsrSemanticGraph, DecodedFile, EdgeKind, EdgeSource, ExportedSymbolSig,
    GrammarId, ImpactResponse, SemanticEdge, SemanticIndexSnapshot, SuggestedCheck,
    symbol_tail_name,
};
use rayon::prelude::*;
use std::borrow::{Borrow, Cow};
use std::collections::{BTreeSet, HashMap, HashSet};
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

fn is_test_path(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    let basename = Path::new(rel)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(rel);
    let base_lower = basename.to_ascii_lowercase();
    let is_java_test = lower.starts_with("src/test/")
        || lower.contains("/src/test/")
        || basename.ends_with("Test.java")
        || basename.ends_with("Tests.java")
        || basename.ends_with("IT.java")
        || (basename.starts_with("Test") && basename.ends_with(".java"));
    let is_py_test = lower.ends_with("_test.py")
        || (base_lower.starts_with("test_") && base_lower.ends_with(".py"));
    let is_cpp_test = lower.ends_with("_test.c")
        || lower.ends_with("_test.cc")
        || lower.ends_with("_test.cpp")
        || lower.ends_with("_test.cxx")
        || lower.ends_with("_unittest.cc")
        || lower.ends_with("_unittest.cpp")
        || (base_lower.starts_with("test_")
            && (base_lower.ends_with(".c")
                || base_lower.ends_with(".cc")
                || base_lower.ends_with(".cpp")
                || base_lower.ends_with(".cxx")));
    lower.starts_with("tests/")
        || lower.contains("/tests/")
        || lower.contains("/__tests__/")
        || lower.ends_with("_test.rs")
        || lower.ends_with("_tests.rs")
        || lower.ends_with(".test.ts")
        || lower.ends_with(".test.tsx")
        || lower.ends_with(".spec.ts")
        || lower.ends_with(".spec.tsx")
        || lower.ends_with(".test.js")
        || lower.ends_with(".spec.js")
        || lower.ends_with("_test.go")
        || lower.starts_with("test_")
        || is_java_test
        || is_py_test
        || is_cpp_test
}

fn is_schema_or_migration_path(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    lower.ends_with(".sql")
        || lower.ends_with(".prisma")
        || lower.ends_with(".proto")
        || lower.ends_with(".graphql")
        || lower.contains("migration")
        || lower.contains("schema")
}

fn discover_affected_tests(
    root: &Path,
    touched_files: &BTreeSet<String>,
    touched_symbols: &BTreeSet<String>,
) -> Vec<String> {
    let mut found: BTreeSet<String> = BTreeSet::new();

    // 1. Any directly touched file that is itself a test file or contains Rust `#[test]`
    for rel in touched_files {
        if is_test_path(rel) {
            found.insert(rel.clone());
            continue;
        }
        if rel.ends_with(".rs")
            && let Ok(text) = fs::read_to_string(root.join(rel))
            && (text.contains("#[test]")
                || text.contains("#[tokio::test]")
                || text.contains("#[cfg(test)]"))
        {
            found.insert(format!("{rel} (inline unit tests)"));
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

    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let walked = collect_walk_files_cached(&canon_root).unwrap_or_default();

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
                crate::trigram::query_candidate_files(&canon_root, &walked, &per_q, None)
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

    // Optional intra-procedural backward slice when `line` is supplied
    let slice = if let Some(line_no) = line {
        let slice_path = target_paths
            .first()
            .cloned()
            .or_else(|| seed_files.iter().next().cloned());
        if let Some(rel_p) = slice_path {
            let abs_p = worktree_root.join(&rel_p);
            let text_opt = load_cached_search_text(&abs_p).or_else(|| {
                fs::read(&abs_p)
                    .ok()
                    .map(|bytes| Arc::from(DecodedFile::decode_text(&bytes)))
            });
            if let Some(text) = text_opt {
                let grammar = GrammarId::from_path(&abs_p);
                backward_slice(&rel_p, grammar, &text, line_no, var).ok()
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
        discover_affected_tests(worktree_root, &all_touched_files, &all_touched_symbols);

    let mut suggested_checks: Vec<SuggestedCheck> = Vec::new();
    let has_rust = all_touched_files.iter().any(|f| f.ends_with(".rs"))
        || worktree_root.join("Cargo.toml").is_file();
    let has_ts = all_touched_files
        .iter()
        .any(|f| f.ends_with(".ts") || f.ends_with(".tsx"))
        || worktree_root.join("tsconfig.json").is_file();
    let has_go = all_touched_files.iter().any(|f| f.ends_with(".go"))
        || worktree_root.join("go.mod").is_file();
    let has_maven = worktree_root.join("pom.xml").is_file();
    let has_gradle = worktree_root.join("build.gradle").is_file()
        || worktree_root.join("build.gradle.kts").is_file();
    let has_java = all_touched_files.iter().any(|f| f.ends_with(".java"))
        || has_maven
        || has_gradle;
    let has_cmake = worktree_root.join("CMakeLists.txt").is_file();
    let mvn_bin = if worktree_root.join("mvnw").is_file() {
        "./mvnw"
    } else {
        "mvn"
    };
    let gradle_bin = if worktree_root.join("gradlew").is_file() {
        "./gradlew"
    } else {
        "gradle"
    };

    if has_rust {
        suggested_checks.push(SuggestedCheck {
            kind: "typecheck".to_string(),
            target: "workspace".to_string(),
            command: Some("cargo check --tests".to_string()),
            reason: "verify Rust types, traits, and cross-crate signatures".to_string(),
        });
        suggested_checks.push(SuggestedCheck {
            kind: "lint".to_string(),
            target: "workspace".to_string(),
            command: Some("cargo clippy --tests".to_string()),
            reason: "check Rust lints on modified and caller modules".to_string(),
        });
    }
    if has_ts {
        suggested_checks.push(SuggestedCheck {
            kind: "typecheck".to_string(),
            target: "tsconfig.json".to_string(),
            command: Some("npx tsc --noEmit".to_string()),
            reason: "verify TypeScript types, aliases, and JSX props".to_string(),
        });
        suggested_checks.push(SuggestedCheck {
            kind: "lint".to_string(),
            target: "typescript".to_string(),
            command: Some("npx eslint .".to_string()),
            reason: "run TypeScript linter on impacted files".to_string(),
        });
    }
    if has_go {
        suggested_checks.push(SuggestedCheck {
            kind: "lint".to_string(),
            target: "go.mod".to_string(),
            command: Some("go vet ./...".to_string()),
            reason: "verify Go package types, signatures, and static vet checks".to_string(),
        });
    }
    if has_java && has_maven {
        suggested_checks.push(SuggestedCheck {
            kind: "typecheck".to_string(),
            target: "pom.xml".to_string(),
            command: Some(format!("{mvn_bin} -B test-compile")),
            reason: "compile Java main and test sources against modified classes".to_string(),
        });
    } else if has_java && has_gradle {
        suggested_checks.push(SuggestedCheck {
            kind: "typecheck".to_string(),
            target: "build.gradle".to_string(),
            command: Some(format!("{gradle_bin} --no-daemon testClasses")),
            reason: "compile Java main and test classes via Gradle".to_string(),
        });
    }
    for test_target in &affected_tests {
        let cmd = if test_target.ends_with(".rs") {
            Path::new(test_target)
                .file_stem()
                .and_then(|s| s.to_str())
                .map(|stem| format!("cargo test --test {stem}"))
        } else if test_target.contains("(inline unit tests)") {
            Some("cargo test --lib".to_string())
        } else if test_target.ends_with(".ts") || test_target.ends_with(".tsx") {
            Some(format!("npx vitest run {test_target}"))
        } else if test_target.ends_with("_test.go") {
            let dir = Path::new(test_target)
                .parent()
                .and_then(|p| p.to_str())
                .unwrap_or("");
            if dir.is_empty() || dir == "." {
                Some("go test .".to_string())
            } else {
                Some(format!("go test ./{dir}"))
            }
        } else if test_target.ends_with(".java") {
            let stem = Path::new(test_target)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            if !stem.is_empty() && has_maven {
                Some(format!("{mvn_bin} -B test -Dtest={stem}"))
            } else if !stem.is_empty() && has_gradle {
                Some(format!("{gradle_bin} --no-daemon test --tests '*{stem}'"))
            } else {
                None
            }
        } else if test_target.ends_with(".py") {
            Some(format!("pytest -q {test_target}"))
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
        suggested_checks.push(SuggestedCheck {
            kind: "test".to_string(),
            target: test_target.clone(),
            command: cmd,
            reason: "affected test referencing target or 1-hop callers".to_string(),
        });
    }
    for cc in &co_changes {
        if is_schema_or_migration_path(&cc.co_file) {
            suggested_checks.push(SuggestedCheck {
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
        duration_ms: t0.elapsed().as_millis() as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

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
}
