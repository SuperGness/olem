use anyhow::Result;
use olem_proto::{
    CoChangeMatch, DecodedFile, EdgeKind, EdgeSource, ExportedSymbolSig, GrammarId, ImpactResponse,
    SemanticEdge, SemanticIndexSnapshot, SuggestedCheck, symbol_tail_name,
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

struct EdgeReverseIndex<'a> {
    by_to_file: HashMap<Cow<'a, str>, Vec<usize>>,
    by_to_tail: HashMap<&'a str, Vec<usize>>,
    implements_trait: Vec<usize>,
}

impl<'a> EdgeReverseIndex<'a> {
    fn build(all_edges: &[&'a SemanticEdge]) -> Self {
        let mut by_to_file: HashMap<Cow<'a, str>, Vec<usize>> = HashMap::new();
        let mut by_to_tail: HashMap<&'a str, Vec<usize>> = HashMap::new();
        let mut implements_trait: Vec<usize> = Vec::new();
        for (idx, &edge) in all_edges.iter().enumerate() {
            let to_f = norm_path_cow(&edge.to_file);
            by_to_file.entry(to_f).or_default().push(idx);
            if !edge.to_symbol.trim().is_empty() {
                by_to_tail
                    .entry(symbol_match_key(&edge.to_symbol))
                    .or_default()
                    .push(idx);
            }
            if edge.kind == EdgeKind::ImplementsTrait {
                implements_trait.push(idx);
            }
        }
        Self {
            by_to_file,
            by_to_tail,
            implements_trait,
        }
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

    let all_edges: Vec<&SemanticEdge> = snapshots
        .iter()
        .flat_map(|s| s.borrow().edges.iter())
        .collect();
    let edge_rev = EdgeReverseIndex::build(&all_edges);
    let all_exports: Vec<&ExportedSymbolSig> = snapshots
        .iter()
        .flat_map(|s| s.borrow().exports.iter())
        .collect();

    let mut exact_edges: Vec<SemanticEdge> = Vec::new();
    let mut inferred_edges: Vec<SemanticEdge> = Vec::new();
    let mut dynamic_candidates: Vec<SemanticEdge> = Vec::new();
    let mut seen_edge_keys: HashSet<(String, String, usize, String, String, String)> =
        HashSet::new();

    let mut push_classified = |edge: SemanticEdge| {
        let key = (
            edge.from_file.clone(),
            edge.from_symbol.clone(),
            edge.from_line,
            edge.to_file.clone(),
            edge.to_symbol.clone(),
            edge.source.as_str().to_string(),
        );
        if !seen_edge_keys.insert(key) {
            return;
        }
        if edge.source == EdgeSource::DynamicCandidate {
            dynamic_candidates.push(edge);
        } else if edge.source.is_exact() {
            exact_edges.push(edge);
        } else {
            inferred_edges.push(edge);
        }
    };

    // Resolve seed files and file-scoped seed symbols from request + exports so same-name exports
    // in unrelated files (e.g. `esm/cost.mts::p` vs `common/cost.cts::p`) never cross-bleed.
    let mut seed_files: BTreeSet<String> = target_paths.iter().cloned().collect();
    let mut seed_symbols: BTreeSet<String> = target_symbols.iter().cloned().collect();
    let mut scoped_seeds: BTreeSet<(Option<String>, String)> =
        target_symbols.iter().map(|s| (None, s.clone())).collect();

    let scope_paths: Vec<String> = if target_symbols.is_empty() {
        target_paths.clone()
    } else {
        let in_any = |file: &str| target_paths.iter().any(|tp| path_in_scope(tp, file));
        let symbol_in_paths = all_exports.iter().any(|exp| {
            target_symbol_queries.matches(&exp.symbol) && in_any(norm_path_cow(&exp.file).as_ref())
        }) || target_symbol_queries.by_tail.keys().any(|tail| {
            edge_rev.by_to_tail.get(tail).is_some_and(|idxs| {
                idxs.iter().any(|&idx| {
                    let edge = all_edges[idx];
                    target_symbol_queries.matches(&edge.to_symbol)
                        && in_any(norm_path_cow(&edge.to_file).as_ref())
                })
            })
        });
        if symbol_in_paths {
            target_paths.clone()
        } else {
            Vec::new()
        }
    };

    for exp in &all_exports {
        let exp_file = norm_path_cow(&exp.file);
        let in_target_paths = target_path_set.contains(exp_file.as_ref());
        if in_target_paths && target_symbols.is_empty() {
            seed_symbols.insert(exp.symbol.clone());
            scoped_seeds.insert((Some(exp_file.as_ref().to_string()), exp.symbol.clone()));
        }
        if target_symbol_queries.matches(&exp.symbol)
            && (scope_paths.is_empty()
                || scope_paths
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
            let Some(idxs) = edge_rev.by_to_tail.get(tail) else {
                continue;
            };
            for &idx in idxs {
                let edge = all_edges[idx];
                if target_symbol_queries.matches(&edge.to_symbol) {
                    let to_f = norm_path_cow(&edge.to_file);
                    if scope_paths.is_empty()
                        || scope_paths
                            .iter()
                            .any(|tp| path_in_scope(tp, to_f.as_ref()))
                    {
                        let to_owned = if to_f.is_empty() {
                            None
                        } else {
                            let s = to_f.into_owned();
                            seed_files.insert(s.clone());
                            Some(s)
                        };
                        seed_symbols.insert(edge.to_symbol.clone());
                        scoped_seeds.insert((to_owned, edge.to_symbol.clone()));
                    }
                }
            }
        }
    }

    let mut seed_queries = ScopedSymbolQueries::default();
    for (file, symbol) in &scoped_seeds {
        seed_queries.insert(file.as_deref(), symbol);
    }

    // 1-hop static callers & trait/interface implementors
    let mut hop1_symbols: BTreeSet<(String, String)> = BTreeSet::new();
    let mut hop1_files: BTreeSet<String> = BTreeSet::new();
    let mut matched_traits_or_interfaces: BTreeSet<String> = BTreeSet::new();

    let mut hop1_candidates: Vec<usize> = Vec::new();
    if target_symbols.is_empty() {
        for tp in &target_paths {
            if let Some(idxs) = edge_rev.by_to_file.get(tp.as_str()) {
                hop1_candidates.extend_from_slice(idxs);
            }
        }
    }
    for tail in seed_queries
        .scoped_all
        .by_tail
        .keys()
        .chain(seed_queries.unscoped.by_tail.keys())
    {
        if let Some(idxs) = edge_rev.by_to_tail.get(tail) {
            hop1_candidates.extend_from_slice(idxs);
        }
    }
    hop1_candidates.sort_unstable();
    hop1_candidates.dedup();

    for idx in hop1_candidates {
        let edge = all_edges[idx];
        let to_f = norm_path_cow(&edge.to_file);
        let hits_path = target_symbols.is_empty() && target_path_set.contains(to_f.as_ref());
        let hits_sym = seed_queries.matches(to_f.as_ref(), &edge.to_symbol, &scope_paths);
        if !hits_path && !hits_sym {
            continue;
        }

        if edge.kind == EdgeKind::ImplementsTrait {
            matched_traits_or_interfaces.insert(edge.to_symbol.clone());
            // Keep the trait-impl edge itself AND expose a DynamicCandidate entry for callers of this trait!
            let mut dyn_edge = edge.clone();
            dyn_edge.source = EdgeSource::DynamicCandidate;
            dyn_edge.detail = if dyn_edge.detail.is_empty() {
                format!("dynamic_impl:{}->{}", edge.from_symbol, edge.to_symbol)
            } else {
                format!("dynamic_impl|{}", dyn_edge.detail)
            };
            push_classified(dyn_edge);
        }

        let mut e_clone = edge.clone();
        if e_clone.detail.is_empty() {
            e_clone.detail = "hop1".to_string();
        }
        hop1_symbols.insert((norm_path(&edge.from_file), edge.from_symbol.clone()));
        hop1_files.insert(norm_path(&edge.from_file));
        push_classified(e_clone);
    }

    // Dynamic dispatch candidates: if a target symbol looks like `Trait::method` or matches a trait,
    // find all concrete implementors of that trait!
    let mut candidate_trait_names: BTreeSet<String> = matched_traits_or_interfaces;
    for s in &seed_symbols {
        if let Some((prefix, _)) = s.split_once("::") {
            candidate_trait_names.insert(prefix.to_string());
        }
        candidate_trait_names.insert(s.clone());
    }
    let mut trait_queries = SymbolQueries::default();
    for name in &candidate_trait_names {
        trait_queries.insert(name);
    }
    if !trait_queries.by_tail.is_empty() {
        for &idx in &edge_rev.implements_trait {
            let edge = all_edges[idx];
            if trait_queries.matches(&edge.to_symbol) {
                let mut dyn_edge = edge.clone();
                dyn_edge.source = EdgeSource::DynamicCandidate;
                dyn_edge.detail = format!(
                    "dynamic_dispatch_candidate:{} implements {}",
                    edge.from_symbol, edge.to_symbol
                );
                hop1_files.insert(norm_path(&edge.from_file));
                push_classified(dyn_edge);
            }
        }
    }

    // 2-hop static callers: callers of any 1-hop caller symbol
    if !hop1_symbols.is_empty() {
        let mut hop1_queries: HashMap<&str, SymbolQueries<'_>> = HashMap::new();
        for (file, symbol) in &hop1_symbols {
            hop1_queries.entry(file).or_default().insert(symbol);
        }
        let mut hop2_candidates: Vec<usize> = Vec::new();
        for (&file, queries) in &hop1_queries {
            let Some(file_idxs) = edge_rev.by_to_file.get(file) else {
                continue;
            };
            let tail_total: usize = queries
                .by_tail
                .keys()
                .map(|tail| edge_rev.by_to_tail.get(tail).map_or(0, Vec::len))
                .sum();
            if file_idxs.len() <= tail_total {
                hop2_candidates.extend_from_slice(file_idxs);
            } else {
                for tail in queries.by_tail.keys() {
                    if let Some(idxs) = edge_rev.by_to_tail.get(tail) {
                        hop2_candidates.extend_from_slice(idxs);
                    }
                }
            }
        }
        hop2_candidates.sort_unstable();
        hop2_candidates.dedup();
        for idx in hop2_candidates {
            let edge = all_edges[idx];
            if edge.kind == EdgeKind::Imports || edge.kind == EdgeKind::ReExports {
                continue;
            }
            let to_f = norm_path_cow(&edge.to_file);
            let hits_hop1 = hop1_queries
                .get(to_f.as_ref())
                .is_some_and(|queries| queries.matches(&edge.to_symbol));
            if !hits_hop1 {
                continue;
            }
            let from_f = norm_path_cow(&edge.from_file);
            if from_f.as_ref() == to_f.as_ref() && edge.from_symbol == edge.to_symbol {
                continue;
            }
            let mut e2 = edge.clone();
            e2.detail = if e2.detail.is_empty() {
                "hop2".to_string()
            } else {
                format!("hop2|{}", e2.detail)
            };
            push_classified(e2);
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
        push_classified(SemanticEdge {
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
    use crate::semantic_rust::index_rust_worktree_with_ra_bin;
    use std::process::Command;
    use tempfile::tempdir;

    fn git(root: &Path, args: &[&str]) {
        let status = Command::new("git")
            .args(args)
            .current_dir(root)
            .status()
            .unwrap();
        assert!(status.success(), "git {:?} failed", args);
    }

    fn scoped_impact_fixture(root: &Path) -> SemanticIndexSnapshot {
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"scoped_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            root.join("src/lib.rs"),
            "pub mod a;\npub mod b;\npub struct S;\nimpl S {\n    fn helper(&self) {}\n    fn run(&self) { self.helper(); }\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/a.rs"),
            "pub fn alpha() {}\npub fn beta() {}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/b.rs"),
            "use crate::a::{alpha, beta};\npub fn use_alpha() { alpha(); }\npub fn use_beta() { beta(); }\n",
        )
        .unwrap();
        index_rust_worktree_with_ra_bin(root, "wt-scoped", Some("/no-ra")).unwrap()
    }

    fn impact_targets(
        root: &Path,
        snap: SemanticIndexSnapshot,
        symbols: &[&str],
        paths: &[&str],
    ) -> Vec<String> {
        let symbols: Vec<String> = symbols.iter().map(|s| s.to_string()).collect();
        let paths: Vec<String> = paths.iter().map(|s| s.to_string()).collect();
        let resp = analyze_impact(ImpactInput {
            worktree_root: root,
            snapshots: &[snap],
            prev_exports: &[],
            symbols: &symbols,
            paths: &paths,
            line: None,
            var: None,
        })
        .unwrap();
        resp.exact_edges
            .iter()
            .chain(resp.inferred_edges.iter())
            .map(|e| format!("{}->{}", e.from_symbol, e.to_symbol))
            .collect()
    }

    #[test]
    fn indexed_symbol_queries_preserve_qualified_fuzzy_and_empty_file_semantics() {
        let names = [
            "",
            " ",
            "run",
            "A::run",
            "B.run",
            "crate::a::A::run",
            "a.A.run",
            "A::",
            "A",
            "::",
            "A:: run",
        ];
        for query in names {
            let mut index = SymbolQueries::default();
            index.insert(query);
            for edge in names {
                assert_eq!(
                    index.matches(edge),
                    symbol_matches(edge, query),
                    "{edge:?} vs {query:?}"
                );
            }
        }
        let seeds = [
            (Some("src/a.rs"), "A::run"),
            (Some("src/b.rs"), "B::run"),
            (None, "plain"),
        ];
        let mut index = ScopedSymbolQueries::default();
        for _ in 0..1000 {
            for (file, symbol) in seeds {
                index.insert(file, symbol);
            }
        }
        assert_eq!(index.by_file.len(), 2);
        assert_eq!(index.scoped_all.by_tail["run"].len(), 2);
        for scope in [vec![], vec!["src/a.rs".to_string()]] {
            for file in ["", "src/a.rs", "src/b.rs", "src/c.rs"] {
                for symbol in names.into_iter().chain(["plain"]) {
                    let expected = seeds.iter().any(|(req_file, query)| {
                        let file_ok = match req_file {
                            Some(req) => file.is_empty() || file == *req,
                            None => {
                                scope.is_empty() || scope.iter().any(|p| path_in_scope(p, file))
                            }
                        };
                        file_ok && symbol_matches(symbol, query)
                    });
                    assert_eq!(
                        index.matches(file, symbol, &scope),
                        expected,
                        "{file}:{symbol}"
                    );
                }
            }
        }
    }

    #[test]
    fn repeated_impact_seeds_keep_two_hop_results_deduplicated_and_stable() {
        let dir = tempdir().unwrap();
        let edge =
            |from_file: &str, from_symbol: String, to_file: &str, to_symbol: String| SemanticEdge {
                from_file: from_file.into(),
                from_symbol,
                from_line: 1,
                to_file: to_file.into(),
                to_symbol,
                to_line: 1,
                kind: EdgeKind::Calls,
                source: EdgeSource::SyntaxInferred,
                detail: String::new(),
            };
        let mut edges = Vec::new();
        for i in 0..1024 {
            edges.push(edge(
                "src/callers.rs",
                format!("caller_{i}"),
                "src/a.rs",
                "A::run".into(),
            ));
            edges.push(edge(
                "src/outer.rs",
                format!("outer_{i}"),
                "src/callers.rs",
                format!("caller_{i}"),
            ));
            edges.push(edge(
                "src/other.rs",
                format!("other_{i}"),
                "src/b.rs",
                "B::run".into(),
            ));
        }
        let snapshot = SemanticIndexSnapshot {
            worktree_id: "test".into(),
            lang: "rust".into(),
            config_hash: String::new(),
            tree_stamp: String::new(),
            edges,
            exports: Vec::new(),
        };
        let response = analyze_impact(ImpactInput {
            worktree_root: dir.path(),
            snapshots: &[snapshot.clone(), snapshot],
            prev_exports: &[],
            symbols: &["A::run".into(), "A::run".into()],
            paths: &["src/a.rs".into()],
            line: None,
            var: None,
        })
        .unwrap();
        assert_eq!(response.inferred_edges.len(), 2048);
        for i in 0..1024 {
            assert_eq!(
                response.inferred_edges[i].from_symbol,
                format!("caller_{i}")
            );
            assert_eq!(
                response.inferred_edges[i + 1024].from_symbol,
                format!("outer_{i}")
            );
            assert_eq!(response.inferred_edges[i + 1024].detail, "hop2");
        }
    }

    #[test]
    fn symbols_with_paths_scope_to_named_symbol_while_paths_only_stays_file_wide() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let snap = scoped_impact_fixture(root);

        let scoped = impact_targets(root, snap.clone(), &["alpha"], &["src/a.rs"]);
        assert!(scoped.iter().any(|e| e == "use_alpha->alpha"), "{scoped:?}");
        assert!(!scoped.iter().any(|e| e.ends_with("->beta")), "{scoped:?}");

        let file_wide = impact_targets(root, snap.clone(), &[], &["src/a.rs"]);
        assert!(
            file_wide.iter().any(|e| e == "use_alpha->alpha"),
            "{file_wide:?}"
        );
        assert!(
            file_wide.iter().any(|e| e == "use_beta->beta"),
            "{file_wide:?}"
        );

        for paths in [&["src"][..], &["src/does_not_exist"], &["src/b.rs"]] {
            let t = impact_targets(root, snap.clone(), &["alpha"], paths);
            assert!(t.iter().any(|e| e == "use_alpha->alpha"), "{paths:?} {t:?}");
            if paths == ["src"] {
                assert!(!t.iter().any(|e| e.ends_with("->beta")), "{t:?}");
            }
        }

        let private = impact_targets(root, snap, &["S::helper"], &[]);
        assert!(
            private.iter().any(|e| e == "S::run->S::helper"),
            "{private:?}"
        );
    }

    #[test]
    fn impact_combines_two_hop_callers_dynamic_candidates_cochange_sql_slice_and_checks() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::create_dir_all(root.join("migrations")).unwrap();

        git(root, &["init", "-q"]);
        git(root, &["config", "user.name", "T"]);
        git(root, &["config", "user.email", "t@t"]);

        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"impact_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            root.join("src/lib.rs"),
            "pub mod dto;\npub mod service;\npub mod api;\n",
        )
        .unwrap();
        fs::write(
            root.join("src/dto.rs"),
            r#"pub trait Validator {
    fn validate(&self) -> bool;
}

pub fn normalize_order(raw: i64) -> i64 {
    if raw < 0 {
        return 0;
    }
    let clean = raw + 1;
    clean
}
"#,
        )
        .unwrap();
        fs::write(
            root.join("src/service.rs"),
            r#"use crate::dto::{Validator, normalize_order};

pub struct OrderCheck;
impl Validator for OrderCheck {
    fn validate(&self) -> bool { true }
}

pub fn process_order(raw: i64) -> i64 {
    normalize_order(raw) * 2
}
"#,
        )
        .unwrap();
        fs::write(
            root.join("src/api.rs"),
            r#"use crate::service::process_order;

pub fn handle_http(raw: i64) -> i64 {
    process_order(raw)
}
"#,
        )
        .unwrap();
        fs::write(
            root.join("tests/order_integration.rs"),
            "#[test]\nfn checks_order_flow() { let _ = impact_demo::service::process_order(5); }\n",
        )
        .unwrap();

        // 3 co-change commits pairing src/dto.rs with migrations/orders.sql
        for rev in 1..=3 {
            fs::write(
                root.join("migrations/orders.sql"),
                format!("-- rev {rev}\nCREATE TABLE IF NOT EXISTS orders(id INT);\n"),
            )
            .unwrap();
            let mut dto_src = fs::read_to_string(root.join("src/dto.rs")).unwrap();
            dto_src.push_str(&format!("// rev {rev}\n"));
            fs::write(root.join("src/dto.rs"), dto_src).unwrap();
            git(root, &["add", "."]);
            git(root, &["commit", "-q", "-m", &format!("rev {rev}")]);
        }

        let snap = index_rust_worktree_with_ra_bin(root, "wt-impact", Some("/no-ra")).unwrap();
        let resp = analyze_impact(ImpactInput {
            worktree_root: root,
            snapshots: &[snap],
            prev_exports: &[],
            symbols: &["normalize_order".to_string(), "Validator".to_string()],
            paths: &["src/dto.rs".to_string()],
            line: Some(10),
            var: Some("clean"),
        })
        .unwrap();

        // Strict separation: syntax fallback & co-change are in `inferred_edges`, NOT `exact_edges`
        assert!(resp.exact_edges.is_empty());
        // 1-hop caller: service::process_order -> normalize_order
        assert!(
            resp.inferred_edges
                .iter()
                .any(|e| e.from_file == "src/service.rs" && e.to_symbol == "normalize_order"),
            "expected 1-hop caller in inferred_edges: {:?}",
            resp.inferred_edges
        );
        // 2-hop caller: api::handle_http -> process_order
        assert!(
            resp.inferred_edges
                .iter()
                .any(|e| e.from_file == "src/api.rs" && e.to_symbol == "process_order"),
            "expected 2-hop caller in inferred_edges: {:?}",
            resp.inferred_edges
        );
        // Dynamic candidate: OrderCheck implements Validator
        assert!(
            resp.dynamic_candidates
                .iter()
                .any(|e| e.from_symbol == "OrderCheck" && e.to_symbol == "Validator"),
            "expected dynamic candidate for Validator impl: {:?}",
            resp.dynamic_candidates
        );
        // Co-change: migrations/orders.sql
        assert!(
            resp.co_changes
                .iter()
                .any(|c| c.co_file == "migrations/orders.sql"
                    && c.support >= 3
                    && c.confidence >= 0.75),
            "expected migrations/orders.sql co-change: {:?}",
            resp.co_changes
        );
        // Backward slice preserved early return & clean
        let sl = resp.slice.expect("expected backward slice");
        let sl_lines: HashSet<usize> = sl.lines.iter().map(|l| l.line).collect();
        assert!(
            sl_lines.contains(&6)
                && sl_lines.contains(&7)
                && sl_lines.contains(&9)
                && sl_lines.contains(&10)
        );
        // Affected test & suggested checks (typecheck + lint + test + schema_sync)
        assert!(
            resp.affected_tests
                .iter()
                .any(|t| t == "tests/order_integration.rs")
        );
        assert!(resp.suggested_checks.iter().any(|c| c.kind == "typecheck"));
        assert!(resp.suggested_checks.iter().any(|c| c.kind == "lint"));
        assert!(
            resp.suggested_checks
                .iter()
                .any(|c| c.kind == "test" && c.target == "tests/order_integration.rs")
        );
        assert!(
            resp.suggested_checks
                .iter()
                .any(|c| c.kind == "schema_sync" && c.target == "migrations/orders.sql")
        );
    }

    #[test]
    fn impact_qualified_method_a_run_excludes_b_run_and_same_name_cross_file_exports() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"qual_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            root.join("src/lib.rs"),
            "pub mod a;\npub mod b;\npub mod callers;\n",
        )
        .unwrap();
        fs::write(
            root.join("src/a.rs"),
            "pub struct A;\nimpl A { pub fn run() -> i32 { 1 } }\n",
        )
        .unwrap();
        fs::write(
            root.join("src/b.rs"),
            "pub struct B;\nimpl B { pub fn run() -> i32 { 2 } }\n",
        )
        .unwrap();
        fs::write(
            root.join("src/callers.rs"),
            "use crate::a::A;\nuse crate::b::B;\npub fn use_a() -> i32 { A::run() }\npub fn use_b() -> i32 { B::run() }\n",
        )
        .unwrap();

        let snap = index_rust_worktree_with_ra_bin(root, "wt-qual", Some("/no-ra")).unwrap();
        let resp = analyze_impact(ImpactInput {
            worktree_root: root,
            snapshots: &[snap],
            prev_exports: &[],
            symbols: &["A::run".to_string()],
            paths: &[],
            line: None,
            var: None,
        })
        .unwrap();

        let all: Vec<&SemanticEdge> = resp
            .exact_edges
            .iter()
            .chain(resp.inferred_edges.iter())
            .collect();
        assert!(
            all.iter()
                .any(|e| e.from_symbol == "use_a" && e.to_symbol == "A::run"),
            "expected caller use_a -> A::run, got: {all:?}"
        );
        assert!(
            !all.iter()
                .any(|e| e.from_symbol == "use_b" || e.to_symbol == "B::run"),
            "querying A::run must NEVER include B::run or use_b, got: {all:?}"
        );

        // Same-name TS exports across separate NodeNext files must never cross-bleed
        let ts_dir = tempdir().unwrap();
        let ts_root = ts_dir.path();
        fs::create_dir_all(ts_root.join("esm")).unwrap();
        fs::create_dir_all(ts_root.join("common")).unwrap();
        fs::write(
            ts_root.join("tsconfig.json"),
            r#"{"compilerOptions":{"module":"NodeNext","moduleResolution":"NodeNext","noEmit":true}}"#,
        )
        .unwrap();
        fs::write(
            ts_root.join("esm/main.mts"),
            "import { p } from \"./cost.mjs\";\nexport function esmTotal() { return p(); }\n",
        )
        .unwrap();
        fs::write(
            ts_root.join("esm/cost.mts"),
            "export function p() { return 2; }\n",
        )
        .unwrap();
        fs::write(
            ts_root.join("common/main.cts"),
            "import { p } from \"./cost.cjs\";\nexport function commonTotal() { return p(); }\n",
        )
        .unwrap();
        fs::write(
            ts_root.join("common/cost.cts"),
            "export function p() { return 3; }\n",
        )
        .unwrap();

        let ts_snap = crate::semantic_ts::index_typescript_worktree(ts_root, "wt-ts-nn").unwrap();
        let cjs_impact = analyze_impact(ImpactInput {
            worktree_root: ts_root,
            snapshots: &[ts_snap],
            prev_exports: &[],
            symbols: &[],
            paths: &["common/cost.cts".to_string()],
            line: None,
            var: None,
        })
        .unwrap();
        let cjs_edges: Vec<&SemanticEdge> = cjs_impact
            .exact_edges
            .iter()
            .chain(cjs_impact.inferred_edges.iter())
            .collect();
        assert!(
            cjs_edges
                .iter()
                .any(|e| e.from_file == "common/main.cts" && e.to_file == "common/cost.cts"),
            "expected common/main.cts -> common/cost.cts, got: {cjs_edges:?}"
        );
        assert!(
            !cjs_edges
                .iter()
                .any(|e| e.from_file == "esm/main.mts" || e.to_file == "esm/cost.mts"),
            "common/cost.cts impact must NOT bleed esm/main.mts -> esm/cost.mts: {cjs_edges:?}"
        );
    }

    #[test]
    fn path_in_scope_zero_alloc_and_reverse_index_handle_large_graph_and_duplicate_inputs() {
        assert!(path_in_scope("src/dto.rs", "src/dto.rs"));
        assert!(path_in_scope("src", "src/dto.rs"));
        assert!(path_in_scope("src/", "src/dto.rs"));
        assert!(!path_in_scope("src", "src2/dto.rs"));
        assert!(path_in_scope("/", "/foo"));
        assert!(!path_in_scope("/", "foo"));
        assert!(path_in_scope("", ""));
        assert!(!path_in_scope("", "foo"));

        let dir = tempdir().unwrap();
        let root = dir.path();
        let mut edges = Vec::with_capacity(5005);
        for i in 0..5000 {
            edges.push(SemanticEdge {
                from_file: format!("src/noise_{i}.rs"),
                from_symbol: format!("noise_fn_{i}"),
                from_line: 1,
                to_file: format!("src/other_{i}.rs"),
                to_symbol: format!("other_fn_{i}"),
                to_line: 1,
                kind: EdgeKind::Calls,
                source: EdgeSource::SyntaxInferred,
                detail: String::new(),
            });
        }
        edges.push(SemanticEdge {
            from_file: "src/service.rs".into(),
            from_symbol: "handle_req".into(),
            from_line: 10,
            to_file: "pkg_a/core.rs".into(),
            to_symbol: "Runner::exec".into(),
            to_line: 3,
            kind: EdgeKind::Calls,
            source: EdgeSource::SyntaxInferred,
            detail: String::new(),
        });
        edges.push(SemanticEdge {
            from_file: "src/api.rs".into(),
            from_symbol: "main_route".into(),
            from_line: 20,
            to_file: "src/service.rs".into(),
            to_symbol: "handle_req".into(),
            to_line: 10,
            kind: EdgeKind::Calls,
            source: EdgeSource::SyntaxInferred,
            detail: String::new(),
        });
        edges.push(SemanticEdge {
            from_file: "src/impls.rs".into(),
            from_symbol: "FastRunner".into(),
            from_line: 5,
            to_file: "pkg_a/core.rs".into(),
            to_symbol: "Runner".into(),
            to_line: 1,
            kind: EdgeKind::ImplementsTrait,
            source: EdgeSource::SyntaxInferred,
            detail: String::new(),
        });
        edges.push(SemanticEdge {
            from_file: "pkg_b/caller.rs".into(),
            from_symbol: "other_call".into(),
            from_line: 8,
            to_file: "pkg_b/core.rs".into(),
            to_symbol: "Runner::exec".into(),
            to_line: 3,
            kind: EdgeKind::Calls,
            source: EdgeSource::SyntaxInferred,
            detail: String::new(),
        });

        let snap = SemanticIndexSnapshot {
            worktree_id: "wt-rev".into(),
            lang: "rust".into(),
            config_hash: "c".into(),
            tree_stamp: "t".into(),
            edges,
            exports: vec![],
        };

        let resp = analyze_impact(ImpactInput {
            worktree_root: root,
            snapshots: &[snap],
            prev_exports: &[],
            symbols: &["Runner::exec".into(), "Runner::exec".into()],
            paths: &["pkg_a/".into(), "./pkg_a/".into(), "pkg_a/".into()],
            line: None,
            var: None,
        })
        .unwrap();

        assert!(
            resp.inferred_edges
                .iter()
                .any(|e| e.from_file == "src/service.rs" && e.to_symbol == "Runner::exec"),
            "missing 1-hop caller: {:?}",
            resp.inferred_edges
        );
        assert!(
            resp.inferred_edges
                .iter()
                .any(|e| e.from_file == "src/api.rs" && e.to_symbol == "handle_req"),
            "missing 2-hop caller: {:?}",
            resp.inferred_edges
        );
        assert!(
            resp.dynamic_candidates
                .iter()
                .any(|e| e.from_symbol == "FastRunner" && e.to_symbol == "Runner"),
            "missing dynamic trait impl candidate: {:?}",
            resp.dynamic_candidates
        );
        assert!(
            !resp
                .inferred_edges
                .iter()
                .any(|e| e.from_file == "pkg_b/caller.rs"),
            "pkg_b caller must be excluded by pkg_a/ scope: {:?}",
            resp.inferred_edges
        );
    }

    #[test]
    fn discovers_java_python_cpp_go_tests_and_suggested_checks() {
        assert!(is_test_path("src/test/java/com/acme/OrderServiceTest.java"));
        assert!(is_test_path("OrderServiceTests.java"));
        assert!(is_test_path("pkg/test_billing.py"));
        assert!(is_test_path("pkg/billing_test.py"));
        assert!(is_test_path("src/engine_unittest.cpp"));
        assert!(is_test_path("internal/order/service_test.go"));
        assert!(!is_test_path("src/main/java/com/acme/OrderService.java"));

        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join("pom.xml"), "<project></project>\n").unwrap();
        fs::create_dir_all(root.join("src/main/java/com/acme")).unwrap();
        fs::create_dir_all(root.join("src/test/java/com/acme")).unwrap();
        fs::write(
            root.join("src/main/java/com/acme/OrderService.java"),
            "package com.acme;\npublic class OrderService { public int calc(int x) { return x + 1; } }\n",
        )
        .unwrap();
        fs::write(
            root.join("src/test/java/com/acme/OrderServiceTest.java"),
            "package com.acme;\nclass OrderServiceTest { void ok() { new OrderService().calc(1); } }\n",
        )
        .unwrap();

        let snap = crate::semantic_java::index_java_worktree(root, "wt-java-imp").unwrap();
        let resp = analyze_impact(ImpactInput {
            worktree_root: root,
            snapshots: &[snap],
            prev_exports: &[],
            symbols: &["OrderService::calc".into()],
            paths: &["src/main/java/com/acme/OrderService.java".into()],
            line: None,
            var: None,
        })
        .unwrap();
        assert!(
            resp.affected_tests
                .iter()
                .any(|t| t == "src/test/java/com/acme/OrderServiceTest.java"),
            "missing Java test: {:?}",
            resp.affected_tests
        );
        assert!(
            resp.suggested_checks
                .iter()
                .any(|c| c.command.as_deref() == Some("mvn -B test -Dtest=OrderServiceTest")),
            "missing Maven targeted check: {:?}",
            resp.suggested_checks
        );
    }
}
