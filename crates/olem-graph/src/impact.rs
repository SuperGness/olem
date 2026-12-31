use crate::semantic_ts::{TS_EXTENSIONS, is_ts_source_file};
use anyhow::Result;
use memchr::memmem::Finder;
use olem_proto::aho_corasick::MultiPatternMatcher;
use olem_proto::impact_query::{
    SymbolQueries, first_hop, matching_trait_edges, normalized_targets, path_in_scope,
    second_hop_edges,
};
use olem_proto::proc_exec::{JavaRunner, quote_shell_arg};
use olem_proto::{
    CsrSemanticGraph, DecodedFile, EdgeKind, EdgeSource, ExportedSymbolSig, GrammarId,
    ImpactResponse, SemanticEdge, SemanticIndexSnapshot, SuggestedCheck, norm_rel_path,
    norm_rel_path_cow, symbol_tail_name,
};
use rayon::prelude::*;
use std::borrow::Borrow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use crate::cochange::compute_cochanges_with_warnings;
use crate::search::{WalkedFileEntry, collect_walk_files_cached, try_load_search_text};
use crate::semantic_rust::{diff_exported_signatures_matching, test_targets};
use crate::slice::backward_slice;

pub struct ImpactInput<'a, S = SemanticIndexSnapshot> {
    pub worktree_root: &'a Path,
    pub snapshots: &'a [S],
    pub prev_exports: &'a [ExportedSymbolSig],
    pub symbols: &'a [String],
    pub paths: &'a [String],
    pub line: Option<usize>,
    pub var: Option<&'a str>,
}

/// Includes support code under test directories as well as runnable tests.
pub fn is_test_path(rel: &str) -> bool {
    let lower = crate::map::lowercase(rel);
    if rel.ends_with("IT.java") || lower.ends_with(".spec.tsx") {
        return true;
    }
    if !lower.contains("test") {
        return crate::map::is_spec_file(&lower);
    }
    if crate::map::has_test_marker(&lower)
        || lower.starts_with("test_")
        || lower.starts_with("src/test/")
        || lower.contains("/src/test/")
    {
        return true;
    }
    let Some((stem, ext)) = lower.rsplit_once('.') else {
        return false;
    };
    let named_test = || {
        stem.ends_with("_test")
            || stem
                .rsplit(['/', '\\'])
                .next()
                .unwrap()
                .starts_with("test_")
    };
    match ext {
        "java" => {
            rel.ends_with("Test.java")
                || rel.ends_with("Tests.java")
                || (rel.ends_with(".java")
                    && rel.rsplit(['/', '\\']).next().unwrap().starts_with("Test"))
        }
        "gd" => named_test() || lower.starts_with("test/") || lower.contains("/test/"),
        "c" | "cxx" | "py" => named_test(),
        "cc" | "cpp" => named_test() || stem.ends_with("_unittest"),
        "go" => stem.ends_with("_test"),
        _ => false,
    }
}

// Test support modules belong to the test tree for call filtering, but pytest
// collects files by basename, including tests outside a tests/ directory.
pub(crate) fn is_test_target(rel: &str) -> bool {
    if rel.ends_with(".py") {
        let name = rel.rsplit(['/', '\\']).next().unwrap();
        name.starts_with("test_") || name.ends_with("_test.py")
    } else {
        is_test_path(rel)
    }
}

fn is_schema_or_migration_path(rel: &str) -> bool {
    let path = crate::map::lowercase(rel);
    [".sql", ".prisma", ".proto", ".graphql"]
        .iter()
        .any(|s| path.ends_with(s))
        || path.contains("migration")
        || path.contains("schema")
}

fn has_rust_inline_tests(abs_path: &Path) -> Result<bool> {
    let text = String::from_utf8(olem_proto::read_regular_file(abs_path)?)?;
    Ok(crate::search::has_rust_test_item(&text))
}

fn discover_affected_tests(
    canon_root: &Path,
    touched_files: &BTreeSet<String>,
    touched_symbols: &BTreeSet<&str>,
    paths_only: bool,
    rust: Option<&crate::SourceVersions>,
    typescript: Option<&crate::SourceVersions>,
    response: &mut ImpactResponse,
) -> Vec<String> {
    let search = response.test_search.insert(olem_proto::TestSearch {
        max_caller_hops: 2,
        incomplete_files: 0,
        walk_failed: false,
        no_search_terms: false,
    });
    let warnings = &mut response.warnings;
    let mut first_error = None;
    let mut found: BTreeSet<String> = BTreeSet::new();

    // 1. Any directly touched file that is itself a test file or contains Rust `#[test]`
    let mut rs_candidates: Vec<&String> = Vec::new();
    for rel in touched_files {
        if is_test_target(rel) {
            found.insert(rel.clone());
        } else if rel.ends_with(".rs") {
            rs_candidates.push(rel);
        }
    }
    let inline = |&rel: &&String| match has_rust_inline_tests(&canon_root.join(rel)) {
        Ok(true) => Some(Ok(format!("{rel} (inline unit tests)"))),
        Ok(false) => None,
        Err(err) => Some(Err(format!(
            "affected test discovery incomplete: path={rel} error={err}"
        ))),
    };
    let inline_tests: Vec<_> = if rs_candidates.len() >= 16 {
        rs_candidates.par_iter().filter_map(inline).collect()
    } else {
        rs_candidates.iter().filter_map(inline).collect()
    };
    for result in inline_tests {
        match result {
            Ok(path) => {
                found.insert(path);
            }
            Err(err) => {
                search.incomplete_files += 1;
                first_error.get_or_insert(err);
            }
        }
    }

    if let Some(err) = first_error {
        warnings.push(err);
    }
    let names: HashSet<_> = touched_symbols
        .iter()
        .map(|s| symbol_tail_name(s))
        .filter(|s| !s.is_empty() && !s.starts_with('<'))
        .collect();
    let mut needles = names.clone();
    let mut modules = HashSet::new();
    for f in touched_files {
        let Some(stem) = Path::new(f).file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if stem.len() >= 3 && !matches!(stem, "lib" | "mod" | "main" | "index") {
            needles.insert(stem);
        }
        if paths_only && is_ts_source_file(f) {
            let stem = stem.strip_suffix(".d").unwrap_or(stem);
            if stem == "index" {
                // Directory imports such as './' need not mention any name.
                modules.extend(["import", "export", "require"]);
            } else if !stem.is_empty() {
                modules.insert(stem);
            }
        }
    }
    if needles.is_empty() && modules.is_empty() {
        search.no_search_terms = true;
        return found.into_iter().collect();
    }

    let walked = match collect_walk_files_cached(canon_root) {
        Ok(files) => files,
        Err(err) => {
            search.walk_failed = true;
            warnings.push(format!("affected test discovery incomplete: {err}"));
            return found.into_iter().collect();
        }
    };

    let tsconfig =
        std::sync::LazyLock::new(|| {
            match crate::semantic_ts::try_load_tsconfig_resolved(canon_root) {
                Ok(config) => (config, None),
                Err(error) => (crate::semantic_ts::TsConfigResolved::default(), Some(error)),
            }
        });
    let has_ts_target = touched_files.iter().any(|rel| is_ts_source_file(rel));
    let known = std::sync::LazyLock::new(|| {
        walked
            .iter()
            .filter(|e| is_ts_source_file(&e.rel_path))
            .map(|e| norm_rel_path(&e.rel_path))
            .collect::<HashSet<_>>()
    });
    if !modules.is_empty() {
        // Exact aliases are cheap to resolve once. Common wildcard mappings
        // such as @/* -> src/* already preserve the target module name.
        let tsconfig = &tsconfig.0;
        for (alias, targets) in &tsconfig.paths {
            if !alias.contains('*') && !alias.is_empty() {
                if crate::semantic_ts::resolve_ts_module_specifier("", alias, tsconfig, &known)
                    .is_some_and(|(path, _)| touched_files.contains(&path))
                {
                    modules.insert(alias);
                }
            } else if !targets
                .iter()
                .all(|target| target == "*" || target.ends_with("/*"))
            {
                let fixed = alias.split('*').max_by_key(|s| s.len()).unwrap();
                if fixed.is_empty() {
                    modules.extend(["import", "export", "require"]);
                } else {
                    modules.insert(fixed);
                }
            }
        }
    }
    let candidates = crate::trigram::query_literal_files(
        canon_root,
        &walked,
        needles.union(&modules).copied(),
        None,
    );
    let needle_matcher = NameMatcher::new(&needles);
    let symbol_matcher = (names.len() != needles.len()).then(|| NameMatcher::new(&names));
    let module_matcher = (!modules.is_empty()).then(|| NameMatcher::new(&modules));
    let matching_test = |entry: &WalkedFileEntry| {
        let rel = norm_rel_path_cow(&entry.rel_path);
        if !is_test_target(&rel) || found.contains(rel.as_ref()) {
            return None;
        }
        let module_import = is_ts_source_file(&rel) && !touched_files.is_empty();
        let matcher = if module_import {
            module_matcher.as_ref().unwrap_or(&needle_matcher)
        } else {
            &needle_matcher
        };
        match try_load_search_text(&entry.abs_path) {
            Ok(Some(text)) if matcher.is_match(&text) => {
                // A filename stem alone links a Rust test only through a use
                // declaration. A fresh, syntax-checked file needs no other scan.
                if entry.grammar == GrammarId::Rust
                    && let Some(sources) = rust
                    && let Some(symbols) = &symbol_matcher
                    && !symbols.is_match(&text)
                    && !matcher.possible_rust_import(&text)
                    && sources.contains(&rel, &text)
                {
                    return None;
                }
                // With no JS/TS targets, no import can resolve to a touched
                // module. The only remaining question is syntax completeness.
                if module_import
                    && !has_ts_target
                    && typescript.is_some_and(|files| files.contains(&rel, &text))
                {
                    return None;
                }
                let (linked, complete) = if module_import {
                    let matched = |specifier: &str| {
                        has_ts_target
                            && crate::semantic_ts::resolve_ts_module_specifier(
                                &rel,
                                specifier,
                                &tsconfig.0,
                                &known,
                            )
                            .is_some_and(|(path, _)| touched_files.contains(&path))
                    };
                    crate::semantic_ts::test_imports(
                        entry.grammar,
                        &text,
                        (!paths_only).then_some(&names),
                        matched,
                    )
                } else {
                    let mut linked = false;
                    let complete =
                        code_references(entry.grammar, &text, matcher, |name, _, import| {
                            linked |= import || names.contains(name);
                        });
                    (linked, complete)
                };
                // A recoverable parser error can still yield positive evidence.
                (linked || !complete)
                    .then(|| Ok((rel.into_owned(), module_import, linked, complete)))
            }
            Err(err) => Some(Err(format!(
                "affected test discovery incomplete: path={rel} error={err}"
            ))),
            Ok(None) => Some(Err(format!(
                "affected test discovery incomplete: binary or oversized file {rel}"
            ))),
            Ok(Some(_)) => None,
        }
    };
    let matched: Vec<_> = if let Some(indexed) = candidates {
        let mut skipped = indexed
            .skipped_root_ids()
            .map(|idx| walked[idx].rel_path.as_str())
            .filter(|rel| is_test_target(rel) && !found.contains(*rel));
        if let Some(path) = skipped.next() {
            search.incomplete_files += 1 + skipped.count();
            warnings.push(format!(
                "affected test discovery incomplete: binary or oversized file {path}"
            ));
        }
        indexed
            .hits
            .par_iter()
            .filter_map(|&(idx, _)| matching_test(&walked[idx]))
            .collect()
    } else {
        walked.par_iter().filter_map(matching_test).collect()
    };
    if let Some((_, Some(error))) = std::sync::LazyLock::get(&tsconfig) {
        search.incomplete_files += 1;
        warnings.push(format!(
            "affected test discovery incomplete: stage=tsconfig_read root={} error={error:#}",
            canon_root.display()
        ));
    }
    let mut first_error = None;
    for result in matched {
        match result {
            Ok((path, module_import, linked, complete)) => {
                if !complete {
                    search.incomplete_files += 1;
                }
                if linked {
                    if module_import {
                        response.test_imports.push(path.clone());
                    }
                    found.insert(path);
                }
            }
            Err(err) => {
                search.incomplete_files += 1;
                first_error.get_or_insert(err);
            }
        }
    }
    if let Some(err) = first_error {
        warnings.push(err);
    }
    found.into_iter().collect()
}

/// Combines 1-hop & 2-hop static callers (partitioning exact vs inferred), dynamic dispatch
/// candidates (trait/interface impls), Git historical co-change coupling, exported signature diffs,
/// optional intra-procedural backward slice, affected tests, and structured `suggested_checks`.
pub fn analyze_impact(input: ImpactInput<'_>) -> Result<ImpactResponse> {
    analyze_impact_inner(input, None, &[])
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
        ImpactInput {
            worktree_root,
            snapshots,
            prev_exports,
            symbols,
            paths,
            line,
            var,
        },
        None,
        &[],
    )
}

/// Analyze a shared snapshot with the reverse indices built for that snapshot.
pub fn analyze_impact_shared_with_csr(
    input: ImpactInput<'_, Arc<SemanticIndexSnapshot>>,
    csr: &CsrSemanticGraph,
    versions: &[crate::SourceVersions],
) -> Result<ImpactResponse> {
    analyze_impact_inner(input, Some(csr), versions)
}

fn analyze_impact_inner<S: Borrow<SemanticIndexSnapshot>>(
    input: ImpactInput<'_, S>,
    cached_csr: Option<&CsrSemanticGraph>,
    versions: &[crate::SourceVersions],
) -> Result<ImpactResponse> {
    let checked = |lang| {
        versions.iter().find(|files| {
            files.lang == lang && input.snapshots.iter().any(|s| files.matches(s.borrow()))
        })
    };
    let rust = checked("rust");
    let typescript = checked("typescript");
    let ImpactInput {
        worktree_root,
        snapshots,
        prev_exports,
        symbols,
        paths,
        line,
        var,
    } = input;
    anyhow::ensure!(
        line != Some(0),
        "[E_INVALID_LINE] line starts at 1, or omit it to skip slicing"
    );
    let t0 = Instant::now();
    let canon_root =
        fs::canonicalize(worktree_root).unwrap_or_else(|_| worktree_root.to_path_buf());
    let target_paths = normalized_targets(paths);

    let owned_csr;
    let csr = if let Some(csr) = cached_csr {
        csr
    } else {
        owned_csr = CsrSemanticGraph::from_snapshots(snapshots.iter().map(Borrow::borrow));
        &owned_csr
    };
    let mut response = ImpactResponse::default();
    let mut seen = vec![0u64; csr.edges.len().div_ceil(64)];
    let mut add_edge = |out: &mut ImpactResponse, idx: usize, second_hop: bool| {
        let mask = 1u64 << (idx % 64);
        let word = &mut seen[idx / 64];
        if *word & mask != 0 {
            return;
        }
        *word |= mask;
        let mut edge = csr.materialize_edge(idx);
        if edge.unresolved_reason().is_some() {
            edge.source = EdgeSource::DynamicCandidate;
        }
        if edge.detail.is_empty() {
            edge.detail
                .push_str(if second_hop { "hop2" } else { "hop1" });
        } else if second_hop {
            edge.detail.insert_str(0, "hop2|");
        }
        if edge.source == EdgeSource::DynamicCandidate {
            out.dynamic_candidates.push(edge);
        } else if edge.source.is_exact() {
            out.exact_edges.push(edge);
        } else {
            out.inferred_edges.push(edge);
        }
    };
    let mut implementations = HashSet::new();
    let mut add_implementation = |out: &mut ImpactResponse, idx: usize, direct: bool| {
        let e = csr.edges[idx];
        if !implementations.insert((e.from_file, e.from_sym, e.from_line, e.to_file, e.to_sym)) {
            return;
        }
        let mut edge = csr.materialize_edge(idx);
        edge.source = EdgeSource::DynamicCandidate;
        edge.detail = if !direct {
            format!(
                "dynamic_dispatch_candidate:{} implements {}",
                edge.from_symbol, edge.to_symbol
            )
        } else if edge.detail.is_empty() {
            format!("dynamic_impl:{}->{}", edge.from_symbol, edge.to_symbol)
        } else {
            format!("dynamic_impl|{}", edge.detail)
        };
        out.dynamic_candidates.push(edge);
    };

    let first = first_hop(csr, &target_paths, symbols);
    let target_symbols = &first.queries.names;
    let slice_path = target_paths
        .first()
        .map(String::as_str)
        .or_else(|| first.files.first().copied());
    let mut files = first.files;
    let mut symbols = first.symbols;
    symbols.extend(target_symbols.iter().copied());
    let mut callers = BTreeSet::new();
    let mut traits = SymbolQueries::default();
    for eid in first.edges {
        let idx = eid as usize;
        let e = csr.edges[idx];
        if e.unresolved_call(&csr.arena) {
            add_edge(&mut response, idx, false);
            continue;
        }
        if e.kind() == EdgeKind::ImplementsTrait {
            traits.insert(csr.arena.sym_str(e.to_sym));
            add_implementation(&mut response, idx, true);
        }
        let file = csr.arena.file_str(e.from_file);
        if e.source() != EdgeSource::DynamicCandidate {
            callers.insert((file, csr.arena.sym_str(e.from_sym)));
        }
        files.insert(file);
        add_edge(&mut response, idx, false);
    }
    if csr.has_implementations {
        for &symbol in &symbols {
            traits.insert_trait_target(symbol);
        }
        for eid in matching_trait_edges(csr, &traits) {
            let idx = eid as usize;
            files.insert(csr.arena.file_str(csr.edges[idx].from_file));
            add_implementation(&mut response, idx, false);
        }
    }
    for eid in second_hop_edges(csr, callers.iter().copied()) {
        add_edge(&mut response, eid as usize, true);
    }
    symbols.extend(callers.into_iter().map(|(_, symbol)| symbol));

    // Historical pairs include targets and direct callers, not second-hop files.
    let cochange_targets: Vec<_> = files.into_iter().map(str::to_owned).collect();
    response.co_changes =
        compute_cochanges_with_warnings(worktree_root, &cochange_targets, &mut response.warnings)?;
    for cc in &response.co_changes {
        response.inferred_edges.push(SemanticEdge::new(
            (cc.co_file.clone(), format!("co_change({})", cc.co_file), 1),
            (cc.target_file.clone(), cc.target_file.clone(), 1),
            EdgeKind::References,
            cc.source,
            format!(
                "support={}/{}, confidence={:.2}",
                cc.support, cc.total_target_commits, cc.confidence
            ),
        ));
    }

    if !prev_exports.is_empty() {
        let target_path_set: HashSet<_> = target_paths
            .iter()
            .map(|p| p.trim_end_matches('/'))
            .collect();
        let in_scope =
            |file: &str| target_paths.is_empty() || path_in_scope(&target_path_set, file);
        let exports: Vec<_> = snapshots
            .iter()
            .flat_map(|s| s.borrow().exports.iter())
            .collect();
        response.signature_changes =
            diff_exported_signatures_matching(prev_exports, &exports, |file, symbol| {
                let file = norm_rel_path_cow(file);
                in_scope(&file)
                    && (!first.queries.has_symbols()
                        || first.queries.matches_signature(&csr.arena, &file, symbol))
            });
    }
    if let Some(line) = line {
        match slice_path {
            Some(path) => match impact_slice(&canon_root, path, line, var) {
                Ok(slice) => response.slice = Some(slice),
                Err(err) => response
                    .warnings
                    .push(format!("no backward slice for {path}:{line}: {err:#}")),
            },
            None => response.warnings.push(format!(
                "no backward slice for line {line}: specify a source path"
            )),
        }
    }
    let mut touched: BTreeSet<_> = cochange_targets.into_iter().collect();
    for edge in response.exact_edges.iter().chain(&response.inferred_edges) {
        if !edge.source.is_co_change() && !touched.contains(&edge.from_file) {
            // Materialized CSR file names are already normalized.
            touched.insert(edge.from_file.clone());
        }
    }
    if first.queries.has_symbols() || !target_paths.is_empty() {
        response.affected_tests = discover_affected_tests(
            &canon_root,
            &touched,
            &symbols,
            !first.queries.has_symbols(),
            rust,
            typescript,
            &mut response,
        );
    }
    response.suggested_checks = build_offline_suggested_checks(
        worktree_root,
        &touched,
        &response.affected_tests,
        &response.co_changes,
        &mut response.warnings,
    );
    if let Err(err) = audit_unresolved_lexical_callsites(
        &canon_root,
        target_symbols,
        &touched,
        csr,
        rust,
        &mut response,
    ) {
        response
            .warnings
            .push(format!("lexical audit incomplete: {err:#}"));
    }
    let mut analysis = crate::calls::impact_analysis(
        &csr.arena,
        &first.definitions,
        input.symbols,
        &target_paths,
        &response,
    );
    // A name match for a missing selector does not establish a complete test
    // search. Run this check in the shared path for the host and local worker.
    let secondary_warnings = response.warnings.len();
    for path in &target_paths {
        match fs::metadata(canon_root.join(path)) {
            Ok(meta) if meta.is_file() || meta.is_dir() => continue,
            Ok(_) => {
                analysis.incomplete("not_regular_file");
                response.warnings.push(format!("path '{path}' is not a regular file; callers/tests below are name-based matches only"));
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                analysis.incomplete("path_not_found");
                response.warnings.push(format!("path '{path}' not found in workspace; callers/tests below are name-based matches only"));
            }
            Err(e) => {
                analysis.incomplete("path_unavailable");
                response
                    .warnings
                    .push(format!("cannot inspect '{path}': {e}"));
            }
        }
    }
    // Report invalid selectors before downstream test-discovery diagnostics.
    response.warnings.rotate_left(secondary_warnings);
    response.call_paths = crate::calls::impact_paths(csr, &analysis, &response);
    response.analysis = Some(analysis);
    for issue in snapshots
        .iter()
        .filter_map(|s| s.borrow().parse_issue.as_deref())
    {
        crate::calls::note_parse_issue(&mut response, issue);
    }
    response.duration_ms = t0.elapsed().as_millis() as u64;
    Ok(response)
}

fn impact_slice(
    root: &Path,
    path: &str,
    line: usize,
    var: Option<&str>,
) -> Result<olem_proto::ProgramSlice> {
    let source = fs::canonicalize(root.join(path))?;
    anyhow::ensure!(
        source.starts_with(root) && !crate::search::is_sensitive_path(&source),
        "source unavailable in this workspace"
    );
    let bytes = olem_proto::read_regular_file(&source)?;
    let text = DecodedFile::decode_text(&bytes);
    let mut slice = backward_slice(path, GrammarId::from_path(&source), &text, line, var)?;
    slice.rev = Some(blake3::hash(&bytes).to_hex()[..6].to_string());
    slice
        .total_lines
        .get_or_insert_with(|| text.lines().count());
    Ok(slice)
}

const MAX_LEXICAL_AUDIT_FILES: usize = 32;
const MAX_UNRESOLVED_LEXICAL_HITS: usize = 12;

fn is_high_frequency_symbol_tail(tail: &str) -> bool {
    tail.len() < 3
        || matches!(
            tail,
            "new"
                | "get"
                | "set"
                | "add"
                | "run"
                | "map"
                | "fmt"
                | "from"
                | "into"
                | "next"
                | "iter"
                | "clone"
                | "default"
                | "write"
                | "read"
                | "open"
                | "close"
                | "build"
                | "parse"
                | "len"
                | "push"
                | "insert"
                | "remove"
                | "contains"
                | "unwrap"
                | "expect"
        )
}

fn is_code_grammar_for_lexical_audit(g: GrammarId) -> bool {
    matches!(
        g,
        GrammarId::Rust
            | GrammarId::TypeScript
            | GrammarId::Tsx
            | GrammarId::JavaScript
            | GrammarId::Python
            | GrammarId::Go
            | GrammarId::Java
            | GrammarId::C
            | GrammarId::Cpp
            | GrammarId::Gdscript
            | GrammarId::Php
            | GrammarId::Vue
            | GrammarId::Svelte
    )
}

// A few literal searches can skip most bytes in a file with no matches.
// Keep the single-pass automaton for large sets of names.
enum NameMatcher<'a> {
    Few(Vec<Finder<'a>>),
    Many(&'a HashSet<&'a str>, MultiPatternMatcher),
}

impl<'a> NameMatcher<'a> {
    fn new(names: &'a HashSet<&'a str>) -> Self {
        if names.len() <= 8 && !names.contains("") {
            Self::Few(names.iter().map(Finder::new).collect())
        } else {
            Self::Many(names, MultiPatternMatcher::new(names.iter().copied()))
        }
    }

    fn is_match(&self, text: &str) -> bool {
        match self {
            Self::Few(terms) => terms
                .iter()
                .any(|term| term.find(text.as_bytes()).is_some()),
            Self::Many(_, matcher) => matcher.is_match(text.as_bytes()),
        }
    }

    fn contains(&self, name: &str) -> bool {
        match self {
            Self::Few(terms) => terms.iter().any(|term| term.needle() == name.as_bytes()),
            Self::Many(names, _) => names.contains(name),
        }
    }

    fn possible_rust_import(&self, text: &str) -> bool {
        // Only a standalone use keyword can introduce an import. Comments may
        // contain semicolons, and non-ASCII identifiers need the Rust lexer.
        let word = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
        text.split(';').any(|part| {
            let Some((at, _)) = part.match_indices("use").find(|&(at, _)| {
                !part.as_bytes()[..at].last().is_some_and(word)
                    && !part.as_bytes()[at + 3..].first().is_some_and(word)
            }) else {
                return false;
            };
            let rest = &part[at + 3..];
            rest.contains('/')
                || !rest.is_ascii()
                || rest
                    .split(|c: char| !word(&(c as u8)))
                    .any(|name| self.contains(name))
        })
    }

    fn all_covered(&self, text: &str, known: &HashSet<(usize, &str)>) -> bool {
        let Self::Few(terms) = self else { return false };
        terms.iter().all(|term| {
            let name = std::str::from_utf8(term.needle()).expect("UTF-8 search term");
            let mut line = 1;
            let mut previous = 0;
            term.find_iter(text.as_bytes()).all(|offset| {
                line += memchr::memchr_iter(b'\n', &text.as_bytes()[previous..offset]).count();
                previous = offset;
                known.contains(&(line, name))
            })
        })
    }

    fn sparse_offsets(&self, text: &str) -> Option<Vec<usize>> {
        let Self::Few(terms) = self else { return None };
        let mut offsets = Vec::new();
        for term in terms {
            let mut start = 0;
            while let Some(found) = term.find(&text.as_bytes()[start..]) {
                // Bound both the scratch space and the cost of tree seeks.
                if offsets.len() == 64 {
                    return None;
                }
                let offset = start + found;
                offsets.push(offset);
                // An earlier substring can overlap a complete identifier.
                start = offset + 1;
            }
        }
        offsets.sort_unstable();
        offsets.dedup();
        Some(offsets)
    }

    fn walk<'tree>(
        &self,
        root: tree_sitter::Node<'tree>,
        text: &str,
        mut visit: impl FnMut(tree_sitter::Node<'tree>, u32) -> bool,
    ) {
        let Some(offsets) = self.sparse_offsets(text) else {
            return crate::outline::walk_preorder(root, visit);
        };
        if visit(root, 0) {
            crate::outline::walk_at_offsets(root, offsets, visit);
        }
    }
}

// Graph edges take precedence. For unindexed files, inspect syntax instead of
// counting a matching substring in an object key, comment or quoted example.
fn code_references(
    grammar: GrammarId,
    source: &str,
    names: &NameMatcher<'_>,
    mut visit: impl FnMut(&str, usize, bool),
) -> bool {
    let mut complete = true;
    let mut scan = |grammar, text: &str, offset| {
        let Some(tree) = crate::parse_candidate_tree(grammar, text) else {
            complete = false;
            return;
        };
        complete &= !tree.root_node().has_error();
        names.walk(tree.root_node(), text, |node, _| {
            if !node.is_named() {
                return false;
            }
            if node.child_count() != 0 {
                return true;
            }
            if !node.kind().ends_with("identifier") && node.kind() != "name" {
                return false;
            }
            let name = &text[node.byte_range()];
            if !names.contains(name) {
                return false;
            }
            let mut parent = node.parent();
            while let Some(ancestor) = parent {
                match ancestor.kind() {
                    "import_statement"
                    | "import_from_statement"
                    | "import_declaration"
                    | "use_declaration"
                    | "namespace_use_declaration"
                    | "using_declaration" => {
                        visit(name, offset + node.start_position().row + 1, true);
                        return false;
                    }
                    "function_declarator"
                    | "function_definition"
                    | "function_declaration"
                    | "method_declaration"
                    | "method_definition"
                    | "constructor_declaration"
                    | "class_declaration"
                    | "class_definition"
                    | "function_item"
                    | "function_signature"
                    | "method_signature" => return false,
                    "call"
                    | "call_expression"
                    | "new_expression"
                    | "method_invocation"
                    | "function_call_expression"
                    | "member_call_expression"
                    | "scoped_call_expression"
                    | "object_creation_expression"
                    | "token_tree"
                    | "argument_list"
                    | "expression_statement"
                    | "arguments"
                    | "block"
                    | "statement_block" => break,
                    _ => parent = ancestor.parent(),
                }
            }
            let after = text[node.end_byte()..].trim_start();
            if after.starts_with('(')
                || after.starts_with("::<")
                || (text[..node.start_byte()].trim_end().ends_with("::")
                    && !after.starts_with("::"))
            {
                visit(name, offset + node.start_position().row + 1, false);
            }
            false
        });
    };
    if !matches!(grammar, GrammarId::Vue | GrammarId::Svelte) {
        scan(grammar, source, 0);
        return complete;
    }
    // Script blocks and template expressions have different grammars. Keep
    // source offsets when visiting interpolations, including multi-line ones.
    let (open, close) = if grammar == GrammarId::Vue {
        ("{{", "}}")
    } else {
        ("{", "}")
    };
    let mut start = 0;
    let mut line = 0;
    let mut unknown = false;
    let blocks = crate::outline::extract_sfc_script_blocks(source);
    for block in blocks.iter().map(Some).chain([None]) {
        let end = block.map_or(source.len(), |b| b.body_start_byte);
        let mut template = &source[start..end];
        while let Some((before, rest)) = template.split_once(open) {
            line += memchr::memchr_iter(b'\n', before.as_bytes()).count();
            unknown |= names.is_match(before);
            let Some((expr, after)) = rest.split_once(close) else {
                unknown = true;
                break;
            };
            if names.is_match(expr) {
                scan(GrammarId::TypeScript, expr, line);
            }
            line += memchr::memchr_iter(b'\n', expr.as_bytes()).count();
            template = after;
        }
        unknown |= names.is_match(template);
        if let Some(block) = block {
            let code = &source[block.body_start_byte..block.body_end_byte];
            scan(block.grammar, code, block.start_line_offset);
            start = block.body_end_byte;
            line = block.start_line_offset + memchr::memchr_iter(b'\n', code.as_bytes()).count();
        }
    }
    complete &= !unknown;
    complete
}

fn audit_unresolved_lexical_callsites(
    root: &Path,
    targets: &[&str],
    files: &BTreeSet<String>,
    csr: &CsrSemanticGraph,
    rust: Option<&crate::SourceVersions>,
    response: &mut ImpactResponse,
) -> Result<()> {
    if targets.is_empty() || !files.iter().any(|file| root.join(file).is_file()) {
        return Ok(());
    }
    if !response.exact_edges.is_empty()
        && response.inferred_edges.is_empty()
        && response.dynamic_candidates.is_empty()
        && csr.edges.iter().all(|e| e.source().is_exact())
    {
        return Ok(());
    }

    let tails: HashSet<_> = targets
        .iter()
        .map(|name| symbol_tail_name(name).trim())
        .filter(|tail| !tail.is_empty())
        .collect();
    if tails.is_empty() {
        return Ok(());
    }
    response.lexical_audit_incomplete = true;
    if tails.iter().any(|tail| is_high_frequency_symbol_tail(tail)) {
        return Ok(());
    }

    let walked = collect_walk_files_cached(root)?;
    let candidates =
        crate::trigram::query_literal_files(root, &walked, tails.iter().copied(), None);
    let mut incomplete = false;
    if let Some(idx) = &candidates
        && let Some(skipped) = idx
            .skipped_root_ids()
            .find(|&id| is_code_grammar_for_lexical_audit(walked[id].grammar))
    {
        incomplete = true;
        response.warnings.push(format!(
            "lexical audit incomplete: path={} error=binary or oversized source",
            walked[skipped].rel_path
        ));
    }
    let candidates = candidates.map(|idx| idx.hits);
    if candidates
        .as_ref()
        .is_some_and(|ids| ids.len() > MAX_LEXICAL_AUDIT_FILES * 2)
    {
        return Ok(());
    }

    // One source line can call multiple targets. A known call only rules
    // out lexical candidates for that name, including calls on other types.
    let mut known = HashMap::new();
    let mut cover = |file, line, sym| {
        if line != 0 {
            let tail = symbol_tail_name(csr.arena.sym_str(sym));
            known
                .entry(csr.arena.file_str(file))
                .or_insert_with(HashSet::new)
                .insert((line as usize, tail));
        }
    };
    for &tail in &tails {
        for e in csr.exports_by_tail(tail) {
            cover(e.file, e.line, e.sym);
        }
        for &id in csr.rev_tail_edges_by_name(tail) {
            let e = csr.edges[id as usize];
            cover(e.from_file, e.from_line, e.to_sym);
            cover(e.to_file, e.to_line, e.to_sym);
        }
    }

    let matcher = NameMatcher::new(&tails);
    let mut matched_files = 0;
    let hits = &mut response.unresolved_lexical_hits;
    // Collect only metadata in parallel. Reading and parsing in walk order
    // bounds memory even when many files approach the maximum source size.
    let len = candidates.as_ref().map_or(walked.len(), Vec::len);
    let inspect = |idx: usize| {
        let entry = &walked[candidates.as_ref().map_or(idx, |ids| ids[idx].0)];
        is_code_grammar_for_lexical_audit(entry.grammar)
            .then(|| (entry, fs::metadata(&entry.abs_path)))
    };
    let entries = (0..len).step_by(256).flat_map(|start| {
        let batch = start..(start + 256).min(len);
        if batch.len() < 32 {
            batch.filter_map(inspect).collect::<Vec<_>>()
        } else {
            batch.into_par_iter().filter_map(inspect).collect()
        }
    });
    for (entry, meta) in entries {
        let rel = norm_rel_path_cow(&entry.rel_path);
        let text = match meta
            .and_then(|m| crate::search::load_search_entry_with_meta(&entry.abs_path, m))
        {
            Ok(Some((text, _, _))) => text,
            other => {
                if !incomplete {
                    let reason = other
                        .err()
                        .map_or_else(|| "binary or oversized source".into(), |e| e.to_string());
                    response.warnings.push(format!(
                        "lexical audit incomplete: path={rel} error={reason}"
                    ));
                }
                incomplete = true;
                continue;
            }
        };
        if !matcher.is_match(&text) {
            continue;
        }
        matched_files += 1;
        if matched_files > MAX_LEXICAL_AUDIT_FILES {
            hits.clear();
            return Ok(());
        }
        let covered = known.get(rel.as_ref());
        // The audit only reports (line, name) pairs missing from the graph.
        // Rule out every literal occurrence before avoiding a second parse.
        if entry.grammar == GrammarId::Rust
            && let Some(known) = covered
            && let Some(sources) = rust
            && matcher.all_covered(&text, known)
            && sources.contains(&rel, &text)
        {
            continue;
        }
        let mut lines = BTreeSet::new();
        let complete = code_references(entry.grammar, &text, &matcher, |tail, n, import| {
            if !import && !covered.is_some_and(|set| set.contains(&(n, tail))) {
                lines.insert(n);
            }
        });
        incomplete |= !complete;
        if lines.is_empty() {
            continue;
        }
        for (i, line) in text.lines().enumerate() {
            let n = i + 1;
            if lines.contains(&n) {
                let snippet: String = line.trim().chars().take(96).collect();
                hits.push(format!("{rel}:L{n}: {snippet}"));
                if hits.len() == MAX_UNRESOLVED_LEXICAL_HITS {
                    return Ok(());
                }
            }
        }
    }
    response.lexical_audit_incomplete = incomplete;
    Ok(())
}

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

fn prefix_workdir(rel_dir: &str, cmd: &str) -> String {
    if rel_dir.is_empty() || rel_dir == "." {
        cmd.to_string()
    } else {
        format!("cd {} && {cmd}", quote_shell_arg(rel_dir))
    }
}

fn project_file<'a>(path: &'a str, dir: &str) -> &'a str {
    path.strip_prefix(dir)
        .and_then(|p| p.strip_prefix('/'))
        .unwrap_or(path)
}

struct ProjectTools<'a> {
    root: &'a Path,
    files: HashMap<std::path::PathBuf, bool>,
    packages: HashMap<String, Option<serde_json::Value>>,
    cargo: HashMap<String, Option<test_targets::Package>>,
    bins: HashMap<(String, String), Option<String>>,
    warnings: &'a mut Vec<String>,
}

impl ProjectTools<'_> {
    fn check_file(&mut self, path: std::path::PathBuf) -> bool {
        *self.files.entry(path).or_insert_with_key(|p| p.is_file())
    }

    fn nearest_config(&mut self, file: &str, names: &[&str]) -> Option<(String, String)> {
        let path = norm_rel_path_cow(file);
        for dir in Path::new(path.as_ref()).ancestors().skip(1) {
            let root = self.root.join(dir);
            for &name in names {
                if self.check_file(root.join(name)) {
                    return Some((
                        dir.to_string_lossy().into_owned(),
                        norm_rel_path(&dir.join(name).to_string_lossy()),
                    ));
                }
            }
        }
        None
    }

    fn projects<'a>(
        &mut self,
        files: &'a BTreeSet<String>,
        exts: &[&str],
        configs: &[&str],
    ) -> (BTreeSet<(String, String)>, Vec<&'a str>) {
        let mut found = BTreeSet::new();
        let mut missing = Vec::new();
        for path in files.iter().filter(|p| has_any_ext(p, exts)) {
            if let Some(project) = self.nearest_config(path, configs) {
                found.insert(project);
            } else {
                missing.push(path.as_str());
            }
        }
        if files.is_empty() && self.check_file(self.root.join(configs[0])) {
            found.insert((String::new(), configs[0].to_owned()));
        }
        (found, missing)
    }

    fn local_node_bin(&mut self, dir: &str, bin: &str) -> Option<String> {
        let key = (dir.to_owned(), bin.to_owned());
        if let Some(cached) = self.bins.get(&key) {
            return cached.clone();
        }
        let found = Path::new(dir)
            .ancestors()
            .enumerate()
            .find_map(|(n, parent)| {
                let bin_dir = self.root.join(parent).join("node_modules/.bin");
                let cmd = cfg!(windows) && self.check_file(bin_dir.join(format!("{bin}.cmd")));
                if !cmd && !self.check_file(bin_dir.join(bin)) {
                    return None;
                }
                let prefix = if n == 0 {
                    "./".to_owned()
                } else {
                    "../".repeat(n)
                };
                let rel = format!("{prefix}node_modules/.bin/{bin}");
                Some(if cmd {
                    format!("{}.cmd", rel.replace('/', "\\"))
                } else {
                    rel
                })
            });
        self.bins.insert(key, found.clone());
        found
    }

    fn rust_test(&mut self, path: &str, inline: bool) -> Result<String, &'static str> {
        let (dir, manifest) = self
            .nearest_config(path, &["Cargo.toml"])
            .ok_or("not run: no Cargo.toml manifest found for affected Rust test")?;
        let pkg = self
            .cargo
            .entry(dir.clone())
            .or_insert_with(|| match test_targets::Package::load(self.root, &manifest) {
                Ok(package) => Some(package),
                Err(err) => {
                    self.warnings.push(format!(
                        "stage=detect_test_runner path={manifest} error={err:#}"
                    ));
                    None
                }
            })
            .as_mut()
            .ok_or("not run: failed to identify Cargo package")?;
        // Cargo reads .cargo/config.toml from the working directory and its
        // ancestors. A nested package may also be excluded from a parent workspace.
        pkg.command(project_file(path, &dir), inline)
            .map_err(|err| {
                self.warnings.push(format!(
                    "stage=detect_test_runner path={path} error={err:#}"
                ));
                "not run: failed to read Cargo target modules"
            })?
            .map(|cmd| prefix_workdir(&dir, &cmd))
            .ok_or("not run: could not identify a unique Cargo test target for this file")
    }

    fn package_json(&mut self, dir: &str) -> Option<&serde_json::Value> {
        self.packages
            .entry(dir.to_owned())
            .or_insert_with(|| {
                let path = self.root.join(dir).join("package.json");
                let read = match olem_proto::read_regular_file(&path) {
                    Ok(bytes) => serde_json::from_slice(&bytes).map_err(std::io::Error::other),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => return None,
                    Err(err) => Err(err),
                };
                match read {
                    Ok(pkg) => Some(pkg),
                    Err(err) => {
                        self.warnings.push(format!(
                            "stage=detect_test_runner path={} error={err}",
                            path.display()
                        ));
                        None
                    }
                }
            })
            .as_ref()
    }

    fn eslint_project(&mut self, path: &str) -> Option<(String, String)> {
        self.nearest_config(path, ESLINT_CONFIG_FILES).or_else(|| {
            let (dir, file) = self.nearest_config(path, &["package.json"])?;
            let pkg = self.package_json(&dir)?;
            (pkg.get("eslintConfig").is_some() || pkg_mentions_tool(pkg, "eslint"))
                .then_some((dir, file))
        })
    }

    fn js_test(&mut self, path: &str) -> Option<String> {
        let jest = self.nearest_config(path, JEST_CONFIG_FILES);
        let prefer_jest = jest.is_some();
        let dir = self
            .nearest_config(path, VITEST_CONFIG_FILES)
            .or(jest)
            .or_else(|| self.nearest_config(path, &["package.json", "tsconfig.json"]))
            .map(|(dir, _)| dir)
            .unwrap_or_default();
        let arg = quote_shell_arg(project_file(path, &dir));
        let pkg = self.package_json(&dir);
        let prefer_jest = prefer_jest
            || pkg.is_some_and(|p| pkg_mentions_tool(p, "jest") && !pkg_mentions_tool(p, "vitest"));
        let node = !has_any_ext(path, TS_EXTENSIONS)
            && pkg.is_some_and(|p| pkg_mentions_tool(p, "node --test"));
        let command = if !prefer_jest && let Some(bin) = self.local_node_bin(&dir, "vitest") {
            format!("{bin} run {arg}")
        } else if let Some(bin) = self.local_node_bin(&dir, "jest") {
            format!("{bin} --runTestsByPath {arg}")
        } else if node {
            format!("node --test {arg}")
        } else {
            return None;
        };
        Some(prefix_workdir(&dir, &command))
    }

    fn godot_test(&mut self, path: &str) -> Option<String> {
        let (dir, _) = self.nearest_config(path, &["project.godot"])?;
        let base = self.root.join(&dir);
        let rel = project_file(path, &dir);
        let cmd = if self.check_file(base.join("addons/gut/gut_cmdln.gd")) {
            let arg = quote_shell_arg(&format!("-gtest=res://{rel}"));
            format!("godot --headless -s addons/gut/gut_cmdln.gd {arg} -gexit")
        } else if self.check_file(base.join("addons/gdUnit4/bin/GdUnitCmdTool.gd")) {
            let arg = quote_shell_arg(&format!("res://{rel}"));
            format!(
                "godot --headless -s addons/gdUnit4/bin/GdUnitCmdTool.gd -a {arg} --ignoreHeadlessMode"
            )
        } else {
            return None;
        };
        Some(prefix_workdir(&dir, &cmd))
    }
}

fn pkg_mentions_tool(pkg: &serde_json::Value, tool: &str) -> bool {
    let in_deps = ["dependencies", "devDependencies"].iter().any(|k| {
        pkg.get(*k)
            .and_then(|v| v.as_object())
            .is_some_and(|m| m.contains_key(tool))
    });
    let in_scripts = pkg
        .get("scripts")
        .and_then(|v| v.as_object())
        .is_some_and(|m| {
            m.values()
                .filter_map(|v| v.as_str())
                .any(|s| s.contains(tool))
        });
    in_deps || in_scripts
}

fn build_offline_suggested_checks(
    root: &Path,
    files: &BTreeSet<String>,
    affected_tests: &[String],
    co_changes: &[olem_proto::CoChangeMatch],
    warnings: &mut Vec<String>,
) -> Vec<SuggestedCheck> {
    let mut probe = ProjectTools {
        root,
        files: HashMap::new(),
        packages: HashMap::new(),
        cargo: HashMap::new(),
        bins: HashMap::new(),
        warnings,
    };
    #[derive(Hash, Eq, PartialEq)]
    enum CheckGroup {
        Command(String),
        Unavailable(String, String),
    }

    let mut checks: Vec<SuggestedCheck> = Vec::new();
    let mut groups = HashMap::new();
    let mut seen = HashSet::new();
    // Commands share one entry. When no command can run, group by cause instead.
    let mut add = |kind: &str, target: &str, command: Option<String>, reason: &str| {
        let group = match &command {
            Some(cmd) => CheckGroup::Command(cmd.clone()),
            None => CheckGroup::Unavailable(kind.to_owned(), reason.to_owned()),
        };
        let idx = *groups.entry(group).or_insert(checks.len());
        if !seen.insert((idx, target.to_owned())) {
            return;
        }
        if let Some(check) = checks.get_mut(idx) {
            check.target.push_str(", ");
            check.target.push_str(target);
        } else {
            checks.push(SuggestedCheck {
                kind: kind.into(),
                target: target.into(),
                command,
                reason: reason.into(),
            });
        }
    };
    let touched = |ext: &str| files.is_empty() || files.iter().any(|f| f.ends_with(ext));
    let root_cargo = root.join("Cargo.toml").is_file();
    if touched(".rs") {
        let mut cargo = |dir: &str, target: &str, reason: &str| {
            add(
                "typecheck",
                target,
                Some(prefix_workdir(dir, "cargo check --tests")),
                reason,
            );
            add(
                "lint",
                target,
                Some(prefix_workdir(dir, "cargo clippy --tests")),
                "check Rust lints on modified and caller modules",
            );
        };
        if root_cargo {
            cargo(
                "",
                "workspace",
                "verify Rust types, traits, and cross-crate signatures",
            );
        } else {
            let (projects, missing) = probe.projects(files, &[".rs"], &["Cargo.toml"]);
            for (dir, manifest) in projects {
                cargo(&dir, &manifest, "verify Rust types, traits, and signatures");
            }
            for path in missing {
                add(
                    "typecheck",
                    path,
                    None,
                    "not run: no Cargo.toml manifest found for impacted Rust file",
                );
            }
        }
    }

    let (projects, missing) = probe.projects(
        files,
        TS_EXTENSIONS,
        &["tsconfig.json", "tsconfig.app.json", "tsconfig.build.json"],
    );
    for (dir, config) in projects {
        let name = project_file(&config, &dir);
        if let Some(tsc) = probe.local_node_bin(&dir, "tsc") {
            let mut cmd = format!("{tsc} --noEmit");
            if name != "tsconfig.json" {
                cmd.push_str(&format!(" -p {}", quote_shell_arg(name)));
            }
            add(
                "typecheck",
                &config,
                Some(prefix_workdir(&dir, &cmd)),
                "verify TypeScript types offline with local tsc",
            );
        } else {
            add(
                "typecheck",
                &config,
                None,
                "not run: TypeScript config found, but local node_modules/.bin/tsc is not installed",
            );
        }
    }
    let reason = if missing.iter().all(|f| is_dts_path(f)) {
        "not run: standalone TypeScript declaration file(s) without tsconfig.json"
    } else {
        "not run: no tsconfig.json found for impacted TypeScript file(s)"
    };
    for file in missing {
        add("typecheck", file, None, reason);
    }

    let mut eslint_projects = BTreeMap::<_, Vec<&str>>::new();
    for file in files {
        let (dir, name) = file.rsplit_once('/').unwrap_or(("", file));
        let config = ESLINT_CONFIG_FILES.contains(&name);
        if is_ts_source_file(file)
            && let Some(project) = probe.eslint_project(file)
        {
            let paths = eslint_projects.entry(project).or_default();
            if !config {
                paths.push(file);
            }
        }
        if config {
            eslint_projects
                .entry((dir.to_owned(), file.clone()))
                .or_default();
        }
    }
    if files.is_empty()
        && let Some(&cfg) = ESLINT_CONFIG_FILES
            .iter()
            .find(|cfg| root.join(cfg).is_file())
    {
        eslint_projects.insert((String::new(), cfg.to_owned()), Vec::new());
    }
    for ((dir, config), paths) in eslint_projects {
        let Some(bin) = probe.local_node_bin(&dir, "eslint") else {
            add(
                "lint",
                &config,
                None,
                "not run: ESLint is configured, but local node_modules/.bin/eslint is not installed",
            );
            continue;
        };
        let changed = files.contains(&config)
            || ESLINT_CONFIG_FILES.iter().any(|&cfg| {
                if dir.is_empty() {
                    files.contains(cfg)
                } else {
                    files.contains(&format!("{dir}/{cfg}"))
                }
            });
        let whole_project = probe
            .package_json(&dir)
            .and_then(|pkg| pkg["scripts"]["lint"].as_str())
            .is_some_and(|s| s.contains("--ext") || s.contains("--project"));
        let (args, reason) = if changed || whole_project || paths.is_empty() || paths.len() > 8 {
            (
                ".".to_owned(),
                "run local ESLint offline on impacted project",
            )
        } else {
            let args = paths
                .iter()
                .map(|p| quote_shell_arg(project_file(p, &dir)))
                .collect::<Vec<_>>()
                .join(" ");
            (args, "run local ESLint offline on impacted file(s)")
        };
        add(
            "lint",
            &config,
            Some(prefix_workdir(&dir, &format!("{bin} {args}"))),
            reason,
        );
    }

    if touched(".go") && root.join("go.mod").is_file() {
        add(
            "lint",
            "go.mod",
            Some("go vet ./...".into()),
            "verify Go package types, signatures, and static vet checks",
        );
    }
    let java = JavaRunner::detect(root);
    if touched(".java") {
        match java {
            Some(JavaRunner::Maven(bin)) => add(
                "typecheck",
                "pom.xml",
                Some(format!("{bin} -B -o test-compile")),
                "compile Java main and test sources offline against modified classes",
            ),
            Some(JavaRunner::Gradle { command, manifest }) => add(
                "typecheck",
                manifest,
                Some(format!("{command} --no-daemon --offline testClasses")),
                "compile Java main and test classes offline via Gradle",
            ),
            None => {}
        }
    }
    let (godot, _) = probe.projects(files, &[".gd", ".tscn"], &["project.godot"]);
    for (dir, config) in godot {
        add(
            "typecheck",
            &config,
            Some(prefix_workdir(&dir, "godot --headless --quit")),
            "validate Godot project scripts, class_name registry, and autoloads",
        );
    }

    let pytest = std::sync::LazyLock::new(|| {
        [
            r".\.venv\Scripts\pytest.exe",
            r".\venv\Scripts\pytest.exe",
            "./.venv/bin/pytest",
            "./venv/bin/pytest",
        ]
        .into_iter()
        .find(|p| (cfg!(windows) || !p.ends_with(".exe")) && root.join(p).is_file())
        .unwrap_or("pytest")
    });
    for test in affected_tests {
        let mut reason = "affected test referencing target or 1-hop callers";
        let stem = || Path::new(test).file_stem().and_then(|s| s.to_str());
        let inline = test.strip_suffix(" (inline unit tests)");
        let command = if inline.is_some() || test.ends_with(".rs") {
            match probe.rust_test(inline.unwrap_or(test), inline.is_some()) {
                Ok(cmd) => Some(cmd),
                Err(why) => {
                    reason = why;
                    None
                }
            }
        } else if is_ts_source_file(test) {
            let cmd = probe.js_test(test);
            if cmd.is_none() {
                reason = "not run: affected JS/TS test found, but local test runner (e.g. node_modules/.bin/vitest) is not installed";
            }
            cmd
        } else if test.ends_with("_test.go") {
            let dir = test
                .rsplit_once('/')
                .map_or(".".to_owned(), |(dir, _)| format!("./{dir}"));
            Some(format!("go test {}", quote_shell_arg(&dir)))
        } else if test.ends_with(".java") {
            match (java, stem()) {
                (Some(JavaRunner::Maven(bin)), Some(name)) => {
                    Some(format!("{bin} -B -o test -Dtest={}", quote_shell_arg(name)))
                }
                (Some(JavaRunner::Gradle { command, .. }), Some(name)) => {
                    let pattern = quote_shell_arg(&format!("*{name}"));
                    Some(format!(
                        "{command} --no-daemon --offline test --tests {pattern}"
                    ))
                }
                _ => None,
            }
        } else if test.ends_with(".py") {
            Some(format!("{} -q {}", *pytest, quote_shell_arg(test)))
        } else if test.ends_with(".gd") {
            probe.godot_test(test)
        } else if has_any_ext(test, &[".c", ".cc", ".cpp", ".cxx"])
            && probe.check_file(root.join("CMakeLists.txt"))
        {
            Some("ctest --test-dir build --output-on-failure".into())
        } else {
            None
        };
        add("test", test, command, reason);
    }
    for cc in co_changes
        .iter()
        .filter(|cc| is_schema_or_migration_path(&cc.co_file))
    {
        add(
            "schema_sync",
            &cc.co_file,
            None,
            &format!(
                "historical co-change with {} (support={}/{}, confidence={:.2})",
                cc.target_file, cc.support, cc.total_target_commits, cc.confidence
            ),
        );
    }
    checks
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_project::write_file;
    use tempfile::tempdir;

    fn impact(
        worktree_root: &Path,
        snapshots: &[SemanticIndexSnapshot],
        symbols: &[String],
        paths: &[String],
    ) -> ImpactResponse {
        analyze_impact(ImpactInput {
            worktree_root,
            snapshots,
            prev_exports: &[],
            symbols,
            paths,
            line: None,
            var: None,
        })
        .unwrap()
    }

    #[test]
    fn covered_calls_require_the_same_name_line_and_valid_source() {
        let names = HashSet::from(["alpha", "beta"]);
        let matcher = NameMatcher::new(&names);
        let text = "fn alpha() {}\r\nfn beta() { alpha(); }\n";
        let mut known = HashSet::from([(1, "alpha"), (2, "beta")]);
        assert!(!matcher.all_covered(text, &known));
        known.insert((2, "alpha"));
        assert!(matcher.all_covered(text, &known));
        assert!(!matcher.all_covered(&format!("{text}alpha();"), &known));
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let file = "lib.rs";
        fs::write(root.join(file), text).unwrap();
        let worktree = root.to_string_lossy();
        let snapshot = crate::index_rust_worktree(&root, &worktree).unwrap();
        let [sources, _] = crate::AllSemanticStamps::load(&root)
            .unwrap()
            .source_versions;
        assert!(sources.matches(&snapshot));
        assert!(sources.contains(file, text));
        let mut stale = snapshot.clone();
        stale.tree_stamp.push('x');
        assert!(!sources.matches(&stale));
        let broken = text.replace("alpha(); }", "alpha(); {");
        assert!(matcher.all_covered(&broken, &known));
        assert!(!sources.contains(file, &broken));
        fs::write(root.join(file), broken).unwrap();
        let mut result = ImpactResponse::default();
        let csr = CsrSemanticGraph::from_snapshots([&snapshot]);
        audit_unresolved_lexical_callsites(
            &root,
            &["alpha"],
            &BTreeSet::from([file.into()]),
            &csr,
            Some(&sources),
            &mut result,
        )
        .unwrap();
        assert!(result.lexical_audit_incomplete);
    }

    #[test]
    fn rust_stem_filter_keeps_nested_imports_comments_and_invalid_syntax() {
        let terms = HashSet::from(["payment"]);
        let matcher = NameMatcher::new(&terms);
        for text in [
            "use crate::tools; fn payment_test() {}",
            "use crate::payment_fixture; fn call() { user.payment(); }",
            "let user = format!(\"/payment/{id}\");",
        ] {
            assert!(!matcher.possible_rust_import(text), "{text}");
        }
        for text in [
            "pub(crate)use::payment;",
            "use crate::r#payment;",
            "use crate::{payment, log};",
            "use /* ; */ crate::payment;",
            "use\ncrate::{log, payment};",
            "use crate:: // ;\n payment;",
        ] {
            assert!(matcher.possible_rust_import(text), "{text}");
        }
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir(root.join("tests")).unwrap();
        fs::write(root.join("payment.rs"), "pub fn charge() {}").unwrap();
        let file = root.join("tests/test.rs");
        for text in [
            "fn payment_test() {}",
            "use crate::payment;",
            "fn call() { charge(); }",
            "use /* ; */ crate::payment;",
        ] {
            fs::write(&file, text).unwrap();
            let stale = root.join("tests/stale.rs");
            fs::write(&stale, "fn payment_test() {}").unwrap();
            let snapshots = [Arc::new(crate::index_rust_worktree(root, "shop").unwrap())];
            let sources = crate::AllSemanticStamps::load(root)
                .unwrap()
                .source_versions;
            let csr = CsrSemanticGraph::from_snapshots(snapshots.iter().map(Arc::as_ref));
            let symbols = ["charge".to_owned()];
            let paths = ["payment.rs".to_owned()];
            let run = |versions: &[crate::SourceVersions]| {
                analyze_impact_shared_with_csr(
                    ImpactInput {
                        worktree_root: root,
                        snapshots: &snapshots,
                        prev_exports: &[],
                        symbols: &symbols,
                        paths: &paths,
                        line: None,
                        var: None,
                    },
                    &csr,
                    versions,
                )
                .unwrap()
            };
            let compare = || {
                let plain = run(&[]);
                let fast = run(&sources);
                assert_eq!(fast.affected_tests, plain.affected_tests);
                assert_eq!(fast.warnings, plain.warnings);
                assert_eq!(
                    serde_json::to_value(&fast.test_search).unwrap(),
                    serde_json::to_value(&plain.test_search).unwrap()
                );
                fast
            };
            let initial = compare();
            assert_eq!(initial.test_search.unwrap().incomplete_files, 0, "{text}");
            fs::write(&stale, "fn payment_test( {").unwrap();
            let changed = compare();
            assert_eq!(
                changed.test_search.as_ref().unwrap().incomplete_files,
                1,
                "{text}: {changed:?}"
            );
        }
    }

    #[test]
    fn skipping_unrelated_js_imports_requires_an_unchanged_complete_index() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let rel = "tests/插件.test.mjs";
        fs::create_dir(root.join("tests")).unwrap();
        fs::write(root.join("payment.rs"), "pub fn charge() {}").unwrap();
        fs::write(root.join("module.mjs"), "export function charge() {}").unwrap();
        let source = "import { charge } from './other.mjs'; // payment 中文\n";
        let path = root.join(rel);
        fs::write(&path, source).unwrap();
        let mut ts = crate::index_typescript_worktree(root, "shop").unwrap();
        let [_, files] = crate::AllSemanticStamps::load(root)
            .unwrap()
            .source_versions;
        assert!(files.matches(&ts) && files.contains(rel, source));
        ts.parse_issue = Some("partial".to_string());
        assert!(!files.matches(&ts));
        let check = |target: &str, expected: usize| {
            let touched = BTreeSet::from([target.to_string()]);
            let names = BTreeSet::from(["charge"]);
            let run = |versions| {
                let mut out = ImpactResponse::default();
                let tests = discover_affected_tests(
                    root, &touched, &names, false, None, versions, &mut out,
                );
                assert_eq!(out.test_search.unwrap().incomplete_files, expected);
                (tests, out.warnings, out.test_imports)
            };
            let fast = run(Some(&files));
            assert_eq!(fast, run(None));
            fast.0
        };
        assert!(check("payment.rs", 0).is_empty());
        fs::write(&path, "import { charge } from '../module.mjs'; charge();").unwrap();
        assert_eq!(check("module.mjs", 0), [rel]);
        fs::write(&path, "function charge( // payment").unwrap();
        assert!(check("payment.rs", 1).is_empty());
    }

    #[test]
    fn sparse_reference_walk_skips_unrelated_declarations() {
        let names = HashSet::from(["authorize_charge"]);
        let matcher = NameMatcher::new(&names);
        let absent = "fn unrelated() { let x = 1; consume(x); }\n".repeat(100);
        assert!(!matcher.is_match(&absent));
        let text = format!("{absent}fn end() {{ authorize_charge(); }}\n");
        let tree = crate::parse_tree(GrammarId::Rust, &text).unwrap();
        let mut leaves = Vec::new();
        matcher.walk(tree.root_node(), &text, |node, _| {
            if node.child_count() == 0 {
                leaves.push(&text[node.byte_range()]);
            }
            node.is_named()
        });
        assert_eq!(leaves, ["authorize_charge"]);
    }

    #[test]
    fn sparse_reference_visits_match_full_preorder() {
        let names = HashSet::from(["charge", "charge_fee", "fee", "余额"]);
        let sparse = NameMatcher::new(&names);
        let full = NameMatcher::Many(&names, MultiPatternMatcher::new(names.iter().copied()));
        for (grammar, source) in [
            (
                GrammarId::Rust,
                "use billing::{charge, charge_fee};\r\nfn charge() { /* 余额() */ let _ = \"charge()\"; 余额(); charge_fee(); charge::<i32>(); }",
            ),
            (
                GrammarId::Python,
                "from billing import charge_fee\n# charge()\nprint('余额()'); charge_fee(); 余额()",
            ),
            (
                GrammarId::TypeScript,
                "import { charge } from 'billing';\nconst x = {charge: 'fee()'}; x.charge(); charge_fee();",
            ),
            (
                GrammarId::Go,
                "package billing\nfunc fee() { log(\"charge()\"); charge_fee(); charge() }\n",
            ),
            (
                GrammarId::Java,
                "class A { void fee() { charge(); fee(); } }",
            ),
            (
                GrammarId::Cpp,
                "void fee() { billing::charge(); charge_fee(); }",
            ),
            (
                GrammarId::Php,
                "<?php use Billing\\charge; charge(); $b->charge_fee();",
            ),
            (
                GrammarId::Vue,
                "<template>\n{{ charge() }}\n</template>\n<script lang=\"ts\">\ncharge_fee();\n</script>",
            ),
            (
                GrammarId::Svelte,
                "<script>charge()</script>\n<div>{余额()}</div>",
            ),
            (
                GrammarId::Rust,
                "fn test() { charge(); charge_fee(); }\nfn broken(",
            ),
            (
                GrammarId::Vue,
                "<div>{{charge()}}</div>\n<script>function bad(</script>",
            ),
        ] {
            let scan = |matcher| {
                let mut sites = Vec::new();
                let complete = code_references(grammar, source, matcher, |name, line, import| {
                    sites.push((name.to_owned(), line, import));
                });
                (sites, complete)
            };
            let expected = scan(&full);
            assert!(!expected.0.is_empty(), "{grammar:?} {source}");
            assert_eq!(scan(&sparse), expected, "{grammar:?} {source}");
        }
    }

    #[test]
    fn dense_references_keep_every_call_in_source_order() {
        let names = HashSet::from(["charge", "charge_fee"]);
        let matcher = NameMatcher::new(&names);
        let source = format!("fn test() {{\n{}}}", "charge(); charge_fee();\n".repeat(80));
        assert!(matcher.sparse_offsets(&source).is_none());
        let mut sites = Vec::new();
        assert!(code_references(
            GrammarId::Rust,
            &source,
            &matcher,
            |name, line, import| {
                sites.push((name.to_owned(), line, import));
            }
        ));
        let expected = (2..=81)
            .flat_map(|line| {
                [
                    ("charge".to_owned(), line, false),
                    ("charge_fee".to_owned(), line, false),
                ]
            })
            .collect::<Vec<_>>();
        assert_eq!(sites, expected);
    }

    #[test]
    fn test_discovery_checks_short_names_and_index_module_imports() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        write_file(root.join("src/index.ts"), "export function x() {}\n");
        write_file(root.join("imports.test.ts"), "import './src';\n");
        write_file(
            root.join("binding.test.ts"),
            "import { x as act } from './src';\n",
        );
        write_file(root.join("other.test.ts"), "// x from src\n");
        let snapshot = crate::index_typescript_worktree(root, "wt").unwrap();
        let by_path = impact(
            root,
            std::slice::from_ref(&snapshot),
            &[],
            &["src/index.ts".into()],
        );
        assert_eq!(
            by_path.affected_tests,
            ["binding.test.ts", "imports.test.ts"]
        );
        let by_symbol = impact(root, &[snapshot], &["x".into()], &[]);
        assert_eq!(by_symbol.affected_tests, ["binding.test.ts"]);
    }

    #[test]
    fn path_only_test_search_matches_aliases_without_parsing_unrelated_tests() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        write_file(
            root.join("tsconfig.json"),
            r##"{"compilerOptions":{"paths":{"#core":["./src/payments.ts"], "#pkg/*":["./src/*/orders.ts"], "#other":["./src/other.ts"], "@/*":["./src/*"]}}}"##,
        );
        write_file(
            root.join("src/payments.ts"),
            "export function charge() {}\n",
        );
        write_file(
            root.join("src/shop/orders.ts"),
            "export function order() {}\n",
        );
        write_file(root.join("direct.test.ts"), "import '#core';\n");
        write_file(root.join("alias.test.ts"), "import '#pkg/shop';\n");
        write_file(root.join("src/other.ts"), "export const something = 1;\n");
        write_file(
            root.join("other.test.ts"),
            "import '#other';\n// @/other\nfunction unclosed(\n",
        );
        for (target, test) in [
            ("src/payments.ts", "direct.test.ts"),
            ("src/shop/orders.ts", "alias.test.ts"),
        ] {
            let response = impact(root, &[], &[], &[target.into()]);
            assert_eq!(response.affected_tests, [test]);
            assert_eq!(response.test_search.unwrap().incomplete_files, 0);
        }
    }

    #[test]
    fn rust_test_search_ignores_unrelated_bad_tsconfig() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        write_file(root.join("tsconfig.json"), "{\n");
        write_file(root.join("payments.rs"), "pub fn charge() {}\n");
        write_file(root.join("mod.rs"), "// no declarations\n");
        write_file(root.join("payments.test.ts"), "import './payments';\n");
        for target in ["payments.rs", "mod.rs"] {
            let response = impact(root, &[], &[], &[target.into()]);
            assert_eq!(response.test_search.unwrap().incomplete_files, 0);
            assert!(!response.warnings.iter().any(|w| w.contains("tsconfig")));
        }
    }

    #[test]
    fn bad_tsconfig_marks_test_search_incomplete() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        write_file(root.join("tsconfig.json"), "{\"compilerOptions\": [\n");
        write_file(root.join("src/index.ts"), "export const value = 1;\n");
        write_file(root.join("alias.test.ts"), "import '@/index';\n");
        let response = impact(root, &[], &[], &["src/index.ts".into()]);
        let search = response.test_search.as_ref().unwrap();
        assert!(search.incomplete_files >= 1);
        assert!(
            response
                .warnings
                .iter()
                .any(|w| w.contains("stage=tsconfig_read"))
        );
        assert!(!search.complete(response.analysis.as_ref().unwrap()));
    }

    #[test]
    fn test_discovery_reports_when_there_are_no_searchable_names() {
        let dir = tempdir().unwrap();
        write_file(dir.path().join("mod.rs"), "// no declarations\n");
        let response = impact(dir.path(), &[], &[], &["mod.rs".into()]);
        let scope = response.test_search.as_ref().unwrap();
        assert!(scope.no_search_terms);
        assert!(!scope.complete(response.analysis.as_ref().unwrap()));
        let report: serde_json::Value =
            serde_json::from_str(&crate::related_tests(&response, false, None).unwrap()).unwrap();
        assert_eq!(report["test_search"]["status"], "inconclusive");
    }

    #[test]
    fn test_discovery_counts_unsearchable_files_with_and_without_trigrams() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        write_file(root.join("billing.ts"), "export function charge() {}\n");
        let large = root.join("huge.test.ts");
        fs::File::create(&large)
            .unwrap()
            .set_len(crate::search::MAX_SEARCHABLE_FILE_BYTES as u64 + 1)
            .unwrap();
        let binary = root.join("blob.test.ts");
        fs::write(&binary, b"\x00\x01\x02\x00").unwrap();
        let report = || impact(root, &[], &[], &["billing.ts".into()]);
        let check = |expected| {
            let response = report();
            let scope = response.test_search.as_ref().unwrap();
            assert_eq!(scope.incomplete_files, expected, "{:?}", response.warnings);
            assert_eq!(
                scope.complete(response.analysis.as_ref().unwrap()),
                expected == 0
            );
        };
        check(2);
        for i in 0..crate::trigram::TRIGRAM_MIN_FILES {
            write_file(root.join(format!("dummy_{i}.txt")), "hello\n");
        }
        check(2);
        assert!(crate::trigram::trigram_index_stats(root).is_some());
        fs::write(&large, "// ordinary text\n").unwrap();
        crate::invalidate_walk_cache_for_root(root);
        check(1);
        fs::write(&binary, "// ordinary text\n").unwrap();
        crate::invalidate_walk_cache_for_root(root);
        check(0);
        fs::File::create(&large)
            .unwrap()
            .set_len(crate::search::MAX_SEARCHABLE_FILE_BYTES as u64 + 1)
            .unwrap();
        crate::invalidate_walk_cache_for_root(root);
        check(1);
    }

    #[cfg(unix)]
    #[test]
    fn line_slice_on_a_fifo_path_returns_a_warning_instead_of_blocking() {
        let dir = tempdir().unwrap();
        let root = dir.path().to_path_buf();
        assert!(
            std::process::Command::new("mkfifo")
                .arg(root.join("pipe.fifo"))
                .status()
                .unwrap()
                .success()
        );
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let resp = analyze_impact_shared(
                &root,
                &[],
                &[],
                &[],
                &["pipe.fifo".to_string()],
                Some(1),
                None,
            );
            let _ = tx.send(resp.map_err(|e| e.to_string()));
        });
        let resp = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("impact on a FIFO must not hang")
            .unwrap();
        assert!(resp.slice.is_none());
        assert!(
            resp.warnings
                .iter()
                .any(|w| w.contains("not a regular file")),
            "{:?}",
            resp.warnings
        );
    }

    #[test]
    fn cinema_tests_follow_imports_and_callers_instead_of_mentions() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        for (file, source) in [
            (
                "src/cinema.ts",
                "export function resourceKey(id: string) { return id; }\nexport function other() {}",
            ),
            (
                "src/admin.ts",
                "import {resourceKey} from './cinema';\nexport function saveCinema() { return resourceKey('7'); }",
            ),
            (
                "src/billing/cinema.ts",
                "export function resourceKey() { return 'billing'; }",
            ),
            (
                "tests/cinema.test.ts",
                "import {resourceKey as key} from '../src/cinema';\ntest('identity', () => key('7'));",
            ),
            (
                "tests/save.test.ts",
                "import {saveCinema} from '../src/admin';\ntest('save', () => saveCinema());",
            ),
            (
                "tests/Billing.test.ts",
                "import {resourceKey} from '../src/billing/cinema';\ntest('bill', () => resourceKey());",
            ),
            (
                "tests/Form.test.ts",
                "const model = { resourceKey: 'feedback', message: 'great' };",
            ),
            (
                "tests/Dialog.test.tsx",
                "const props = { testId: 'delete-cinema-dialog' };",
            ),
            (
                "tests/Account.test.ts",
                "// resourceKey should never appear here\n/* resourceKey('7') */",
            ),
            (
                "tests/Words.test.ts",
                "const label = 'resourceKey()'; const resourceKeySuffix = 1;",
            ),
            (
                "tests/Other.test.ts",
                "import {other} from '../src/cinema';\ntest('other', () => other());",
            ),
        ] {
            write_file(root.join(file), source);
        }
        let graph = crate::semantic_ts::index_typescript_worktree(root, "cinema").unwrap();
        let target = ["src/cinema.ts".to_owned()];
        let query = ["resourceKey".to_owned()];
        let resp = impact(root, std::slice::from_ref(&graph), &query, &target);
        assert_eq!(
            resp.affected_tests,
            ["tests/cinema.test.ts", "tests/save.test.ts"]
        );
        let suggested: Vec<_> = resp
            .suggested_checks
            .iter()
            .filter(|check| check.kind == "test")
            .map(|check| check.target.clone())
            .collect();
        assert_eq!(suggested, [resp.affected_tests.join(", ")]);
        assert!(
            resp.unresolved_lexical_hits
                .iter()
                .all(|hit| !hit.contains("Words") && !hit.contains("Account")),
            "{:?}",
            resp.unresolved_lexical_hits
        );
        let all = impact(root, &[graph], &[], &target);
        assert_eq!(
            all.affected_tests,
            [
                "tests/Other.test.ts",
                "tests/cinema.test.ts",
                "tests/save.test.ts"
            ]
        );
        let fallback = impact(root, &[], &query, &target);
        assert_eq!(fallback.affected_tests, ["tests/cinema.test.ts"]);
        let file = impact(root, &[], &[], &target);
        assert_eq!(
            file.affected_tests,
            ["tests/Other.test.ts", "tests/cinema.test.ts"]
        );
    }

    #[test]
    fn lazy_test_imports_and_component_templates_are_not_dropped() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        for (path, body) in [
            (
                "src/cinema.ts",
                "export function resourceKey() { return 1; }",
            ),
            (
                "src/View.vue",
                "<template>\n{{ resourceKey() }}\n</template>",
            ),
            ("src/Panel.svelte", "<div>{resourceKey()}</div>"),
            (
                "tests/dynamic.test.ts",
                "test('dynamic', async () => { const {resourceKey} = await import('../src/cinema'); expect(resourceKey()).toBe(1); });",
            ),
            (
                "tests/require.test.ts",
                "test('require', () => { const {resourceKey: key} = require('../src/cinema'); expect(key()).toBe(1); });",
            ),
            (
                "tests/namespace.test.ts",
                "const service = await import('../src/cinema'); test('lookup', () => service.resourceKey());",
            ),
            (
                "tests/inline.test.ts",
                "test('lookup', () => require('../src/cinema').resourceKey());",
            ),
            (
                "tests/other.test.ts",
                "test('other', async () => { const {other} = await import('../src/cinema'); expect(other()).toBe(1); });",
            ),
            (
                "tests/example.test.ts",
                "const label = `await import('../src/cinema').resourceKey()`;",
            ),
        ] {
            write_file(root.join(path), body);
        }
        let graph = crate::semantic_ts::index_typescript_worktree(root, "lazy").unwrap();
        let result = impact(
            root,
            &[graph],
            &["resourceKey".into()],
            &["src/cinema.ts".into()],
        );
        assert_eq!(
            result.affected_tests,
            [
                "tests/dynamic.test.ts",
                "tests/inline.test.ts",
                "tests/namespace.test.ts",
                "tests/require.test.ts"
            ]
        );
        let hits = result.unresolved_lexical_hits.join("\n");
        assert!(
            hits.contains("src/View.vue:L2:") && hits.contains("src/Panel.svelte:L1:"),
            "{hits}"
        );
        assert!(!hits.contains("example.test.ts"));
    }

    #[test]
    fn rust_test_recommendations_distinguish_library_modules_and_cargo_targets() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        write_file(
            root.join("Cargo.toml"),
            "[workspace]\nmembers=['core', 'ui']\nresolver='3'\n",
        );
        write_file(
            root.join("core/Cargo.toml"),
            "[package]\nname='engine-core'\nversion='1.0.0'\nedition='2024'\n[[test]]\nname='api'\npath='qa/api_tests.rs'\n",
        );
        write_file(
            root.join("core/src/lib.rs"),
            r#"pub fn add_numbers(a:i32, b:i32) -> i32 { a + b }
#[cfg(test)] mod runtime_tests;
#[path = "other_tests.rs"] #[cfg(test)] mod renamed;
"#,
        );
        write_file(
            root.join("core/src/runtime_tests.rs"),
            "use super::add_numbers;\n#[test] fn arithmetic() { assert_eq!(add_numbers(1,2), 3); }\n",
        );
        write_file(
            root.join("core/src/main.rs"),
            "fn main() {}\n#[cfg(test)] mod binary_tests;\n",
        );
        write_file(root.join("core/tests/suite/main.rs"), "mod helper_tests;\n");
        write_file(
            root.join("ui/Cargo.toml"),
            "[package]\nname='ui'\nversion='1.0.0'\nedition='2024'\nautotests=false\n[[test]]\nname='enabled'\n",
        );
        write_file(
            root.join("ui/src/lib.rs"),
            "#[cfg(test)] mod runtime_tests;\n",
        );
        let cases = [
            (
                "core/src/runtime_tests.rs",
                Some("cd core && cargo test -p engine-core --lib runtime_tests::"),
            ),
            (
                "core/src/other_tests.rs",
                Some("cd core && cargo test -p engine-core --lib renamed::"),
            ),
            (
                "core/src/binary_tests.rs",
                Some("cd core && cargo test -p engine-core --bin engine-core binary_tests::"),
            ),
            (
                "core/qa/api_tests.rs",
                Some("cd core && cargo test -p engine-core --test api"),
            ),
            (
                "core/tests/runtime_tests.rs",
                Some("cd core && cargo test -p engine-core --test runtime_tests"),
            ),
            (
                "core/tests/suite/main.rs",
                Some("cd core && cargo test -p engine-core --test suite"),
            ),
            (
                "core/tests/suite/helper_tests.rs",
                Some("cd core && cargo test -p engine-core --test suite helper_tests::"),
            ),
            ("core/tests/common/mod.rs", None),
            (
                "ui/src/runtime_tests.rs",
                Some("cd ui && cargo test -p ui --lib runtime_tests::"),
            ),
            (
                "ui/tests/enabled.rs",
                Some("cd ui && cargo test -p ui --test enabled"),
            ),
            ("ui/tests/disabled.rs", None),
        ];
        for (path, _) in cases {
            if !root.join(path).exists() {
                write_file(root.join(path), "#[test] fn smoke() {}\n");
            }
        }
        let snap = crate::index_rust_worktree(root, "test-targets").unwrap();
        let response = impact(
            root,
            &[snap],
            &["add_numbers".into()],
            &["core/src/lib.rs".into()],
        );
        assert!(
            response
                .suggested_checks
                .iter()
                .any(|c| c.target == cases[0].0 && c.command.as_deref() == cases[0].1),
            "{:?}",
            response.suggested_checks
        );
        let paths = cases
            .iter()
            .map(|(path, _)| path.to_string())
            .collect::<Vec<_>>();
        let response = impact(root, &[], &[], &paths);
        for (path, expected) in cases {
            let check = response
                .suggested_checks
                .iter()
                .find(|c| c.kind == "test" && c.target.split(", ").any(|name| name == path))
                .unwrap_or_else(|| panic!("missing {path}: {:?}", response.suggested_checks));
            assert_eq!(check.command.as_deref(), expected, "{path}");
            if expected.is_none() {
                assert!(check.reason.contains("Cargo test target"));
            }
        }
    }

    #[test]
    fn rust_tests_follow_declared_modules_and_their_own_manifests() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        write_file(
            root.join("Cargo.toml"),
            r#"[workspace]
members = ["member"]
exclude = ["independent"]
default-members = ["member"]
[workspace.package]
edition = "2015"
[package]
name = "root-pkg"
version = "1.0.0"
"#,
        );
        write_file(root.join("src/lib.rs"), "mod parent;\n");
        write_file(root.join("src/parent.rs"), "mod nested { mod ok_tests; }\n");
        write_file(
            root.join("member/Cargo.toml"),
            "[package]\nname='member'\nversion='1.0.0'\nedition.workspace=true\n[[test]]\nname='declared'\n",
        );
        write_file(root.join("member/src/lib.rs"), "");
        write_file(
            root.join("independent/Cargo.toml"),
            "[package]\nname='separate'\nversion='1.0.0'\n",
        );
        write_file(root.join("independent/src/lib.rs"), "mod runtime_tests;\n");
        let paths = [
            "src/parent/nested/ok_tests.rs",
            "src/parent/orphan_tests.rs",
            "member/tests/declared.rs",
            "member/tests/implicit.rs",
            "independent/src/runtime_tests.rs",
        ]
        .map(String::from);
        for path in &paths {
            write_file(root.join(path), "#[test] fn smoke() {}\n");
        }
        let response = impact(root, &[], &[], &paths);
        let commands = response
            .suggested_checks
            .iter()
            .filter(|c| c.kind == "test")
            .filter_map(|c| c.command.as_deref())
            .collect::<BTreeSet<_>>();
        assert_eq!(
            commands,
            BTreeSet::from([
                "cargo test -p root-pkg --lib parent::nested::ok_tests::",
                "cd member && cargo test -p member --test declared",
                "cd independent && cargo test -p separate --lib runtime_tests::",
            ])
        );
    }

    #[test]
    fn rust_test_discovery_ignores_example_attributes_in_strings_and_comments() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("lib.rs");
        std::fs::write(
            &file,
            "// #[test]\nconst S: &str = r\"#[cfg(test)] mod example {}\";\n",
        )
        .unwrap();
        assert!(!has_rust_inline_tests(&file).unwrap());
        std::fs::write(&file, "#[cfg(all(unix, test))]\nfn check() {}\n").unwrap();
        assert!(has_rust_inline_tests(&file).unwrap());
    }

    #[test]
    fn impact_edge_order_is_stable_across_repeated_analysis() {
        let dir = tempdir().unwrap();
        let edge = |from_file: String,
                    from_symbol: String,
                    line: usize,
                    to_file: String,
                    to_symbol: String| {
            SemanticEdge::new(
                (from_file, from_symbol, line),
                (to_file, to_symbol, 1),
                EdgeKind::Calls,
                EdgeSource::SyntaxInferred,
                "",
            )
        };
        let mut edges = Vec::new();
        for i in 0..8 {
            edges.push(edge(
                format!("src/f{}.rs", i % 5),
                format!("c{i}"),
                10 + i,
                "src/target.rs".into(),
                "target_fn".into(),
            ));
        }
        for j in 0..16 {
            edges.push(edge(
                format!("src/g{}.rs", j % 6),
                format!("h{j}"),
                20 + j,
                format!("src/f{}.rs", (j % 8) % 5),
                format!("c{}", j % 8),
            ));
        }
        let snap = SemanticIndexSnapshot {
            parse_issue: None,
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
                .map(|e| {
                    (
                        e.from_file.clone(),
                        e.from_symbol.clone(),
                        e.from_line,
                        e.to_symbol.clone(),
                    )
                })
                .collect::<Vec<_>>()
        };
        let first = run();
        assert!(
            first.len() >= 20,
            "expected 1-hop and 2-hop edges, got {}",
            first.len()
        );
        for _ in 0..25 {
            assert_eq!(run(), first);
        }
    }

    #[test]
    fn impact_method_seeds_find_implementors_in_snapshot_order() {
        let dir = tempdir().unwrap();
        let snap = SemanticIndexSnapshot {
            parse_issue: None,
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
            .map(|(line, (from, to, kind))| {
                SemanticEdge::new(
                    ("src/impl.rs", from, line + 1),
                    ("src/iface.rs", to, 1),
                    kind,
                    EdgeSource::SyntaxInferred,
                    "",
                )
            })
            .collect(),
            exports: vec![],
        };

        let response = impact(
            dir.path(),
            &[snap],
            &[
                "crate::iface::Writer::write".into(),
                "crate::iface::Runner::run".into(),
            ],
            &[],
        );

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
            parse_issue: None,
            worktree_id: "wt-iso".into(),
            lang: "rust".into(),
            config_hash: "cfg".into(),
            tree_stamp: "t".into(),
            edges: vec![SemanticEdge::new(
                ("crate_b/src/caller.rs", "run_b", 10),
                ("crate_b/src/parser.rs", "parse", 1),
                EdgeKind::Calls,
                EdgeSource::SyntaxInferred,
                "",
            )],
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
        let resp = impact(
            root,
            &[snap],
            &["parse".into()],
            &["crate_a/src/parser.rs".into()],
        );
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
        fs::write(
            dts_dir.path().join("types/api.d.ts"),
            "export interface ApiDto { id: string; }\n",
        )
        .unwrap();
        let dts_resp = impact(dts_dir.path(), &[], &[], &["types/api.d.ts".into()]);
        assert!(
            !dts_resp
                .suggested_checks
                .iter()
                .any(|c| c.command.as_deref().is_some_and(|s| s.contains("npx")))
        );
        assert!(dts_resp.suggested_checks.iter().any(|c| {
            c.kind == "typecheck" && c.command.is_none() && c.reason.contains("declaration")
        }));

        // 2. Configured single root project WITHOUT installed node_modules -> reports not run, no npx
        let uninst_dir = tempdir().unwrap();
        write_file(
            uninst_dir.path().join("tsconfig.json"),
            r#"{"compilerOptions":{"strict":true}}"#,
        );
        write_file(
            uninst_dir.path().join("eslint.config.mjs"),
            "export default [];\n",
        );
        write_file(
            uninst_dir.path().join("package.json"),
            r#"{"devDependencies":{"vitest":"^1.0.0"}}"#,
        );
        write_file(
            uninst_dir.path().join("src/math.ts"),
            "export const add = (a: number, b: number) => a + b;\n",
        );
        write_file(
            uninst_dir.path().join("src/math.test.ts"),
            "import { add } from './math';\nadd(1, 2);\n",
        );
        let uninst_resp = impact(
            uninst_dir.path(),
            &[],
            &["add".into()],
            &["src/math.ts".into()],
        );
        for c in &uninst_resp.suggested_checks {
            assert!(
                c.command.is_none(),
                "missing node_modules/.bin must not emit executable command: {c:?}"
            );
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
        let single_resp = impact(
            uninst_dir.path(),
            &[],
            &["add".into()],
            &["src/math.ts".into()],
        );
        assert!(
            single_resp
                .suggested_checks
                .iter()
                .any(|c| c.command.as_deref() == Some("./node_modules/.bin/tsc --noEmit"))
        );
        assert!(
            single_resp
                .suggested_checks
                .iter()
                .any(|c| c.command.as_deref() == Some("./node_modules/.bin/eslint src/math.ts"))
        );
        assert!(single_resp.suggested_checks.iter().any(
            |c| c.command.as_deref() == Some("./node_modules/.bin/vitest run src/math.test.ts")
        ));

        let cfg_resp = impact(uninst_dir.path(), &[], &[], &["eslint.config.mjs".into()]);
        assert!(
            cfg_resp
                .suggested_checks
                .iter()
                .any(|c| c.command.as_deref() == Some("./node_modules/.bin/eslint ."))
        );

        // 4. Subdirectory TS project + Rust root workspace with two inline unit test modules -> correct workdir & deduplicated `cargo test --lib`
        let sub_dir = tempdir().unwrap();
        write_file(
            sub_dir.path().join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
        );
        write_file(sub_dir.path().join("src/lib.rs"), "pub mod a; pub mod b;\n");
        write_file(
            sub_dir.path().join("src/a.rs"),
            "pub fn foo() -> i32 { 1 }\n#[cfg(test)] mod tests { use super::*; #[test] fn t1() { assert_eq!(foo(), 1); } }\n",
        );
        write_file(
            sub_dir.path().join("src/b.rs"),
            "pub fn bar() -> i32 { crate::a::foo() }\n#[cfg(test)] mod tests { use super::*; #[test] fn t2() { assert_eq!(bar(), 1); } }\n",
        );
        write_file(sub_dir.path().join("apps/web/tsconfig.json"), "{}");
        write_file(
            sub_dir.path().join("apps/web/node_modules/.bin/tsc"),
            "#!/bin/sh\nexit 0\n",
        );
        write_file(
            sub_dir.path().join("apps/web/src/dto.ts"),
            "export type Dto = { v: number };\n",
        );

        let sub_snap = SemanticIndexSnapshot {
            parse_issue: None,
            worktree_id: "wt-sub".into(),
            lang: "rust".into(),
            config_hash: "c".into(),
            tree_stamp: "t".into(),
            edges: vec![SemanticEdge::new(
                ("src/b.rs", "bar", 1),
                ("src/a.rs", "foo", 1),
                EdgeKind::Calls,
                EdgeSource::SyntaxInferred,
                "",
            )],
            exports: vec![],
        };
        let sub_resp = impact(
            sub_dir.path(),
            &[sub_snap],
            &["foo".into()],
            &["src/a.rs".into(), "apps/web/src/dto.ts".into()],
        );
        assert!(sub_resp.suggested_checks.iter().any(|c| {
            c.target == "apps/web/tsconfig.json"
                && c.command.as_deref() == Some("cd apps/web && ./node_modules/.bin/tsc --noEmit")
        }));
        let lib_test_checks: Vec<_> = sub_resp
            .suggested_checks
            .iter()
            .filter(|c| c.command.as_deref() == Some("cargo test --lib"))
            .collect();
        assert_eq!(
            lib_test_checks.len(),
            1,
            "duplicate cargo test --lib commands must be merged: {lib_test_checks:?}"
        );
        assert!(
            lib_test_checks[0].target.contains("src/a.rs")
                && lib_test_checks[0].target.contains("src/b.rs")
        );
    }

    #[test]
    fn impact_backward_slice_populates_rev_and_total_lines_from_single_raw_bytes() {
        let dir = tempdir().unwrap();
        let src_bytes =
            b"\xEF\xBB\xBFpub fn calc(a: i64) -> i64 {\r\n    let b = a + 2;\r\n    b * 3\r\n}\r\n";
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
    fn impact_pytest_targets_follow_collection_names_even_under_tests() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        for path in [
            "tests/bot_fixtures.py",
            "tests/conftest.py",
            "tests/__init__.py",
            "tests/nested/test_links.py",
            "pkg/links_test.py",
            "test_helpers/utils.py",
        ] {
            write_file(
                root.join(path),
                "from links import positive_id\npositive_id(1)\n",
            );
        }
        let resp = impact(
            root,
            &[],
            &["positive_id".into()],
            &[
                "tests/bot_fixtures.py".into(),
                "tests/nested/test_links.py".into(),
            ],
        );
        assert_eq!(
            resp.affected_tests,
            ["pkg/links_test.py", "tests/nested/test_links.py"]
        );
        let checks: Vec<_> = resp
            .suggested_checks
            .iter()
            .filter(|c| c.kind == "test")
            .collect();
        assert_eq!(checks.len(), 2);
        for c in checks {
            assert!(resp.affected_tests.contains(&c.target));
            assert_eq!(
                c.command.as_deref(),
                Some(format!("pytest -q {}", c.target).as_str())
            );
        }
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

        let resp = impact(
            root,
            &[],
            &[],
            &[
                "pkg/my svc/handler_test.go".into(),
                "tests/test_worker.py".into(),
                "src/bad.rs".into(),
            ],
        );

        assert!(
            !resp.affected_tests.iter().any(|t| t.contains("bad.rs")),
            "non-UTF8 .rs file must not be treated as inline unit tests"
        );
        assert_eq!(resp.test_search.as_ref().unwrap().incomplete_files, 1);
        assert!(resp.warnings.iter().any(|w| w.contains("src/bad.rs")));
        let expected_go = if cfg!(windows) {
            "go test \"./pkg/my svc\""
        } else {
            "go test './pkg/my svc'"
        };
        assert!(
            resp.suggested_checks
                .iter()
                .any(|c| { c.command.as_deref() == Some(expected_go) })
        );
        assert!(resp.suggested_checks.iter().any(|c| {
            c.command.as_deref() == Some("./.venv/bin/pytest -q tests/test_worker.py")
        }));
    }
}
