pub use olem_proto::arena_csr;
pub mod calls;
mod candidate_calls;
pub use candidate_calls::{
    CandidateCalls, CandidateForwarder, candidate_call_family, parse_candidate_tree,
    resolve_candidate_calls,
};
pub mod cochange;
pub mod contracts;
mod freshness;
pub use freshness::IndexFreshness;
mod related_tests;
pub use related_tests::related_tests;
pub(crate) mod fswatch;
pub mod grammars;
pub mod impact;
pub mod map;
pub mod outline;
pub mod rank;
pub mod scip_wire;
pub mod search;
pub(crate) mod semantic_common;
pub mod semantic_cpp;
pub mod semantic_gdscript;
pub mod semantic_go;
pub mod semantic_java;
pub mod semantic_php;
pub mod semantic_python;
pub mod semantic_rust;
pub mod semantic_ts;
pub mod slice;
mod svn_history;
pub mod trigram;
pub mod warpgrep;

#[cfg(test)]
#[path = "../../test-support/cache.rs"]
mod test_cache;

#[cfg(test)]
#[path = "../../test-support/git.rs"]
mod test_git;
#[cfg(test)]
#[path = "../../test-support/project.rs"]
mod test_project;

pub use cochange::{
    COCHANGE_MAX_COMMITS, COCHANGE_MAX_FILES_PER_COMMIT, COCHANGE_MIN_CONFIDENCE,
    COCHANGE_MIN_SUPPORT, compute_cochanges,
};
pub use fswatch::{ensure_verify_watch_seq, verify_watch_window_clean, watch_event_counters};
pub use grammars::{AstLang, dynamic_grammar_dir, parse_tree, ts_language};
pub use impact::{
    ImpactInput, analyze_impact, analyze_impact_shared, analyze_impact_shared_with_csr,
};
pub use map::{
    L0RepoMap, build_extra_ignore_matcher, build_l0_map, build_l0_map_fast,
    cached_global_gitignore, compute_worktree_l0_stamp, configure_repo_walker, walk_repo_files,
};
pub use olem_proto::{CompactEdge, CompactExport, CsrSemanticGraph, StringArena};
pub use outline::{
    EmbeddedScriptBlock, SymbolSpan, collect_symbol_spans, extract_go_receiver_type,
    extract_outline, extract_sfc_script_blocks, find_import_block_span, find_symbol_spans,
    find_symbol_spans_in, leading_attributed_start_byte,
};
pub use scip_wire::{
    compute_scip_stamps, index_external_scip_with_freshness, index_external_scip_worktree,
};
pub use search::{
    execute_explore, execute_explore_indexed, execute_explore_indexed_cancellable,
    fallback_multiword_lexical_search, invalidate_walk_cache_for_root, is_sensitive_path,
};
pub use semantic_common::{AllSemanticStamps, compute_all_semantic_stamps};
pub use semantic_cpp::{compute_cpp_stamps, index_cpp_worktree};
pub use semantic_gdscript::{compute_gdscript_stamps, index_gdscript_worktree};
pub use semantic_go::{compute_go_stamps, index_go_worktree};
pub use semantic_java::{compute_java_stamps, index_java_worktree};
pub use semantic_php::{compute_php_stamps, index_php_worktree};
pub use semantic_python::{compute_python_stamps, index_python_worktree};
pub use semantic_rust::{
    compute_rust_stamps, diff_exported_signatures, diff_exported_signatures_refs,
    index_rust_worktree, index_rust_worktree_with_ra_bin, rust_full_index_run_count,
    semantic_pool_install_count, try_index_rust_worktree_delta,
};
pub use semantic_ts::{compute_ts_stamps, index_typescript_worktree, load_tsconfig_resolved};
pub use slice::backward_slice;
pub use warpgrep::{build_warpgrep_prompt, parse_warpgrep_kept_indices, prune_matches_by_indices};
