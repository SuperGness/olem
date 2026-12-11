use olem_proto::{ExportedSymbolSig, SemanticEdge};
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use tree_sitter::Node;

use crate::search::{
    WalkedFileEntry, cached_file_blake3, collect_walk_files_cached,
    current_walk_invalidation_epoch, load_cached_search_text, now_monotonic_ms,
};

const LANG_STAMP_MEMO_CAP: usize = 32;
const LANG_STAMP_FSWATCH_MIN_FILES: usize = 256;
const LANG_STAMP_UNSUPPORTED_COHERENCE_MS: u64 = 1_500;

static LANG_STAMP_TICK: AtomicU64 = AtomicU64::new(1);

fn next_stamp_tick() -> u64 {
    LANG_STAMP_TICK.fetch_add(1, Ordering::Relaxed)
}

#[derive(Clone)]
struct LangStampMemoEntry {
    walk_epoch: u64,
    watch_seq: u64,
    config_hash: String,
    tree_stamp: String,
    walked: Arc<Vec<WalkedFileEntry>>,
    computed_at_ms: u64,
    last_access_tick: u64,
    pending_index_handoff: bool,
}

fn lang_stamp_memo() -> &'static Mutex<HashMap<(PathBuf, &'static str), LangStampMemoEntry>> {
    static MEMO: OnceLock<Mutex<HashMap<(PathBuf, &'static str), LangStampMemoEntry>>> =
        OnceLock::new();
    MEMO.get_or_init(|| Mutex::new(HashMap::new()))
}

fn current_watch_seq(canon_root: &Path) -> Option<u64> {
    match crate::fswatch::query_watch_delta(canon_root, 0) {
        crate::fswatch::WatchDelta::Events { latest_seq, .. }
        | crate::fswatch::WatchDelta::Overflow(latest_seq) => Some(latest_seq),
        crate::fswatch::WatchDelta::Unsupported => None,
    }
}

pub(crate) fn empty_tree_stamp() -> String {
    blake3::hash(b"").to_hex().to_string()
}

pub(crate) enum StampLookupMode {
    ComputeStamps,
    FullIndex,
}

pub(crate) fn get_or_compute_lang_stamps<FSrc, FCfg>(
    root: &Path,
    analyzer_version: &'static str,
    mode: StampLookupMode,
    is_source: FSrc,
    is_config: FCfg,
) -> (PathBuf, Arc<Vec<WalkedFileEntry>>, String, String)
where
    FSrc: Fn(&str) -> bool + Sync,
    FCfg: Fn(&str) -> bool + Sync,
{
    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let cur_epoch = current_walk_invalidation_epoch();
    let now_ms = now_monotonic_ms();
    let memo_key = (canon_root.clone(), analyzer_version);

    let candidate = lang_stamp_memo().lock().ok().and_then(|guard| {
        let entry = guard.get(&memo_key)?;
        if entry.walk_epoch != cur_epoch {
            return None;
        }
        let eligible = match mode {
            StampLookupMode::ComputeStamps => {
                entry.watch_seq != 0 && entry.walked.len() >= LANG_STAMP_FSWATCH_MIN_FILES
            }
            StampLookupMode::FullIndex => {
                entry.pending_index_handoff
                    || (entry.watch_seq != 0 && entry.walked.len() >= LANG_STAMP_FSWATCH_MIN_FILES)
            }
        };
        if !eligible {
            return None;
        }
        Some((
            entry.watch_seq,
            entry.computed_at_ms,
            entry.pending_index_handoff,
            Arc::clone(&entry.walked),
            entry.config_hash.clone(),
            entry.tree_stamp.clone(),
        ))
    });

    if let Some((saved_seq, computed_at_ms, pending_handoff, walked, config_hash, tree_stamp)) =
        candidate
    {
        let watch_delta = if saved_seq != 0 {
            crate::fswatch::query_watch_delta(&canon_root, saved_seq)
        } else {
            crate::fswatch::WatchDelta::Unsupported
        };
        let reuse_seq = match watch_delta {
            crate::fswatch::WatchDelta::Events { latest_seq, events } if events.is_empty() => {
                Some(latest_seq)
            }
            crate::fswatch::WatchDelta::Unsupported
                if matches!(mode, StampLookupMode::FullIndex)
                    && pending_handoff
                    && now_ms.saturating_sub(computed_at_ms)
                        <= LANG_STAMP_UNSUPPORTED_COHERENCE_MS =>
            {
                Some(0)
            }
            _ => None,
        };
        if let Some(next_seq) = reuse_seq {
            if let Ok(mut guard) = lang_stamp_memo().lock()
                && let Some(entry) = guard.get_mut(&memo_key)
                && entry.walk_epoch == cur_epoch
                && entry.config_hash == config_hash
                && entry.tree_stamp == tree_stamp
            {
                if next_seq != 0 {
                    entry.watch_seq = next_seq;
                }
                entry.last_access_tick = next_stamp_tick();
                entry.pending_index_handoff = matches!(mode, StampLookupMode::ComputeStamps);
            }
            return (canon_root, walked, config_hash, tree_stamp);
        }
    }

    let pre_epoch = current_walk_invalidation_epoch();
    let pre_watch_seq = current_watch_seq(&canon_root);
    let walked = collect_walk_files_cached(&canon_root).unwrap_or_default();
    let watch_seq = pre_watch_seq
        .or_else(|| current_watch_seq(&canon_root))
        .or_else(|| crate::fswatch::ensure_root_watcher(&canon_root, None))
        .unwrap_or(0);

    let mut cfg_entries: Vec<(String, [u8; 32])> = walked
        .par_iter()
        .filter_map(|e| {
            let rel = e.rel_path.replace('\\', "/");
            if !is_config(&rel) {
                return None;
            }
            let h = cached_file_blake3(&e.abs_path)?;
            Some((rel, h))
        })
        .collect();
    cfg_entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut src_entries: Vec<(String, [u8; 32])> = walked
        .par_iter()
        .filter_map(|e| {
            let rel = e.rel_path.replace('\\', "/");
            if !is_source(&rel) {
                return None;
            }
            let h = cached_file_blake3(&e.abs_path)?;
            Some((rel, h))
        })
        .collect();
    src_entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut cfg_hasher = blake3::Hasher::new();
    cfg_hasher.update(analyzer_version.as_bytes());
    cfg_hasher.update(b"\0");
    for (rel, h) in &cfg_entries {
        cfg_hasher.update(rel.as_bytes());
        cfg_hasher.update(b"=");
        cfg_hasher.update(h);
        cfg_hasher.update(b"\0");
    }
    let config_hash = cfg_hasher.finalize().to_hex().to_string();

    let tree_stamp = if src_entries.is_empty() {
        empty_tree_stamp()
    } else {
        let mut tree_hasher = blake3::Hasher::new();
        for (rel, h) in &src_entries {
            tree_hasher.update(rel.as_bytes());
            tree_hasher.update(b"=");
            tree_hasher.update(h);
            tree_hasher.update(b"\0");
        }
        tree_hasher.finalize().to_hex().to_string()
    };

    if current_walk_invalidation_epoch() == pre_epoch
        && let Ok(mut guard) = lang_stamp_memo().lock()
    {
        if !guard.contains_key(&memo_key)
            && guard.len() >= LANG_STAMP_MEMO_CAP
            && let Some(victim) = guard
                .iter()
                .min_by_key(|(_, e)| e.last_access_tick)
                .map(|(k, _)| k.clone())
        {
            guard.remove(&victim);
        }
        guard.insert(
            memo_key,
            LangStampMemoEntry {
                walk_epoch: pre_epoch,
                watch_seq,
                config_hash: config_hash.clone(),
                tree_stamp: tree_stamp.clone(),
                walked: Arc::clone(&walked),
                computed_at_ms: now_monotonic_ms(),
                last_access_tick: next_stamp_tick(),
                pending_index_handoff: matches!(mode, StampLookupMode::ComputeStamps),
            },
        );
    }

    (canon_root, walked, config_hash, tree_stamp)
}

pub(crate) fn load_matching_sources<FSrc>(
    walked: &[WalkedFileEntry],
    is_source: FSrc,
) -> Vec<(String, Arc<str>)>
where
    FSrc: Fn(&str) -> bool + Sync,
{
    let mut out: Vec<(String, Arc<str>)> = walked
        .par_iter()
        .filter_map(|e| {
            let rel = e.rel_path.replace('\\', "/");
            if !is_source(&rel) {
                return None;
            }
            let text = load_cached_search_text(&e.abs_path)?;
            Some((rel, text))
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

pub(crate) fn normalize_sig(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_ws = false;
    for ch in raw.trim().chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
        if out.len() >= 180 {
            break;
        }
    }
    out
}

pub(crate) fn first_line_header(node: Node<'_>, source: &str) -> String {
    let slice = &source[node.start_byte()..node.end_byte()];
    let before_brace = slice.split('{').next().unwrap_or(slice);
    let first = before_brace.lines().next().unwrap_or("").trim();
    normalize_sig(first)
}

pub(crate) fn make_export_sig(
    file: &str,
    symbol: &str,
    kind: &str,
    signature: String,
    line: usize,
) -> ExportedSymbolSig {
    let sig = normalize_sig(&signature);
    let sig_hash = blake3::hash(sig.as_bytes()).to_hex().to_string();
    ExportedSymbolSig {
        file: file.to_string(),
        symbol: symbol.to_string(),
        kind: kind.to_string(),
        signature: sig,
        sig_hash,
        line,
    }
}

pub(crate) fn dedup_edges(edges: Vec<SemanticEdge>) -> Vec<SemanticEdge> {
    let mut seen = HashSet::with_capacity(edges.len());
    let mut out = Vec::with_capacity(edges.len());
    for edge in edges {
        let key = (
            edge.from_file.clone(),
            edge.from_symbol.clone(),
            edge.from_line,
            edge.to_file.clone(),
            edge.to_symbol.clone(),
            edge.kind.as_str().to_string(),
            edge.source.as_str().to_string(),
        );
        if seen.insert(key) {
            out.push(edge);
        }
    }
    out.sort_by(|a, b| {
        (
            &a.from_file,
            a.from_line,
            &a.from_symbol,
            &a.to_file,
            &a.to_symbol,
            a.kind.as_str(),
        )
            .cmp(&(
                &b.from_file,
                b.from_line,
                &b.from_symbol,
                &b.to_file,
                &b.to_symbol,
                b.kind.as_str(),
            ))
    });
    out
}

pub struct AllSemanticStamps {
    pub rust: (String, String),
    pub ts: (String, String),
    pub go: (String, String),
    pub java: (String, String),
    pub python: (String, String),
    pub cpp: (String, String),
    pub scip: (String, String),
}

fn lang_stamps_from_walk<FSrc, FCfg>(
    walked: &[WalkedFileEntry],
    analyzer_version: &'static str,
    is_source: FSrc,
    is_config: FCfg,
) -> (String, String)
where
    FSrc: Fn(&str) -> bool + Sync,
    FCfg: Fn(&str) -> bool + Sync,
{
    let mut cfg_entries: Vec<(String, [u8; 32])> = walked
        .par_iter()
        .filter_map(|e| {
            let rel = e.rel_path.replace('\\', "/");
            if !is_config(&rel) {
                return None;
            }
            Some((rel, cached_file_blake3(&e.abs_path)?))
        })
        .collect();
    cfg_entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut src_entries: Vec<(String, [u8; 32])> = walked
        .par_iter()
        .filter_map(|e| {
            let rel = e.rel_path.replace('\\', "/");
            if !is_source(&rel) {
                return None;
            }
            Some((rel, cached_file_blake3(&e.abs_path)?))
        })
        .collect();
    src_entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut cfg_hasher = blake3::Hasher::new();
    cfg_hasher.update(analyzer_version.as_bytes());
    cfg_hasher.update(b"\0");
    for (rel, h) in &cfg_entries {
        cfg_hasher.update(rel.as_bytes());
        cfg_hasher.update(b"=");
        cfg_hasher.update(h);
        cfg_hasher.update(b"\0");
    }
    let config_hash = cfg_hasher.finalize().to_hex().to_string();

    let tree_stamp = if src_entries.is_empty() {
        empty_tree_stamp()
    } else {
        let mut tree_hasher = blake3::Hasher::new();
        for (rel, h) in &src_entries {
            tree_hasher.update(rel.as_bytes());
            tree_hasher.update(b"=");
            tree_hasher.update(h);
            tree_hasher.update(b"\0");
        }
        tree_hasher.finalize().to_hex().to_string()
    };
    (config_hash, tree_stamp)
}

/// Computes config + tree stamps for all 7 semantic analyzers in ONE worktree walk instead of 7.
pub fn compute_all_semantic_stamps(root: &Path) -> AllSemanticStamps {
    crate::semantic_rust::run_on_semantic_pool(|| {
        let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        let walked = collect_walk_files_cached(&canon_root).unwrap_or_default();
        let (rs_cfg, rs_tree, _) = crate::semantic_rust::rust_stamps_from_walk(&canon_root, &walked);
        let tsconfig = crate::semantic_ts::load_tsconfig_resolved(&canon_root);
        let (ts_cfg, ts_tree, _) =
            crate::semantic_ts::ts_stamps_from_walk(&canon_root, &tsconfig, &walked);
        let go = lang_stamps_from_walk(
            &walked,
            crate::semantic_go::GO_SEMANTIC_ANALYZER_VERSION,
            |r| r.ends_with(".go"),
            |r| r == "go.mod" || r.ends_with("/go.mod") || r == "go.work" || r.ends_with("/go.work"),
        );
        let java = lang_stamps_from_walk(
            &walked,
            crate::semantic_java::JAVA_SEMANTIC_ANALYZER_VERSION,
            |r| r.ends_with(".java"),
            |r| {
                r == "pom.xml"
                    || r.ends_with("/pom.xml")
                    || r == "build.gradle"
                    || r.ends_with("/build.gradle")
                    || r == "build.gradle.kts"
                    || r.ends_with("/build.gradle.kts")
            },
        );
        let python = lang_stamps_from_walk(
            &walked,
            crate::semantic_python::PYTHON_SEMANTIC_ANALYZER_VERSION,
            |r| r.ends_with(".py") || r.ends_with(".pyi"),
            |r| {
                r == "pyproject.toml"
                    || r == "setup.cfg"
                    || r == "setup.py"
                    || r.ends_with("/pyproject.toml")
            },
        );
        let cpp = lang_stamps_from_walk(
            &walked,
            crate::semantic_cpp::CPP_SEMANTIC_ANALYZER_VERSION,
            |r| {
                matches!(
                    olem_proto::GrammarId::from_path(Path::new(r)),
                    olem_proto::GrammarId::C | olem_proto::GrammarId::Cpp
                )
            },
            |r| {
                r == "CMakeLists.txt"
                    || r.ends_with("/CMakeLists.txt")
                    || r == "Makefile"
                    || r == "compile_commands.json"
            },
        );
        let scip = crate::scip_wire::compute_scip_stamps(&canon_root);
        AllSemanticStamps {
            rust: (rs_cfg, rs_tree),
            ts: (ts_cfg, ts_tree),
            go,
            java,
            python,
            cpp,
            scip,
        }
    })
}

pub(crate) fn dedup_exports(exports: Vec<ExportedSymbolSig>) -> Vec<ExportedSymbolSig> {
    let mut seen = HashSet::with_capacity(exports.len());
    let mut out = Vec::with_capacity(exports.len());
    for exp in exports {
        let key = (exp.file.clone(), exp.symbol.clone(), exp.line);
        if seen.insert(key) {
            out.push(exp);
        }
    }
    out.sort_by(|a, b| (&a.file, a.line, &a.symbol).cmp(&(&b.file, b.line, &b.symbol)));
    out
}
