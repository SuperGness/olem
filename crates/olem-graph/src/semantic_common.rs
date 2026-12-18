use olem_proto::{ExportedSymbolSig, RwLock, SemanticEdge};
use rayon::prelude::*;
use std::borrow::Cow;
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
const PARSED_FILE_CACHE_CAP: usize = 4096;

#[inline]
fn norm_rel_cow(s: &str) -> Cow<'_, str> {
    if s.contains('\\') {
        Cow::Owned(s.replace('\\', "/"))
    } else {
        Cow::Borrowed(s)
    }
}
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

    let io_bucket = olem_proto::current_disk_io_bucket();
    let classified: Vec<(String, [u8; 32], bool, bool)> = walked
        .par_iter()
        .filter_map(|e| {
            let _io_guard = olem_proto::attach_disk_io_bucket(io_bucket.clone());
            let rel = norm_rel_cow(&e.rel_path);
            let cfg = is_config(rel.as_ref());
            let src = is_source(rel.as_ref());
            if !cfg && !src {
                return None;
            }
            let h = cached_file_blake3(&e.abs_path)?;
            Some((rel.into_owned(), h, cfg, src))
        })
        .collect();

    let mut cfg_entries: Vec<(&str, &[u8; 32])> = Vec::new();
    let mut src_entries: Vec<(&str, &[u8; 32])> = Vec::new();
    for (rel, h, cfg, src) in &classified {
        if *cfg {
            cfg_entries.push((rel.as_str(), h));
        }
        if *src {
            src_entries.push((rel.as_str(), h));
        }
    }
    cfg_entries.sort_by(|a, b| a.0.cmp(b.0));
    src_entries.sort_by(|a, b| a.0.cmp(b.0));

    let mut cfg_hasher = blake3::Hasher::new();
    cfg_hasher.update(analyzer_version.as_bytes());
    cfg_hasher.update(b"\0");
    for (rel, h) in &cfg_entries {
        cfg_hasher.update(rel.as_bytes());
        cfg_hasher.update(b"=");
        cfg_hasher.update(*h);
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
            tree_hasher.update(*h);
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

#[allow(dead_code)]
pub(crate) fn load_matching_sources<FSrc>(
    walked: &[WalkedFileEntry],
    is_source: FSrc,
) -> Vec<(String, Arc<str>)>
where
    FSrc: Fn(&str) -> bool + Sync,
{
    let io_bucket = olem_proto::current_disk_io_bucket();
    let mut out: Vec<(String, Arc<str>)> = walked
        .par_iter()
        .filter_map(|e| {
            let _io_guard = olem_proto::attach_disk_io_bucket(io_bucket.clone());
            let rel = norm_rel_cow(&e.rel_path);
            if !is_source(rel.as_ref()) {
                return None;
            }
            let text = load_cached_search_text(&e.abs_path)?;
            Some((rel.into_owned(), text))
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

struct CachedParsedFile<T> {
    blake3_hash: [u8; 32],
    parsed: Arc<T>,
    last_access_tick: AtomicU64,
}

pub(crate) struct SemanticParsedFileCache<T> {
    entries: RwLock<HashMap<(PathBuf, String), CachedParsedFile<T>>>,
}

impl<T> Default for SemanticParsedFileCache<T> {
    fn default() -> Self {
        Self {
            entries: RwLock::new(HashMap::new()),
        }
    }
}

pub(crate) fn load_or_parse_sources<T, FSrc, FParse>(
    cache: &SemanticParsedFileCache<T>,
    canon_root: &Path,
    walked: &[WalkedFileEntry],
    is_source: FSrc,
    parse_fn: FParse,
) -> Vec<Arc<T>>
where
    T: Send + Sync + 'static,
    FSrc: Fn(&str) -> bool + Sync,
    FParse: Fn(&str, &str) -> T + Sync,
{
    type FileParseResult<T> = (String, Arc<T>, Option<[u8; 32]>);
    let io_bucket = olem_proto::current_disk_io_bucket();
    let mut items: Vec<FileParseResult<T>> = walked
        .par_iter()
        .filter_map(|e| {
            let _io_guard = olem_proto::attach_disk_io_bucket(io_bucket.clone());
            let rel_cow = norm_rel_cow(&e.rel_path);
            if !is_source(rel_cow.as_ref()) {
                return None;
            }
            let rel = rel_cow.into_owned();
            let file_hash = cached_file_blake3(&e.abs_path)?;
            let key = (canon_root.to_path_buf(), rel.clone());
            {
                let guard = cache.entries.read();
                if let Some(hit) = guard.get(&key)
                    && hit.blake3_hash == file_hash
                {
                    hit.last_access_tick
                        .store(next_stamp_tick(), Ordering::Relaxed);
                    return Some((rel, Arc::clone(&hit.parsed), None));
                }
            }
            let text = load_cached_search_text(&e.abs_path)?;
            let parsed = Arc::new(parse_fn(&rel, &text));
            Some((rel, parsed, Some(file_hash)))
        })
        .collect();

    if items.iter().any(|(_, _, new_hash)| new_hash.is_some()) {
        let mut guard = cache.entries.write();
        for (rel, arc, new_hash) in &items {
            if let Some(h) = new_hash {
                guard.insert(
                    (canon_root.to_path_buf(), rel.clone()),
                    CachedParsedFile {
                        blake3_hash: *h,
                        parsed: Arc::clone(arc),
                        last_access_tick: AtomicU64::new(next_stamp_tick()),
                    },
                );
            }
        }
        if guard.len() > PARSED_FILE_CACHE_CAP {
            let target = PARSED_FILE_CACHE_CAP * 3 / 4;
            let mut by_age: Vec<((PathBuf, String), u64)> = guard
                .iter()
                .map(|(k, v)| (k.clone(), v.last_access_tick.load(Ordering::Relaxed)))
                .collect();
            by_age.sort_unstable_by_key(|(_, tick)| *tick);
            let evict_n = guard.len().saturating_sub(target);
            for (k, _) in by_age.into_iter().take(evict_n) {
                guard.remove(&k);
            }
        }
    }

    items.sort_by(|a, b| a.0.cmp(&b.0));
    items.into_iter().map(|(_, arc, _)| arc).collect()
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
    pub gdscript: (String, String),
    pub php: (String, String),
    pub scip: (String, String),
}

fn finalize_lang_pair(
    analyzer_version: &'static str,
    mut cfg_entries: Vec<(&str, &[u8; 32])>,
    mut src_entries: Vec<(&str, &[u8; 32])>,
) -> (String, String) {
    cfg_entries.sort_by(|a, b| a.0.cmp(b.0));
    src_entries.sort_by(|a, b| a.0.cmp(b.0));

    let mut cfg_hasher = blake3::Hasher::new();
    cfg_hasher.update(analyzer_version.as_bytes());
    cfg_hasher.update(b"\0");
    for (rel, h) in &cfg_entries {
        cfg_hasher.update(rel.as_bytes());
        cfg_hasher.update(b"=");
        cfg_hasher.update(*h);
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
            tree_hasher.update(*h);
            tree_hasher.update(b"\0");
        }
        tree_hasher.finalize().to_hex().to_string()
    };
    (config_hash, tree_stamp)
}

/// Computes config + tree stamps for all 7 semantic analyzers in ONE worktree walk and a single
/// parallel classification pass across Go/Java/Python/C++ instead of 8 separate `par_iter` passes.
pub fn compute_all_semantic_stamps(root: &Path) -> AllSemanticStamps {
    crate::semantic_rust::run_on_semantic_pool(|| {
        let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        let walked = collect_walk_files_cached(&canon_root).unwrap_or_default();
        let (rs_cfg, rs_tree, _) =
            crate::semantic_rust::rust_stamps_from_walk(&canon_root, &walked);
        let tsconfig = crate::semantic_ts::load_tsconfig_resolved(&canon_root);
        let (ts_cfg, ts_tree, _) =
            crate::semantic_ts::ts_stamps_from_walk(&canon_root, &tsconfig, &walked);

        const GO_SRC: u16 = 1 << 0;
        const GO_CFG: u16 = 1 << 1;
        const JAVA_SRC: u16 = 1 << 2;
        const JAVA_CFG: u16 = 1 << 3;
        const PY_SRC: u16 = 1 << 4;
        const PY_CFG: u16 = 1 << 5;
        const CPP_SRC: u16 = 1 << 6;
        const CPP_CFG: u16 = 1 << 7;
        const GD_SRC: u16 = 1 << 8;
        const GD_CFG: u16 = 1 << 9;
        const PHP_SRC: u16 = 1 << 10;
        const PHP_CFG: u16 = 1 << 11;

        let io_bucket = olem_proto::current_disk_io_bucket();
        let tagged: Vec<(String, [u8; 32], u16)> = walked
            .par_iter()
            .filter_map(|e| {
                let _io_guard = olem_proto::attach_disk_io_bucket(io_bucket.clone());
                let rel_cow = norm_rel_cow(&e.rel_path);
                let r = rel_cow.as_ref();
                let mut mask = 0u16;
                if r.ends_with(".go") {
                    mask |= GO_SRC;
                }
                if r == "go.mod"
                    || r.ends_with("/go.mod")
                    || r == "go.work"
                    || r.ends_with("/go.work")
                {
                    mask |= GO_CFG;
                }
                if r.ends_with(".java") {
                    mask |= JAVA_SRC;
                }
                if r == "pom.xml"
                    || r.ends_with("/pom.xml")
                    || r == "build.gradle"
                    || r.ends_with("/build.gradle")
                    || r == "build.gradle.kts"
                    || r.ends_with("/build.gradle.kts")
                {
                    mask |= JAVA_CFG;
                }
                if r.ends_with(".py") || r.ends_with(".pyi") {
                    mask |= PY_SRC;
                }
                if r == "pyproject.toml"
                    || r == "setup.cfg"
                    || r == "setup.py"
                    || r.ends_with("/pyproject.toml")
                {
                    mask |= PY_CFG;
                }
                if matches!(
                    e.grammar,
                    olem_proto::GrammarId::C | olem_proto::GrammarId::Cpp
                ) {
                    mask |= CPP_SRC;
                }
                if r == "CMakeLists.txt"
                    || r.ends_with("/CMakeLists.txt")
                    || r == "Makefile"
                    || r == "compile_commands.json"
                {
                    mask |= CPP_CFG;
                }
                if crate::semantic_gdscript::is_gdscript_source(r) {
                    mask |= GD_SRC;
                }
                if crate::semantic_gdscript::is_gdscript_config(r) {
                    mask |= GD_CFG;
                }
                if crate::semantic_php::is_php_source(r) {
                    mask |= PHP_SRC;
                }
                if crate::semantic_php::is_php_config(r) {
                    mask |= PHP_CFG;
                }
                if mask == 0 {
                    return None;
                }
                Some((rel_cow.into_owned(), cached_file_blake3(&e.abs_path)?, mask))
            })
            .collect();

        let (mut go_c, mut go_s) = (Vec::new(), Vec::new());
        let (mut jv_c, mut jv_s) = (Vec::new(), Vec::new());
        let (mut py_c, mut py_s) = (Vec::new(), Vec::new());
        let (mut cp_c, mut cp_s) = (Vec::new(), Vec::new());
        let (mut gd_c, mut gd_s) = (Vec::new(), Vec::new());
        let (mut ph_c, mut ph_s) = (Vec::new(), Vec::new());
        for (rel, h, mask) in &tagged {
            let r = rel.as_str();
            if mask & GO_CFG != 0 {
                go_c.push((r, h));
            }
            if mask & GO_SRC != 0 {
                go_s.push((r, h));
            }
            if mask & JAVA_CFG != 0 {
                jv_c.push((r, h));
            }
            if mask & JAVA_SRC != 0 {
                jv_s.push((r, h));
            }
            if mask & PY_CFG != 0 {
                py_c.push((r, h));
            }
            if mask & PY_SRC != 0 {
                py_s.push((r, h));
            }
            if mask & CPP_CFG != 0 {
                cp_c.push((r, h));
            }
            if mask & CPP_SRC != 0 {
                cp_s.push((r, h));
            }
            if mask & GD_CFG != 0 {
                gd_c.push((r, h));
            }
            if mask & GD_SRC != 0 {
                gd_s.push((r, h));
            }
            if mask & PHP_CFG != 0 {
                ph_c.push((r, h));
            }
            if mask & PHP_SRC != 0 {
                ph_s.push((r, h));
            }
        }

        let go = finalize_lang_pair(crate::semantic_go::GO_SEMANTIC_ANALYZER_VERSION, go_c, go_s);
        let java = finalize_lang_pair(
            crate::semantic_java::JAVA_SEMANTIC_ANALYZER_VERSION,
            jv_c,
            jv_s,
        );
        let python = finalize_lang_pair(
            crate::semantic_python::PYTHON_SEMANTIC_ANALYZER_VERSION,
            py_c,
            py_s,
        );
        let cpp = finalize_lang_pair(
            crate::semantic_cpp::CPP_SEMANTIC_ANALYZER_VERSION,
            cp_c,
            cp_s,
        );
        let gdscript = finalize_lang_pair(
            crate::semantic_gdscript::GDSCRIPT_SEMANTIC_ANALYZER_VERSION,
            gd_c,
            gd_s,
        );
        let php = finalize_lang_pair(
            crate::semantic_php::PHP_SEMANTIC_ANALYZER_VERSION,
            ph_c,
            ph_s,
        );
        let scip = crate::scip_wire::compute_scip_stamps(&canon_root);
        AllSemanticStamps {
            rust: (rs_cfg, rs_tree),
            ts: (ts_cfg, ts_tree),
            go,
            java,
            python,
            cpp,
            gdscript,
            php,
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn parsed_file_cache_skips_unchanged_files_and_reparses_only_modified() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        fs::write(root.join("a.go"), "package main\nfunc A() {}\n").unwrap();
        fs::write(root.join("b.go"), "package main\nfunc B() {}\n").unwrap();

        let cache: SemanticParsedFileCache<(String, usize)> = SemanticParsedFileCache::default();
        let parses = AtomicUsize::new(0);

        let walked1 = collect_walk_files_cached(&root).unwrap();
        let r1 = load_or_parse_sources(
            &cache,
            &root,
            &walked1,
            |r| r.ends_with(".go"),
            |rel, src| {
                parses.fetch_add(1, Ordering::Relaxed);
                (rel.to_string(), src.len())
            },
        );
        assert_eq!(r1.len(), 2);
        assert_eq!(parses.load(Ordering::Relaxed), 2);

        // Warm run with 0 file edits -> 0 parses!
        let r2 = load_or_parse_sources(
            &cache,
            &root,
            &walked1,
            |r| r.ends_with(".go"),
            |rel, src| {
                parses.fetch_add(1, Ordering::Relaxed);
                (rel.to_string(), src.len())
            },
        );
        assert_eq!(r2.len(), 2);
        assert_eq!(
            parses.load(Ordering::Relaxed),
            2,
            "warm run must perform 0 re-parses"
        );

        // Modify only b.go -> exactly 1 re-parse!
        fs::write(root.join("b.go"), "package main\nfunc B() { println(1) }\n").unwrap();
        crate::search::invalidate_walk_cache_for_root(&root);
        let walked3 = collect_walk_files_cached(&root).unwrap();
        let r3 = load_or_parse_sources(
            &cache,
            &root,
            &walked3,
            |r| r.ends_with(".go"),
            |rel, src| {
                parses.fetch_add(1, Ordering::Relaxed);
                (rel.to_string(), src.len())
            },
        );
        assert_eq!(r3.len(), 2);
        assert_eq!(
            parses.load(Ordering::Relaxed),
            3,
            "only modified file may re-parse"
        );
    }
}
