use anyhow::Result;
use olem_proto::{
    DecodedFile, EdgeKind, EdgeSource, ExportedSymbolSig, GrammarId, SemanticEdge,
    SemanticIndexSnapshot,
};
use rayon::prelude::*;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use tree_sitter::Node;

use crate::grammars::parse_tree;
use crate::scip_wire::{decode_scip_index, extract_edges_from_scip};
use crate::search::{
    cached_file_blake3, collect_walk_files_cached, current_walk_invalidation_epoch,
    load_cached_search_text, now_monotonic_ms,
};

#[derive(Debug, Clone, Default)]
pub struct TsConfigResolved {
    pub base_url: Option<String>,
    pub paths: BTreeMap<String, Vec<String>>,
    pub source_files: Vec<String>,
}

#[derive(Debug, Clone)]
struct TsExportDef {
    file: String,
    exported_name: String,
    local_name: String,
    kind: String,
    line: usize,
    signature: String,
}

#[derive(Debug, Clone)]
enum TsReExport {
    Named {
        exported_name: String,
        imported_name: String,
        specifier: String,
        line: usize,
    },
    Star {
        specifier: String,
        line: usize,
    },
}

#[derive(Debug, Clone)]
struct TsImportBinding {
    local_name: String,
    imported_name: String, // "default", "*", or named export
    specifier: String,
    line: usize,
}

/// Strips JSONC `//` comments, `/* ... */` block comments, and trailing commas outside strings.
pub fn strip_jsonc(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut no_comments = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut in_str = false;
    let mut escaped = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            no_comments.push(b);
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            no_comments.push(b);
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        no_comments.push(b);
        i += 1;
    }

    // Remove trailing commas before `}` or `]` outside strings
    let s = String::from_utf8_lossy(&no_comments);
    let sb = s.as_bytes();
    let mut out = Vec::with_capacity(sb.len());
    let mut j = 0;
    in_str = false;
    escaped = false;
    while j < sb.len() {
        let b = sb[j];
        if in_str {
            out.push(b);
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            j += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            out.push(b);
            j += 1;
            continue;
        }
        if b == b',' {
            let mut k = j + 1;
            while k < sb.len() && sb[k].is_ascii_whitespace() {
                k += 1;
            }
            if k < sb.len() && (sb[k] == b'}' || sb[k] == b']') {
                j += 1;
                continue;
            }
        }
        out.push(b);
        j += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn load_tsconfig_resolved(root: &Path) -> TsConfigResolved {
    fn load_one(
        root: &Path,
        cfg_path: &Path,
        depth: usize,
        visited: &mut HashSet<PathBuf>,
    ) -> TsConfigResolved {
        if depth > 8 || !cfg_path.is_file() {
            return TsConfigResolved::default();
        }
        let canon = fs::canonicalize(cfg_path).unwrap_or_else(|_| cfg_path.to_path_buf());
        if !visited.insert(canon.clone()) {
            return TsConfigResolved::default();
        }
        let Ok(raw) = fs::read_to_string(&canon) else {
            return TsConfigResolved::default();
        };
        let cleaned = strip_jsonc(&raw);
        let Ok(val) = serde_json::from_str::<Value>(&cleaned) else {
            return TsConfigResolved::default();
        };

        let mut merged = if let Some(ext) = val.get("extends").and_then(Value::as_str) {
            let base_dir = canon.parent().unwrap_or(root);
            let mut cand = base_dir.join(ext);
            if !cand.is_file() && !ext.ends_with(".json") {
                cand = base_dir.join(format!("{ext}.json"));
            }
            load_one(root, &cand, depth + 1, visited)
        } else {
            TsConfigResolved::default()
        };

        if let Ok(rel) = canon.strip_prefix(root) {
            merged
                .source_files
                .push(rel.to_string_lossy().replace('\\', "/"));
        }

        if let Some(opts) = val.get("compilerOptions").and_then(Value::as_object) {
            if let Some(base_url) = opts.get("baseUrl").and_then(Value::as_str) {
                merged.base_url = Some(base_url.to_string());
            }
            if let Some(paths_obj) = opts.get("paths").and_then(Value::as_object) {
                for (pat, targets) in paths_obj {
                    if let Some(arr) = targets.as_array() {
                        let list: Vec<String> = arr
                            .iter()
                            .filter_map(Value::as_str)
                            .map(str::to_string)
                            .collect();
                        if !list.is_empty() {
                            merged.paths.insert(pat.clone(), list);
                        }
                    }
                }
            }
        }
        merged
    }

    let mut visited = HashSet::new();
    let ts_cfg = root.join("tsconfig.json");
    if ts_cfg.is_file() {
        load_one(root, &ts_cfg, 0, &mut visited)
    } else {
        load_one(root, &root.join("jsconfig.json"), 0, &mut visited)
    }
}

fn is_ts_source_file(rel: &str) -> bool {
    rel.ends_with(".ts")
        || rel.ends_with(".tsx")
        || rel.ends_with(".mts")
        || rel.ends_with(".cts")
        || rel.ends_with(".js")
        || rel.ends_with(".jsx")
        || rel.ends_with(".mjs")
        || rel.ends_with(".cjs")
}

/// Bump whenever TypeScript/NodeNext/CommonJS resolution rules change so stale SQLite snapshots invalidate.
pub const TS_SEMANTIC_ANALYZER_VERSION: &str = "ts-sem-v5";

/// Computes `(config_hash, tree_stamp)` for TypeScript/TSX sources and tsconfig/package.json.
pub fn compute_ts_stamps(root: &Path) -> (String, String) {
    crate::semantic_rust::run_on_semantic_pool(|| compute_ts_stamps_inner(root))
}

const TS_STAMP_MEMO_CAP: usize = 8;
const TS_STAMP_FSWATCH_MIN_FILES: usize = 256;
const TS_STAMP_UNSUPPORTED_COHERENCE_MS: u64 = 1_500;

struct TsStampMemoEntry {
    walk_epoch: u64,
    watch_seq: u64,
    env_key: [u8; 32],
    config_hash: String,
    tree_stamp: String,
    hashes: Arc<HashMap<String, [u8; 32]>>,
    walked: Arc<Vec<crate::search::WalkedFileEntry>>,
    tsconfig: Arc<TsConfigResolved>,
    computed_at_ms: u64,
    last_access_tick: u64,
    pending_index_handoff: bool,
}

fn ts_stamp_memo() -> &'static Mutex<HashMap<PathBuf, TsStampMemoEntry>> {
    static MEMO: OnceLock<Mutex<HashMap<PathBuf, TsStampMemoEntry>>> = OnceLock::new();
    MEMO.get_or_init(|| Mutex::new(HashMap::new()))
}

fn ts_stamp_env_key(canon_root: &Path) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    for name in ["OLEM_TSC_BIN", "OLEM_DISABLE_TSC", "OLEM_SCIP_PATH"] {
        h.update(name.as_bytes());
        h.update(b"=");
        h.update(
            std::env::var_os(name)
                .unwrap_or_default()
                .as_encoded_bytes(),
        );
        h.update(b"\0");
    }
    if let Ok(scip) = std::env::var("OLEM_SCIP_PATH") {
        let scip_path = PathBuf::from(scip);
        if !scip_path.starts_with(canon_root)
            && let Some(hash) = cached_file_blake3(&scip_path)
        {
            h.update(b"ext_scip:");
            h.update(&hash);
        }
    }
    *h.finalize().as_bytes()
}

fn current_ts_watch_seq(canon_root: &Path) -> Option<u64> {
    match crate::fswatch::query_watch_delta(canon_root, 0) {
        crate::fswatch::WatchDelta::Events { latest_seq, .. }
        | crate::fswatch::WatchDelta::Overflow(latest_seq) => Some(latest_seq),
        crate::fswatch::WatchDelta::Unsupported => None,
    }
}

enum TsStampLookupMode {
    ComputeStamps,
    FullIndex,
}

type TsWalkAndStamps = (
    Arc<Vec<crate::search::WalkedFileEntry>>,
    Arc<TsConfigResolved>,
    String,
    String,
    Arc<HashMap<String, [u8; 32]>>,
);

fn get_or_compute_ts_stamps(canon_root: &Path, mode: TsStampLookupMode) -> TsWalkAndStamps {
    let cur_epoch = current_walk_invalidation_epoch();
    let env_key = ts_stamp_env_key(canon_root);
    let now_ms = now_monotonic_ms();

    let candidate = ts_stamp_memo().lock().ok().and_then(|guard| {
        let entry = guard.get(canon_root)?;
        if entry.walk_epoch != cur_epoch || entry.env_key != env_key {
            return None;
        }
        let eligible = match mode {
            TsStampLookupMode::ComputeStamps => {
                entry.watch_seq != 0 && entry.walked.len() >= TS_STAMP_FSWATCH_MIN_FILES
            }
            TsStampLookupMode::FullIndex => {
                entry.pending_index_handoff
                    || (entry.watch_seq != 0 && entry.walked.len() >= TS_STAMP_FSWATCH_MIN_FILES)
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
            Arc::clone(&entry.tsconfig),
            entry.config_hash.clone(),
            entry.tree_stamp.clone(),
            Arc::clone(&entry.hashes),
        ))
    });

    if let Some((
        saved_seq,
        computed_at_ms,
        pending_handoff,
        walked,
        tsconfig,
        config_hash,
        tree_stamp,
        hashes,
    )) = candidate
    {
        let watch_delta = if saved_seq != 0 {
            crate::fswatch::query_watch_delta(canon_root, saved_seq)
        } else {
            crate::fswatch::WatchDelta::Unsupported
        };
        let reuse_seq = match watch_delta {
            crate::fswatch::WatchDelta::Events { latest_seq, events } if events.is_empty() => {
                Some(latest_seq)
            }
            crate::fswatch::WatchDelta::Unsupported
                if matches!(mode, TsStampLookupMode::FullIndex)
                    && pending_handoff
                    && now_ms.saturating_sub(computed_at_ms)
                        <= TS_STAMP_UNSUPPORTED_COHERENCE_MS =>
            {
                Some(0)
            }
            _ => None,
        };
        if let Some(next_seq) = reuse_seq {
            if let Ok(mut guard) = ts_stamp_memo().lock()
                && let Some(entry) = guard.get_mut(canon_root)
                && entry.walk_epoch == cur_epoch
                && entry.env_key == env_key
                && entry.config_hash == config_hash
                && entry.tree_stamp == tree_stamp
            {
                if next_seq != 0 {
                    entry.watch_seq = next_seq;
                }
                entry.last_access_tick = next_ts_sem_tick();
                entry.pending_index_handoff = matches!(mode, TsStampLookupMode::ComputeStamps);
            }
            return (walked, tsconfig, config_hash, tree_stamp, hashes);
        }
    }

    let pre_epoch = current_walk_invalidation_epoch();
    let pre_watch_seq = current_ts_watch_seq(canon_root);
    let walked = collect_walk_files_cached(canon_root).unwrap_or_default();
    let watch_seq = pre_watch_seq
        .or_else(|| current_ts_watch_seq(canon_root))
        .or_else(|| crate::fswatch::ensure_root_watcher(canon_root, None))
        .unwrap_or(0);
    let tsconfig = Arc::new(load_tsconfig_resolved(canon_root));
    let (config_hash, tree_stamp, hashes) = ts_stamps_from_walk(canon_root, &tsconfig, &walked);
    let hashes = Arc::new(hashes);

    if current_walk_invalidation_epoch() == pre_epoch
        && let Ok(mut guard) = ts_stamp_memo().lock()
    {
        if !guard.contains_key(canon_root)
            && guard.len() >= TS_STAMP_MEMO_CAP
            && let Some(victim) = guard
                .iter()
                .min_by_key(|(_, e)| e.last_access_tick)
                .map(|(k, _)| k.clone())
        {
            guard.remove(&victim);
        }
        guard.insert(
            canon_root.to_path_buf(),
            TsStampMemoEntry {
                walk_epoch: pre_epoch,
                watch_seq,
                env_key,
                config_hash: config_hash.clone(),
                tree_stamp: tree_stamp.clone(),
                hashes: Arc::clone(&hashes),
                walked: Arc::clone(&walked),
                tsconfig: Arc::clone(&tsconfig),
                computed_at_ms: now_monotonic_ms(),
                last_access_tick: next_ts_sem_tick(),
                pending_index_handoff: matches!(mode, TsStampLookupMode::ComputeStamps),
            },
        );
    }

    (walked, tsconfig, config_hash, tree_stamp, hashes)
}

fn compute_ts_stamps_inner(root: &Path) -> (String, String) {
    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let (_, _, cfg, tree, _) =
        get_or_compute_ts_stamps(&canon_root, TsStampLookupMode::ComputeStamps);
    (cfg, tree)
}

fn ts_stamps_from_walk(
    canon_root: &Path,
    tsconfig: &TsConfigResolved,
    walked: &[crate::search::WalkedFileEntry],
) -> (String, String, HashMap<String, [u8; 32]>) {
    let mut cfg_hasher = blake3::Hasher::new();
    cfg_hasher.update(b"analyzer:");
    cfg_hasher.update(TS_SEMANTIC_ANALYZER_VERSION.as_bytes());
    cfg_hasher.update(b"\n");
    let mut tree_hasher = blake3::Hasher::new();

    cfg_hasher.update(format!("{:?}:{:?}", tsconfig.base_url, tsconfig.paths).as_bytes());
    for name in ["OLEM_TSC_BIN", "OLEM_DISABLE_TSC", "OLEM_SCIP_PATH"] {
        cfg_hasher.update(name.as_bytes());
        cfg_hasher.update(
            std::env::var_os(name)
                .unwrap_or_default()
                .as_encoded_bytes(),
        );
        cfg_hasher.update(b"\0");
    }
    let mut cfg_paths: Vec<String> = tsconfig.source_files.clone();
    if canon_root.join("package.json").is_file() {
        cfg_paths.push("package.json".to_string());
    }
    cfg_paths.sort();
    cfg_paths.dedup();
    for rel in cfg_paths {
        cfg_hasher.update(rel.as_bytes());
        cfg_hasher.update(b"\0");
        if let Some(hash) = cached_file_blake3(&canon_root.join(&rel)) {
            cfg_hasher.update(&hash);
        }
        cfg_hasher.update(b"\n");
    }

    let scip_candidate = std::env::var("OLEM_SCIP_PATH")
        .ok()
        .map(PathBuf::from)
        .unwrap_or_else(|| canon_root.join("index.scip"));
    if let Some(hash) = cached_file_blake3(&scip_candidate) {
        cfg_hasher.update(b"scip:");
        cfg_hasher.update(&hash);
    }

    let src_files: Vec<(&str, &Path)> = walked
        .iter()
        .filter(|e| is_ts_source_file(&e.rel_path))
        .map(|e| (e.rel_path.as_str(), e.abs_path.as_path()))
        .collect();
    let ts_hashes: Vec<(&str, Option<[u8; 32]>)> = src_files
        .par_iter()
        .map(|&(rel, path)| (rel, cached_file_blake3(path)))
        .collect();
    let mut hashes = HashMap::with_capacity(ts_hashes.len());
    for (rel, hash_opt) in ts_hashes {
        tree_hasher.update(rel.as_bytes());
        tree_hasher.update(b"\0");
        if let Some(hash) = hash_opt {
            tree_hasher.update(&hash);
            hashes.insert(rel.to_string(), hash);
        }
        tree_hasher.update(b"\n");
    }

    (
        cfg_hasher.finalize().to_hex().to_string(),
        tree_hasher.finalize().to_hex().to_string(),
        hashes,
    )
}

fn normalize_rel_path(path: &Path) -> String {
    let mut parts: Vec<String> = Vec::new();
    for comp in path.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                parts.pop();
            }
            std::path::Component::Normal(s) => {
                parts.push(s.to_string_lossy().into_owned());
            }
            _ => {}
        }
    }
    parts.join("/")
}

fn try_match_ts_file(candidate_rel: &str, known_files: &HashSet<String>) -> Option<String> {
    let norm = normalize_rel_path(Path::new(candidate_rel));
    // TypeScript NodeNext / Node16 extension substitution rules:
    // `.mjs` -> `.mts` / `.d.mts` / `.mjs`, `.cjs` -> `.cts` / `.d.cts` / `.cjs`,
    // `.js` -> `.ts` / `.tsx` / `.d.ts` / `.js` / `.jsx`, `.jsx` -> `.tsx` / `.ts` / `.d.ts` / `.jsx` / `.js`.
    if let Some(stem) = norm.strip_suffix(".mjs") {
        for ext in [".mts", ".d.mts", ".mjs"] {
            let cand = format!("{stem}{ext}");
            if known_files.contains(&cand) {
                return Some(cand);
            }
        }
        return None;
    }
    if let Some(stem) = norm.strip_suffix(".cjs") {
        for ext in [".cts", ".d.cts", ".cjs"] {
            let cand = format!("{stem}{ext}");
            if known_files.contains(&cand) {
                return Some(cand);
            }
        }
        return None;
    }
    if let Some(stem) = norm.strip_suffix(".js") {
        for ext in [".ts", ".tsx", ".d.ts", ".js", ".jsx"] {
            let cand = format!("{stem}{ext}");
            if known_files.contains(&cand) {
                return Some(cand);
            }
        }
        return None;
    }
    if let Some(stem) = norm.strip_suffix(".jsx") {
        for ext in [".tsx", ".ts", ".d.ts", ".jsx", ".js"] {
            let cand = format!("{stem}{ext}");
            if known_files.contains(&cand) {
                return Some(cand);
            }
        }
        return None;
    }

    if known_files.contains(&norm) {
        return Some(norm);
    }
    for ext in [
        ".ts", ".tsx", ".mts", ".cts", ".d.ts", ".d.mts", ".d.cts", ".js", ".jsx", ".mjs", ".cjs",
    ] {
        let cand = format!("{norm}{ext}");
        if known_files.contains(&cand) {
            return Some(cand);
        }
    }
    for idx in [
        "/index.ts",
        "/index.tsx",
        "/index.mts",
        "/index.cts",
        "/index.d.ts",
        "/index.js",
        "/index.jsx",
        "/index.mjs",
        "/index.cjs",
    ] {
        let cand = format!("{norm}{idx}");
        if known_files.contains(&cand) {
            return Some(cand);
        }
    }
    None
}

pub fn resolve_ts_module_specifier(
    from_file: &str,
    specifier: &str,
    tsconfig: &TsConfigResolved,
    known_files: &HashSet<String>,
) -> Option<(String, String)> {
    let spec = specifier.trim();
    if spec.is_empty() {
        return None;
    }

    // 1. Relative imports (`./`, `../`)
    if spec.starts_with("./") || spec.starts_with("../") {
        let base = Path::new(from_file).parent().unwrap_or(Path::new(""));
        let joined = normalize_rel_path(&base.join(spec));
        if let Some(hit) = try_match_ts_file(&joined, known_files) {
            return Some((hit, format!("ts_relative:{spec}")));
        }
        return None;
    }

    let base_prefix = tsconfig
        .base_url
        .as_deref()
        .unwrap_or(".")
        .trim_start_matches("./")
        .trim_end_matches('/');

    // 2. tsconfig.json `paths` aliases (wildcard `*` or exact)
    for (pattern, targets) in &tsconfig.paths {
        if let Some((pat_pre, pat_suf)) = pattern.split_once('*') {
            if spec.starts_with(pat_pre)
                && spec.ends_with(pat_suf)
                && spec.len() >= pat_pre.len() + pat_suf.len()
            {
                let captured = &spec[pat_pre.len()..spec.len() - pat_suf.len()];
                for tgt in targets {
                    let replaced = tgt.replace('*', captured);
                    let candidate = if base_prefix.is_empty() || base_prefix == "." {
                        replaced.clone()
                    } else {
                        format!("{base_prefix}/{replaced}")
                    };
                    if let Some(hit) = try_match_ts_file(&candidate, known_files) {
                        return Some((hit, format!("tsconfig_path:{pattern}->{tgt}")));
                    }
                }
            }
        } else if spec == pattern {
            for tgt in targets {
                let candidate = if base_prefix.is_empty() || base_prefix == "." {
                    tgt.clone()
                } else {
                    format!("{base_prefix}/{tgt}")
                };
                if let Some(hit) = try_match_ts_file(&candidate, known_files) {
                    return Some((hit, format!("tsconfig_path:{pattern}->{tgt}")));
                }
            }
        }
    }

    // 3. `baseUrl` non-relative resolution
    if tsconfig.base_url.is_some() {
        let candidate = if base_prefix.is_empty() || base_prefix == "." {
            spec.to_string()
        } else {
            format!("{base_prefix}/{spec}")
        };
        if let Some(hit) = try_match_ts_file(&candidate, known_files) {
            return Some((hit, format!("tsconfig_baseurl:{spec}")));
        }
    }

    None
}

fn unquote_js_str(raw: &str) -> String {
    let t = raw.trim();
    if (t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')) {
        t[1..t.len().saturating_sub(1)].to_string()
    } else {
        t.to_string()
    }
}

fn normalize_sig(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn first_header(node: Node<'_>, source: &str) -> String {
    let slice = &source[node.start_byte()..node.end_byte()];
    let head = slice.split('{').next().unwrap_or(slice);
    normalize_sig(head)
}

#[derive(Debug, Clone)]
struct TsLocalDef {
    name: String,
    start_line: usize,
    end_line: usize,
    class: Option<String>,
}

fn collect_local_defs(
    node: Node<'_>,
    source: &str,
    class: Option<&str>,
    out: &mut Vec<TsLocalDef>,
) {
    let name_of = |n: Node<'_>| -> Option<String> {
        n.child_by_field_name("name")
            .map(|x| source[x.start_byte()..x.end_byte()].trim().to_string())
            .filter(|x| !x.is_empty())
    };
    let span = |n: Node<'_>| (n.start_position().row + 1, n.end_position().row + 1);
    let is_class = matches!(node.kind(), "class_declaration" | "class");
    let own_class = if is_class { name_of(node) } else { None };
    let in_class = if is_class {
        own_class.as_deref()
    } else {
        class
    };
    match node.kind() {
        "function_declaration" => {
            if let Some(name) = name_of(node) {
                let (start_line, end_line) = span(node);
                out.push(TsLocalDef {
                    name,
                    start_line,
                    end_line,
                    class: None,
                });
            }
        }
        "variable_declarator" => {
            let is_fn_val = node
                .child_by_field_name("value")
                .is_some_and(|v| matches!(v.kind(), "arrow_function" | "function_expression"));
            if is_fn_val && let Some(name) = name_of(node) {
                let (start_line, end_line) = span(node);
                out.push(TsLocalDef {
                    name,
                    start_line,
                    end_line,
                    class: None,
                });
            }
        }
        "method_definition" => {
            if let Some(name) = name_of(node) {
                let (start_line, end_line) = span(node);
                out.push(TsLocalDef {
                    name,
                    start_line,
                    end_line,
                    class: class.map(str::to_string),
                });
            }
        }
        _ => {}
    }
    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        collect_local_defs(ch, source, in_class, out);
    }
}

type ParsedTsFile = (
    Vec<TsExportDef>,
    Vec<TsReExport>,
    Vec<TsImportBinding>,
    Vec<(String, usize, String, EdgeKind)>,
    Vec<TsLocalDef>,
);

fn parse_ts_file(rel: &str, grammar: GrammarId, source: &str) -> ParsedTsFile {
    let mut exports = Vec::new();
    let mut reexports = Vec::new();
    let mut imports = Vec::new();
    // (from_symbol, line, referenced_ident, kind)
    let mut usages = Vec::new();
    let mut local_defs = Vec::new();

    let Some(tree) = parse_tree(grammar, source) else {
        return (exports, reexports, imports, usages, local_defs);
    };
    let root = tree.root_node();

    // Pass 1: Top-level imports & exports
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        match child.kind() {
            "import_statement" => {
                let line = child.start_position().row + 1;
                let Some(src_node) = child.child_by_field_name("source") else {
                    continue;
                };
                let spec = unquote_js_str(&source[src_node.start_byte()..src_node.end_byte()]);
                let mut ic = child.walk();
                for part in child.named_children(&mut ic) {
                    if part.kind() == "import_clause" {
                        extract_import_clause(part, source, &spec, line, &mut imports);
                    }
                }
            }
            "export_statement" => {
                let line = child.start_position().row + 1;
                let txt = &source[child.start_byte()..child.end_byte()];
                let is_default = txt.contains("export default");
                if let Some(src_node) = child.child_by_field_name("source") {
                    let spec = unquote_js_str(&source[src_node.start_byte()..src_node.end_byte()]);
                    if txt.contains("export *") {
                        reexports.push(TsReExport::Star {
                            specifier: spec,
                            line,
                        });
                    } else {
                        extract_export_clause_reexports(child, source, &spec, line, &mut reexports);
                    }
                } else if let Some(decl) = child.child_by_field_name("declaration") {
                    extract_exported_decl(rel, decl, source, is_default, &mut exports);
                } else {
                    // `export { foo, bar as baz }` or `export default Foo`
                    let mut ec = child.walk();
                    let mut found_clause = false;
                    for sub in child.named_children(&mut ec) {
                        if sub.kind() == "export_clause" {
                            found_clause = true;
                            let mut sc = sub.walk();
                            for spec_n in sub.named_children(&mut sc) {
                                if spec_n.kind() == "export_specifier" {
                                    let local = spec_n
                                        .child_by_field_name("name")
                                        .map(|n| {
                                            source[n.start_byte()..n.end_byte()].trim().to_string()
                                        })
                                        .unwrap_or_default();
                                    let exported = spec_n
                                        .child_by_field_name("alias")
                                        .map(|n| {
                                            source[n.start_byte()..n.end_byte()].trim().to_string()
                                        })
                                        .unwrap_or_else(|| local.clone());
                                    if !local.is_empty() {
                                        exports.push(TsExportDef {
                                            file: rel.to_string(),
                                            exported_name: exported,
                                            local_name: local.clone(),
                                            kind: "export".to_string(),
                                            line,
                                            signature: normalize_sig(txt),
                                        });
                                    }
                                }
                            }
                        } else if is_default
                            && matches!(
                                sub.kind(),
                                "identifier" | "function_declaration" | "class_declaration"
                            )
                        {
                            let local = if sub.kind() == "identifier" {
                                source[sub.start_byte()..sub.end_byte()].trim().to_string()
                            } else {
                                sub.child_by_field_name("name")
                                    .map(|n| {
                                        source[n.start_byte()..n.end_byte()].trim().to_string()
                                    })
                                    .unwrap_or_else(|| "default".to_string())
                            };
                            exports.push(TsExportDef {
                                file: rel.to_string(),
                                exported_name: "default".to_string(),
                                local_name: local,
                                kind: "default".to_string(),
                                line,
                                signature: first_header(sub, source),
                            });
                        }
                    }
                    let _ = found_clause;
                }
            }
            "lexical_declaration" | "variable_declaration" => {
                // CommonJS `const { a, b: alias } = require("./cost.cjs")` or `const mod = require("./cost.cjs")`
                extract_cjs_require_imports(child, source, &mut imports);
            }
            "expression_statement" => {
                // CommonJS `module.exports.foo = ...` / `exports.foo = ...` / `module.exports = { foo }`
                extract_cjs_exports(rel, child, source, &mut exports);
            }
            _ => {}
        }
    }

    // Pass 2: Walk body for calls, JSX component usage (`<Btn />`), and `implements` / `extends`
    fn walk_usages(
        node: Node<'_>,
        source: &str,
        cur_sym: Option<&str>,
        usages: &mut Vec<(String, usize, String, EdgeKind)>,
    ) {
        let kind = node.kind();
        let next_sym: Option<String> = match kind {
            "function_declaration" | "method_definition" | "class_declaration" => node
                .child_by_field_name("name")
                .map(|n| source[n.start_byte()..n.end_byte()].trim().to_string()),
            "variable_declarator" => {
                let is_fn_val = node
                    .child_by_field_name("value")
                    .is_some_and(|v| matches!(v.kind(), "arrow_function" | "function_expression"));
                if is_fn_val {
                    node.child_by_field_name("name")
                        .map(|n| source[n.start_byte()..n.end_byte()].trim().to_string())
                } else {
                    None
                }
            }
            _ => None,
        };
        let active_sym = next_sym.as_deref().or(cur_sym);
        let caller = active_sym.unwrap_or("<module>").to_string();
        let line = node.start_position().row + 1;

        match kind {
            "call_expression" => {
                if let Some(f) = node.child_by_field_name("function") {
                    let ftxt = source[f.start_byte()..f.end_byte()].trim();
                    let root_ident = ftxt.split('.').next().unwrap_or(ftxt).trim().to_string();
                    if !root_ident.is_empty() {
                        usages.push((caller.clone(), line, ftxt.to_string(), EdgeKind::Calls));
                        if root_ident != ftxt {
                            usages.push((caller.clone(), line, root_ident, EdgeKind::Calls));
                        }
                    }
                }
            }
            "new_expression" => {
                if let Some(ctor) = node.child_by_field_name("constructor") {
                    let ctxt = source[ctor.start_byte()..ctor.end_byte()].trim();
                    let root_ident = ctxt.split('.').next().unwrap_or(ctxt).trim().to_string();
                    if !root_ident.is_empty() {
                        usages.push((caller.clone(), line, ctxt.to_string(), EdgeKind::Calls));
                        if root_ident != ctxt {
                            usages.push((caller.clone(), line, root_ident, EdgeKind::Calls));
                        }
                    }
                }
            }
            "jsx_opening_element" | "jsx_self_closing_element" => {
                if let Some(name_n) = node.child_by_field_name("name") {
                    let tag = source[name_n.start_byte()..name_n.end_byte()].trim();
                    if tag.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
                        let root_ident = tag.split('.').next().unwrap_or(tag).to_string();
                        usages.push((caller.clone(), line, root_ident, EdgeKind::Calls));
                    }
                }
            }
            "implements_clause" => {
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    let t = source[ch.start_byte()..ch.end_byte()]
                        .split('<')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    if !t.is_empty() {
                        usages.push((caller.clone(), line, t, EdgeKind::ImplementsTrait));
                    }
                }
            }
            "type_identifier" => {
                let t = source[node.start_byte()..node.end_byte()]
                    .trim()
                    .to_string();
                if !t.is_empty() {
                    usages.push((caller.clone(), line, t, EdgeKind::TypeRef));
                }
            }
            _ => {}
        }

        let mut c = node.walk();
        for ch in node.named_children(&mut c) {
            walk_usages(ch, source, active_sym, usages);
        }
    }

    walk_usages(root, source, None, &mut usages);
    collect_local_defs(root, source, None, &mut local_defs);

    (exports, reexports, imports, usages, local_defs)
}

fn extract_cjs_require_imports(decl: Node<'_>, source: &str, out: &mut Vec<TsImportBinding>) {
    let line = decl.start_position().row + 1;
    let mut c = decl.walk();
    for ch in decl.named_children(&mut c) {
        if ch.kind() != "variable_declarator" {
            continue;
        }
        let Some(val) = ch.child_by_field_name("value") else {
            continue;
        };
        if val.kind() != "call_expression" {
            continue;
        }
        let is_require = val
            .child_by_field_name("function")
            .is_some_and(|f| source[f.start_byte()..f.end_byte()].trim() == "require");
        if !is_require {
            continue;
        }
        let Some(args) = val.child_by_field_name("arguments") else {
            continue;
        };
        let mut ac = args.walk();
        let spec_opt = args.named_children(&mut ac).next().and_then(|n| {
            matches!(n.kind(), "string" | "template_string")
                .then(|| unquote_js_str(&source[n.start_byte()..n.end_byte()]))
        });
        let Some(spec) = spec_opt else {
            continue;
        };
        let Some(name_n) = ch.child_by_field_name("name") else {
            continue;
        };
        match name_n.kind() {
            "identifier" => {
                let local = source[name_n.start_byte()..name_n.end_byte()]
                    .trim()
                    .to_string();
                if !local.is_empty() {
                    out.push(TsImportBinding {
                        local_name: local,
                        imported_name: "*".to_string(),
                        specifier: spec,
                        line,
                    });
                }
            }
            "object_pattern" => {
                let mut oc = name_n.walk();
                for prop in name_n.named_children(&mut oc) {
                    match prop.kind() {
                        "shorthand_property_identifier_pattern" => {
                            let id = source[prop.start_byte()..prop.end_byte()]
                                .trim()
                                .to_string();
                            if !id.is_empty() {
                                out.push(TsImportBinding {
                                    local_name: id.clone(),
                                    imported_name: id,
                                    specifier: spec.clone(),
                                    line,
                                });
                            }
                        }
                        "pair_pattern" => {
                            let imported = prop
                                .child_by_field_name("key")
                                .map(|n| source[n.start_byte()..n.end_byte()].trim().to_string())
                                .unwrap_or_default();
                            let local = prop
                                .child_by_field_name("value")
                                .map(|n| source[n.start_byte()..n.end_byte()].trim().to_string())
                                .unwrap_or_else(|| imported.clone());
                            if !imported.is_empty() && !local.is_empty() {
                                out.push(TsImportBinding {
                                    local_name: local,
                                    imported_name: imported,
                                    specifier: spec.clone(),
                                    line,
                                });
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
}

fn extract_cjs_exports(rel: &str, stmt: Node<'_>, source: &str, exports: &mut Vec<TsExportDef>) {
    let mut c = stmt.walk();
    for ch in stmt.named_children(&mut c) {
        if ch.kind() != "assignment_expression" {
            continue;
        }
        let (Some(left), Some(right)) = (
            ch.child_by_field_name("left"),
            ch.child_by_field_name("right"),
        ) else {
            continue;
        };
        let lhs = source[left.start_byte()..left.end_byte()].trim();
        let line = ch.start_position().row + 1;
        if let Some(name) = lhs
            .strip_prefix("module.exports.")
            .or_else(|| lhs.strip_prefix("exports."))
        {
            let clean = name.trim();
            if !clean.is_empty() && !clean.contains('.') {
                exports.push(TsExportDef {
                    file: rel.to_string(),
                    exported_name: clean.to_string(),
                    local_name: clean.to_string(),
                    kind: "cjs_export".to_string(),
                    line,
                    signature: first_header(ch, source),
                });
            }
        } else if lhs == "module.exports" && right.kind() == "object" {
            let mut oc = right.walk();
            for prop in right.named_children(&mut oc) {
                let name = match prop.kind() {
                    "shorthand_property_identifier" => source[prop.start_byte()..prop.end_byte()]
                        .trim()
                        .to_string(),
                    "pair" | "method_definition" => prop
                        .child_by_field_name("key")
                        .or_else(|| prop.child_by_field_name("name"))
                        .map(|n| source[n.start_byte()..n.end_byte()].trim().to_string())
                        .unwrap_or_default(),
                    _ => String::new(),
                };
                if !name.is_empty() {
                    exports.push(TsExportDef {
                        file: rel.to_string(),
                        exported_name: name.clone(),
                        local_name: name,
                        kind: "cjs_export".to_string(),
                        line: prop.start_position().row + 1,
                        signature: first_header(prop, source),
                    });
                }
            }
        } else if lhs == "module.exports"
            && matches!(
                right.kind(),
                "identifier"
                    | "function_expression"
                    | "function_declaration"
                    | "arrow_function"
                    | "class"
                    | "class_declaration"
            )
        {
            let local = if right.kind() == "identifier" {
                source[right.start_byte()..right.end_byte()]
                    .trim()
                    .to_string()
            } else {
                right
                    .child_by_field_name("name")
                    .map(|n| source[n.start_byte()..n.end_byte()].trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "default".to_string())
            };
            if !local.is_empty() {
                exports.push(TsExportDef {
                    file: rel.to_string(),
                    exported_name: "default".to_string(),
                    local_name: local,
                    kind: "cjs_default".to_string(),
                    line,
                    signature: first_header(ch, source),
                });
            }
        }
    }
}

fn extract_import_clause(
    clause: Node<'_>,
    source: &str,
    specifier: &str,
    line: usize,
    out: &mut Vec<TsImportBinding>,
) {
    let mut c = clause.walk();
    for ch in clause.named_children(&mut c) {
        match ch.kind() {
            "identifier" => {
                let local = source[ch.start_byte()..ch.end_byte()].trim().to_string();
                out.push(TsImportBinding {
                    local_name: local,
                    imported_name: "default".to_string(),
                    specifier: specifier.to_string(),
                    line,
                });
            }
            "namespace_import" => {
                let mut nc = ch.walk();
                for n in ch.named_children(&mut nc) {
                    if n.kind() == "identifier" {
                        let local = source[n.start_byte()..n.end_byte()].trim().to_string();
                        out.push(TsImportBinding {
                            local_name: local,
                            imported_name: "*".to_string(),
                            specifier: specifier.to_string(),
                            line,
                        });
                    }
                }
            }
            "named_imports" => {
                let mut nc = ch.walk();
                for spec in ch.named_children(&mut nc) {
                    if spec.kind() == "import_specifier" {
                        let imported = spec
                            .child_by_field_name("name")
                            .map(|n| source[n.start_byte()..n.end_byte()].trim().to_string())
                            .unwrap_or_default();
                        let local = spec
                            .child_by_field_name("alias")
                            .map(|n| source[n.start_byte()..n.end_byte()].trim().to_string())
                            .unwrap_or_else(|| imported.clone());
                        if !imported.is_empty() {
                            out.push(TsImportBinding {
                                local_name: local,
                                imported_name: imported,
                                specifier: specifier.to_string(),
                                line,
                            });
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn extract_export_clause_reexports(
    export_node: Node<'_>,
    source: &str,
    specifier: &str,
    line: usize,
    out: &mut Vec<TsReExport>,
) {
    let mut c = export_node.walk();
    for ch in export_node.named_children(&mut c) {
        if ch.kind() == "export_clause" {
            let mut sc = ch.walk();
            for spec in ch.named_children(&mut sc) {
                if spec.kind() == "export_specifier" {
                    let imported = spec
                        .child_by_field_name("name")
                        .map(|n| source[n.start_byte()..n.end_byte()].trim().to_string())
                        .unwrap_or_default();
                    let exported = spec
                        .child_by_field_name("alias")
                        .map(|n| source[n.start_byte()..n.end_byte()].trim().to_string())
                        .unwrap_or_else(|| imported.clone());
                    if !imported.is_empty() {
                        out.push(TsReExport::Named {
                            exported_name: exported,
                            imported_name: imported,
                            specifier: specifier.to_string(),
                            line,
                        });
                    }
                }
            }
        }
    }
}

fn extract_exported_decl(
    rel: &str,
    decl: Node<'_>,
    source: &str,
    is_default: bool,
    exports: &mut Vec<TsExportDef>,
) {
    let line = decl.start_position().row + 1;
    let sig = first_header(decl, source);
    match decl.kind() {
        "function_declaration"
        | "class_declaration"
        | "interface_declaration"
        | "type_alias_declaration"
        | "enum_declaration" => {
            let local = decl
                .child_by_field_name("name")
                .map(|n| source[n.start_byte()..n.end_byte()].trim().to_string())
                .unwrap_or_else(|| "default".to_string());
            let exported_name = if is_default {
                "default".to_string()
            } else {
                local.clone()
            };
            exports.push(TsExportDef {
                file: rel.to_string(),
                exported_name,
                local_name: local,
                kind: decl.kind().trim_end_matches("_declaration").to_string(),
                line,
                signature: sig,
            });
        }
        "lexical_declaration" | "variable_declaration" => {
            let mut c = decl.walk();
            for ch in decl.named_children(&mut c) {
                if ch.kind() == "variable_declarator"
                    && let Some(n) = ch.child_by_field_name("name")
                {
                    let name = source[n.start_byte()..n.end_byte()].trim().to_string();
                    exports.push(TsExportDef {
                        file: rel.to_string(),
                        exported_name: if is_default {
                            "default".to_string()
                        } else {
                            name.clone()
                        },
                        local_name: name,
                        kind: "const".to_string(),
                        line: ch.start_position().row + 1,
                        signature: first_header(ch, source),
                    });
                }
            }
        }
        _ => {}
    }
}

fn try_run_ts_semantic_tool(root: &Path) -> Option<Vec<SemanticEdge>> {
    if std::env::var("OLEM_DISABLE_TSC").ok().as_deref() == Some("1") {
        return None;
    }
    // Optional explicit semantic CLI override (emitting SCIP or JSON edges)
    if let Ok(bin) = std::env::var("OLEM_TSC_BIN")
        && !bin.trim().is_empty()
    {
        let ver_args = vec!["--version".to_string()];
        let check = olem_proto::run_command_bounded_sync(
            &bin,
            &ver_args,
            root,
            &[],
            std::time::Duration::from_secs(5),
            16 * 1024,
        )
        .ok()?;
        if check.success {
            let tmp = tempfile::tempdir().ok()?;
            let out_scip = tmp.path().join("ts_index.scip");
            let idx_args = vec![
                "index".to_string(),
                "--output".to_string(),
                out_scip.to_string_lossy().into_owned(),
            ];
            let run = olem_proto::run_command_bounded_sync(
                &bin,
                &idx_args,
                root,
                &[],
                std::time::Duration::from_secs(30),
                256 * 1024,
            )
            .ok()?;
            if run.success
                && out_scip.is_file()
                && let Ok(bytes) = fs::read(&out_scip)
            {
                let idx = decode_scip_index(&bytes);
                if let Some(edges) = extract_edges_from_scip(
                    root,
                    &idx,
                    "typescript",
                    EdgeSource::TypeScriptCompiler,
                ) && !edges.is_empty()
                {
                    return Some(edges);
                }
            }
        }
    }
    None
}

const TS_FILE_SEMANTIC_CACHE_CAP: usize = 131_072;
const MAX_TS_FILE_CACHE_BYTES: usize = 128 * 1024 * 1024;

struct CachedTsFileExtracted {
    blake3_hash: [u8; 32],
    interface_hash: [u8; 32],
    grammar: GrammarId,
    exports: Vec<TsExportDef>,
    reexports: Vec<TsReExport>,
    imports: Vec<TsImportBinding>,
    usages: Vec<(String, usize, String, EdgeKind)>,
    local_defs: Vec<TsLocalDef>,
    approx_bytes: usize,
    access_tick: std::sync::atomic::AtomicU64,
}

type TsFileSemanticCacheMap = HashMap<(PathBuf, String), Arc<CachedTsFileExtracted>>;

fn ts_file_semantic_cache() -> &'static RwLock<TsFileSemanticCacheMap> {
    static CACHE: OnceLock<RwLock<TsFileSemanticCacheMap>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

fn next_ts_sem_tick() -> u64 {
    static TICK: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    TICK.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// Builds the cross-file TypeScript/TSX semantic index for a worktree, sharing the exact
/// `SemanticIndexSnapshot` and `SemanticEdge` schema as Rust.
pub fn index_typescript_worktree(root: &Path, worktree_id: &str) -> Result<SemanticIndexSnapshot> {
    crate::semantic_rust::run_on_semantic_pool(|| {
        index_typescript_worktree_inner(root, worktree_id, ts_workspace_link_cache())
    })
}

/// Resolves same-file `this.method()` and plain local-function calls to a unique definition.
fn resolve_local_call(
    defs: &[TsLocalDef],
    line: usize,
    ident: &str,
) -> Option<(String, usize, String)> {
    let contains = |d: &TsLocalDef| d.start_line <= line && line <= d.end_line;
    if let Some(m) = ident.strip_prefix("this.") {
        if m.is_empty() || m.contains('.') {
            return None;
        }
        let cls = defs
            .iter()
            .filter(|d| d.class.is_some() && contains(d))
            .min_by_key(|d| d.end_line - d.start_line)?
            .class
            .as_deref()?;
        let mut cands = defs
            .iter()
            .filter(|d| d.name == m && d.class.as_deref() == Some(cls));
        let def = cands.next()?;
        if cands.next().is_some() || contains(def) {
            return None;
        }
        return Some((
            m.to_string(),
            def.start_line,
            format!("ts_this_call:{cls}.{m}"),
        ));
    }
    if ident.contains('.') {
        return None;
    }
    let mut cands = defs.iter().filter(|d| d.name == ident && d.class.is_none());
    let def = cands.next()?;
    if cands.next().is_some() || contains(def) {
        return None;
    }
    Some((
        ident.to_string(),
        def.start_line,
        format!("ts_local_call:{ident}"),
    ))
}

type TsExportOrigin = (String, String, usize, String);

#[derive(Clone, Debug, PartialEq, Eq)]
enum TsExportResolution {
    Missing,
    Found(TsExportOrigin),
    Ambiguous,
    Cycle,
}

struct TsExportResolver<'a> {
    tsconfig: &'a TsConfigResolved,
    known_files: &'a HashSet<String>,
    files: &'a HashMap<&'a str, &'a CachedTsFileExtracted>,
    memo: HashMap<(String, String), TsExportResolution>,
    cycle_hits: usize,
}

#[inline]
fn combine_back_depth(a: Option<usize>, b: Option<usize>) -> Option<usize> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

impl TsExportResolver<'_> {
    fn resolve(&mut self, file: &str, name: &str) -> TsExportResolution {
        self.cycle_hits = 0;
        self.visit(file, name, &mut HashMap::new()).0
    }

    fn visit(
        &mut self,
        file: &str,
        name: &str,
        active: &mut HashMap<(String, String), usize>,
    ) -> (TsExportResolution, Option<usize>) {
        let key = (file.to_string(), name.to_string());
        if let Some(hit) = self.memo.get(&key) {
            return (hit.clone(), None);
        }
        if let Some(&back_depth) = active.get(&key) {
            self.cycle_hits += 1;
            return (TsExportResolution::Cycle, Some(back_depth));
        }
        // Cap path enumeration through dense re-export cycles; depth 0 marks results unmemoizable.
        if active.len() >= 256 || self.cycle_hits > 1024 {
            return (TsExportResolution::Ambiguous, Some(0));
        }
        let depth = active.len() + 1;
        active.insert(key.clone(), depth);
        let (result, min_back) = self.visit_inner(file, name, active);
        active.remove(&key);
        let can_memoize = match min_back {
            None => true,
            Some(back_depth) => back_depth >= depth && result != TsExportResolution::Cycle,
        };
        if can_memoize {
            self.memo.insert(key, result.clone());
        }
        (result, min_back.filter(|&d| d < depth))
    }

    fn visit_inner(
        &mut self,
        file: &str,
        name: &str,
        active: &mut HashMap<(String, String), usize>,
    ) -> (TsExportResolution, Option<usize>) {
        let Some(&extracted) = self.files.get(file) else {
            return (TsExportResolution::Missing, None);
        };
        // Merged declarations and overloads export one name several times; the first definition wins.
        if let Some(d) = extracted.exports.iter().find(|d| d.exported_name == name) {
            let sym = if d.exported_name == "default" {
                &d.local_name
            } else {
                &d.exported_name
            };
            return (
                TsExportResolution::Found((
                    d.file.clone(),
                    sym.clone(),
                    d.line,
                    "direct_export".to_string(),
                )),
                None,
            );
        }
        let named = extracted
            .reexports
            .iter()
            .any(|r| matches!(r, TsReExport::Named { exported_name, .. } if exported_name == name));
        let mut result = TsExportResolution::Missing;
        let mut named_fallback = None;
        let mut min_back: Option<usize> = None;
        let mut saw_cycle = false;
        for rex in &extracted.reexports {
            let (specifier, imported_name, tag) = match rex {
                TsReExport::Named {
                    exported_name,
                    imported_name,
                    specifier,
                    ..
                } if exported_name == name => {
                    (specifier.as_str(), imported_name.as_str(), "reexport")
                }
                TsReExport::Star { specifier, .. } if !named && name != "default" => {
                    (specifier.as_str(), name, "reexport_star")
                }
                _ => continue,
            };
            let Some((next, via)) =
                resolve_ts_module_specifier(file, specifier, self.tsconfig, self.known_files)
            else {
                continue;
            };
            let (candidate, child_back) = self.visit(&next, imported_name, active);
            min_back = combine_back_depth(min_back, child_back);
            if child_back.is_some() || candidate == TsExportResolution::Cycle {
                saw_cycle = true;
            }
            match candidate {
                TsExportResolution::Found((f, sym, line, chain)) => match &result {
                    TsExportResolution::Found((old_f, old_sym, _, _)) => {
                        if old_f != &f || old_sym != &sym {
                            return (TsExportResolution::Ambiguous, min_back);
                        }
                    }
                    _ => {
                        result = TsExportResolution::Found((
                            f,
                            sym,
                            line,
                            format!("{tag}({file}->{via})/{chain}"),
                        ))
                    }
                },
                TsExportResolution::Ambiguous => return (TsExportResolution::Ambiguous, min_back),
                TsExportResolution::Missing if tag == "reexport" && named_fallback.is_none() => {
                    named_fallback = Some((
                        next,
                        imported_name.to_string(),
                        1,
                        format!("reexport({file}->{via})"),
                    ));
                }
                TsExportResolution::Cycle | TsExportResolution::Missing => {}
            }
        }
        if result == TsExportResolution::Missing
            && let Some(origin) = named_fallback
        {
            result = TsExportResolution::Found(origin);
        }
        if saw_cycle && result == TsExportResolution::Missing {
            result = TsExportResolution::Cycle;
        }
        (result, min_back)
    }
}

struct TsLinkedFile {
    hash: [u8; 32],
    grammar: GrammarId,
    interface_hash: [u8; 32],
    edges: Vec<SemanticEdge>,
    dependencies: Vec<String>,
}

struct TsWorkspaceLinks {
    config_hash: String,
    files: HashMap<String, Arc<TsLinkedFile>>,
    reverse: HashMap<String, HashSet<String>>,
}

impl TsWorkspaceLinks {
    fn approx_bytes(&self) -> usize {
        self.files
            .iter()
            .map(|(rel, file)| {
                256 + rel.len()
                    + file
                        .dependencies
                        .iter()
                        .map(|d| 96 + d.len() + rel.len())
                        .sum::<usize>()
                    + file
                        .edges
                        .iter()
                        .map(|e| {
                            std::mem::size_of::<SemanticEdge>()
                                + e.from_file.len()
                                + e.from_symbol.len()
                                + e.to_file.len()
                                + e.to_symbol.len()
                                + e.detail.len()
                        })
                        .sum::<usize>()
            })
            .sum()
    }
}

fn ts_workspace_link_cache() -> &'static RwLock<HashMap<PathBuf, Arc<TsWorkspaceLinks>>> {
    static CACHE: OnceLock<RwLock<HashMap<PathBuf, Arc<TsWorkspaceLinks>>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

fn ts_interface_hash(file: &CachedTsFileExtracted) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    for def in &file.exports {
        h.update(b"def");
        for value in [
            &def.exported_name,
            &def.local_name,
            &def.kind,
            &def.signature,
        ] {
            h.update(&(value.len() as u64).to_le_bytes());
            h.update(value.as_bytes());
        }
        h.update(&(def.line as u64).to_le_bytes());
    }
    for rex in &file.reexports {
        match rex {
            TsReExport::Named {
                exported_name,
                imported_name,
                specifier,
                line,
            } => {
                h.update(b"named");
                for value in [exported_name, imported_name, specifier] {
                    h.update(&(value.len() as u64).to_le_bytes());
                    h.update(value.as_bytes());
                }
                h.update(&(*line as u64).to_le_bytes());
            }
            TsReExport::Star { specifier, line } => {
                h.update(b"star");
                h.update(&(specifier.len() as u64).to_le_bytes());
                h.update(specifier.as_bytes());
                h.update(&(*line as u64).to_le_bytes());
            }
        }
    }
    *h.finalize().as_bytes()
}

const MAX_TS_INCREMENTAL_STRUCTURAL_CHANGES: usize = 256;

fn strip_ts_js_ext(segment: &str) -> &str {
    for ext in [
        ".d.mts", ".d.cts", ".d.ts", ".tsx", ".mts", ".cts", ".jsx", ".mjs", ".cjs", ".ts", ".js",
    ] {
        if let Some(stem) = segment.strip_suffix(ext) {
            return stem;
        }
    }
    segment
}

fn ts_dirty_link_files(
    config_hash: &str,
    tsconfig: &TsConfigResolved,
    files: &HashMap<&str, &CachedTsFileExtracted>,
    previous: Option<&TsWorkspaceLinks>,
) -> HashSet<String> {
    let Some(previous) = previous.filter(|p| p.config_hash == config_hash) else {
        return files.keys().map(|rel| rel.to_string()).collect();
    };
    let mut added: Vec<&str> = Vec::new();
    let mut removed: Vec<&str> = Vec::new();
    for &rel in files.keys() {
        if !previous.files.contains_key(rel) {
            added.push(rel);
        }
    }
    for rel in previous.files.keys() {
        if !files.contains_key(rel.as_str()) {
            removed.push(rel.as_str());
        }
    }
    if added.len() + removed.len() > MAX_TS_INCREMENTAL_STRUCTURAL_CHANGES {
        return files.keys().map(|rel| rel.to_string()).collect();
    }

    let mut dirty = HashSet::new();
    let mut propagate = Vec::new();
    for &del in &removed {
        propagate.push(del.to_string());
    }
    for (&rel, file) in files {
        let Some(old) = previous.files.get(rel) else {
            continue;
        };
        if old.hash != file.blake3_hash || old.grammar != file.grammar {
            dirty.insert(rel.to_string());
            if old.interface_hash != file.interface_hash || old.grammar != file.grammar {
                propagate.push(rel.to_string());
            }
        }
    }

    if !added.is_empty() {
        let mut added_set: HashSet<String> = HashSet::with_capacity(added.len());
        let mut added_stems: HashSet<&str> = HashSet::with_capacity(added.len() * 2);
        let mut has_added_index = false;
        for &add in &added {
            dirty.insert(add.to_string());
            added_set.insert(add.to_string());
            let (parent, fname) = add.rsplit_once('/').unwrap_or(("", add));
            let stem = strip_ts_js_ext(fname);
            added_stems.insert(stem);
            if stem == "index" {
                has_added_index = true;
                if let Some(dir_name) = parent.rsplit('/').next()
                    && !dir_name.is_empty()
                {
                    added_stems.insert(dir_name);
                }
            }
        }

        let base_prefix = tsconfig
            .base_url
            .as_deref()
            .unwrap_or(".")
            .trim_start_matches("./")
            .trim_end_matches('/');
        let mut added_exact_aliases: HashSet<&str> = HashSet::new();
        let mut added_wildcard_patterns: Vec<(&str, &str)> = Vec::new();
        for (pattern, targets) in &tsconfig.paths {
            if let Some((pat_pre, pat_suf)) = pattern.split_once('*') {
                added_wildcard_patterns.push((pat_pre, pat_suf));
            } else {
                for tgt in targets {
                    let candidate = if base_prefix.is_empty() || base_prefix == "." {
                        tgt.clone()
                    } else {
                        format!("{base_prefix}/{tgt}")
                    };
                    if try_match_ts_file(&candidate, &added_set).is_some() {
                        added_exact_aliases.insert(pattern.as_str());
                        break;
                    }
                }
            }
        }

        for (&rel, file) in files {
            if added_set.contains(rel) {
                continue;
            }
            let raw_specs = file
                .imports
                .iter()
                .map(|imp| imp.specifier.as_str())
                .chain(file.reexports.iter().map(|rex| match rex {
                    TsReExport::Named { specifier, .. } | TsReExport::Star { specifier, .. } => {
                        specifier.as_str()
                    }
                }));
            for spec in raw_specs {
                let trimmed = spec.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let no_trail = trimmed.trim_end_matches('/');
                let last_seg = no_trail.rsplit('/').next().unwrap_or(no_trail);
                let seg_stem = strip_ts_js_ext(last_seg);
                let maybe_matches = added_stems.contains(seg_stem)
                    || (has_added_index
                        && (last_seg.is_empty() || last_seg == "." || last_seg == ".."))
                    || added_exact_aliases.contains(trimmed)
                    || added_wildcard_patterns.iter().any(|&(pre, suf)| {
                        trimmed.starts_with(pre)
                            && trimmed.ends_with(suf)
                            && trimmed.len() >= pre.len() + suf.len()
                    });
                if maybe_matches
                    && resolve_ts_module_specifier(rel, trimmed, tsconfig, &added_set).is_some()
                {
                    dirty.insert(rel.to_string());
                    propagate.push(rel.to_string());
                    break;
                }
            }
        }
    }

    let mut visited = HashSet::new();
    while let Some(rel) = propagate.pop() {
        if !visited.insert(rel.clone()) {
            continue;
        }
        if let Some(dependents) = previous.reverse.get(&rel) {
            for dep in dependents {
                if files.contains_key(dep.as_str()) {
                    dirty.insert(dep.clone());
                }
                propagate.push(dep.clone());
            }
        }
    }
    dirty
}

fn index_typescript_worktree_inner(
    root: &Path,
    worktree_id: &str,
    link_cache: &RwLock<HashMap<PathBuf, Arc<TsWorkspaceLinks>>>,
) -> Result<SemanticIndexSnapshot> {
    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let (walked, tsconfig, config_hash, tree_stamp, hashes) =
        get_or_compute_ts_stamps(&canon_root, TsStampLookupMode::FullIndex);
    let ts_entries: Vec<&crate::search::WalkedFileEntry> = walked
        .iter()
        .filter(|e| is_ts_source_file(&e.rel_path))
        .collect();

    let extracted_files: Vec<(String, Arc<CachedTsFileExtracted>, bool)> = ts_entries
        .par_iter()
        .filter_map(|e| {
            let file_hash = *hashes.get(&e.rel_path)?;
            let cache_key = (canon_root.clone(), e.rel_path.clone());
            if let Ok(guard) = ts_file_semantic_cache().read()
                && let Some(hit) = guard.get(&cache_key)
                && hit.blake3_hash == file_hash
                && hit.grammar == e.grammar
            {
                hit.access_tick
                    .store(next_ts_sem_tick(), std::sync::atomic::Ordering::Relaxed);
                return Some((e.rel_path.clone(), Arc::clone(hit), false));
            }
            let text = load_cached_search_text(&e.abs_path).or_else(|| {
                fs::read(&e.abs_path)
                    .ok()
                    .map(|b| Arc::from(DecodedFile::decode_text(&b)))
            })?;
            let (exports, reexports, imports, usages, local_defs) =
                parse_ts_file(&e.rel_path, e.grammar, &text);
            let approx_bytes = 128
                + exports.len() * 128
                + reexports.len() * 96
                + imports.len() * 96
                + usages.len() * 64
                + local_defs.len() * 64;
            let mut fresh = CachedTsFileExtracted {
                blake3_hash: file_hash,
                interface_hash: [0; 32],
                grammar: e.grammar,
                exports,
                reexports,
                imports,
                usages,
                local_defs,
                approx_bytes,
                access_tick: std::sync::atomic::AtomicU64::new(next_ts_sem_tick()),
            };
            fresh.interface_hash = ts_interface_hash(&fresh);
            Some((e.rel_path.clone(), Arc::new(fresh), true))
        })
        .collect();

    if extracted_files.iter().any(|(_, _, is_new)| *is_new)
        && let Ok(mut guard) = ts_file_semantic_cache().write()
    {
        for (rel, arc, is_new) in &extracted_files {
            if *is_new {
                guard.insert((canon_root.clone(), rel.clone()), Arc::clone(arc));
            }
        }
        let total_bytes: usize = guard.values().map(|v| v.approx_bytes).sum();
        if guard.len() > TS_FILE_SEMANTIC_CACHE_CAP || total_bytes > MAX_TS_FILE_CACHE_BYTES {
            let mut ticks: Vec<((PathBuf, String), u64, usize)> = guard
                .iter()
                .map(|(k, v)| {
                    (
                        k.clone(),
                        v.access_tick.load(std::sync::atomic::Ordering::Relaxed),
                        v.approx_bytes,
                    )
                })
                .collect();
            ticks.sort_unstable_by_key(|(_, t, _)| *t);
            let target_len = TS_FILE_SEMANTIC_CACHE_CAP * 3 / 4;
            let target_bytes = MAX_TS_FILE_CACHE_BYTES * 3 / 4;
            let mut cur_bytes = total_bytes;
            for (k, _, b) in ticks {
                if guard.len() <= target_len && cur_bytes <= target_bytes {
                    break;
                }
                if guard.remove(&k).is_some() {
                    cur_bytes = cur_bytes.saturating_sub(b);
                }
            }
        }
    }

    let known_files: HashSet<String> = extracted_files
        .iter()
        .map(|(rel, _, _)| rel.clone())
        .collect();
    let files: HashMap<&str, &CachedTsFileExtracted> = extracted_files
        .iter()
        .map(|(rel, extracted, _)| (rel.as_str(), extracted.as_ref()))
        .collect();

    let exports: Vec<ExportedSymbolSig> = extracted_files
        .iter()
        .flat_map(|(_, file, _)| &file.exports)
        .map(|d| ExportedSymbolSig {
            file: d.file.clone(),
            symbol: if d.exported_name == "default" {
                d.local_name.clone()
            } else {
                d.exported_name.clone()
            },
            kind: d.kind.clone(),
            signature: d.signature.clone(),
            sig_hash: blake3::hash(d.signature.as_bytes()).to_hex().to_string(),
            line: d.line,
        })
        .collect();

    // Tier 1: Existing SCIP index
    let scip_path = std::env::var("OLEM_SCIP_PATH")
        .ok()
        .map(PathBuf::from)
        .unwrap_or_else(|| canon_root.join("index.scip"));
    if scip_path.is_file()
        && let Ok(bytes) = fs::read(&scip_path)
    {
        let idx = decode_scip_index(&bytes);
        if let Some(edges) =
            extract_edges_from_scip(&canon_root, &idx, "typescript", EdgeSource::Scip)
            && !edges.is_empty()
        {
            return Ok(SemanticIndexSnapshot {
                worktree_id: worktree_id.to_string(),
                lang: "typescript".to_string(),
                config_hash,
                tree_stamp,
                edges,
                exports,
            });
        }
    }

    // Tier 2: Runnable TypeScript semantic tool
    if let Some(edges) = try_run_ts_semantic_tool(&canon_root) {
        return Ok(SemanticIndexSnapshot {
            worktree_id: worktree_id.to_string(),
            lang: "typescript".to_string(),
            config_hash,
            tree_stamp,
            edges,
            exports,
        });
    }

    let previous = link_cache
        .read()
        .ok()
        .and_then(|cache| cache.get(&canon_root).cloned());
    let dirty = ts_dirty_link_files(&config_hash, &tsconfig, &files, previous.as_deref());
    let mut resolver = TsExportResolver {
        tsconfig: &tsconfig,
        known_files: &known_files,
        files: &files,
        memo: HashMap::new(),
        cycle_hits: 0,
    };
    let mut linked_files = HashMap::with_capacity(files.len());
    for (rel, extracted, _) in &extracted_files {
        if !dirty.contains(rel.as_str())
            && let Some(hit) = previous.as_ref().and_then(|p| p.files.get(rel))
        {
            linked_files.insert(rel.clone(), Arc::clone(hit));
            continue;
        }
        let mut edges = Vec::new();
        let mut seen = HashSet::new();
        let mut push_edge = |edge: SemanticEdge| {
            let key = (
                edge.from_symbol.clone(),
                edge.from_line,
                edge.to_file.clone(),
                edge.to_symbol.clone(),
                edge.kind,
            );
            if seen.insert(key) {
                edges.push(edge);
            }
        };
        let imps = &extracted.imports;
        // local_name -> (target_file, target_symbol, target_line, resolution_detail)
        let mut resolved_bindings: HashMap<String, (String, String, usize, String)> =
            HashMap::new();
        // namespace_name -> target_module_file
        let mut namespace_bindings: HashMap<String, (String, String)> = HashMap::new();

        for imp in imps {
            let Some((mod_file, mod_via)) =
                resolve_ts_module_specifier(rel, &imp.specifier, &tsconfig, &known_files)
            else {
                continue;
            };

            if imp.imported_name == "*" {
                namespace_bindings
                    .insert(imp.local_name.clone(), (mod_file.clone(), mod_via.clone()));
                push_edge(SemanticEdge {
                    from_file: rel.clone(),
                    from_symbol: "<module>".to_string(),
                    from_line: imp.line,
                    to_file: mod_file,
                    to_symbol: "*".to_string(),
                    to_line: 1,
                    kind: EdgeKind::Imports,
                    source: EdgeSource::SyntaxInferred,
                    detail: mod_via,
                });
                continue;
            }

            let (to_file, to_sym, to_line, chain) =
                match resolver.resolve(&mod_file, &imp.imported_name) {
                    TsExportResolution::Found(origin) => origin,
                    _ => {
                        let sym = if imp.imported_name == "default" {
                            imp.local_name.clone()
                        } else {
                            imp.imported_name.clone()
                        };
                        (mod_file.clone(), sym, 1, "module_fallback".to_string())
                    }
                };

            let detail = format!("{mod_via}|{chain}");
            resolved_bindings.insert(
                imp.local_name.clone(),
                (to_file.clone(), to_sym.clone(), to_line, detail.clone()),
            );
            push_edge(SemanticEdge {
                from_file: rel.clone(),
                from_symbol: "<module>".to_string(),
                from_line: imp.line,
                to_file,
                to_symbol: to_sym,
                to_line,
                kind: EdgeKind::Imports,
                source: EdgeSource::SyntaxInferred,
                detail,
            });
        }

        // Emit explicit ReExports edges for barrel files
        {
            for rex in &extracted.reexports {
                match rex {
                    TsReExport::Named {
                        exported_name,
                        imported_name,
                        specifier,
                        line,
                    } => {
                        if let Some((mod_file, mod_via)) =
                            resolve_ts_module_specifier(rel, specifier, &tsconfig, &known_files)
                        {
                            push_edge(SemanticEdge {
                                from_file: rel.clone(),
                                from_symbol: exported_name.clone(),
                                from_line: *line,
                                to_file: mod_file,
                                to_symbol: imported_name.clone(),
                                to_line: 1,
                                kind: EdgeKind::ReExports,
                                source: EdgeSource::SyntaxInferred,
                                detail: mod_via,
                            });
                        }
                    }
                    TsReExport::Star { specifier, line } => {
                        if let Some((mod_file, mod_via)) =
                            resolve_ts_module_specifier(rel, specifier, &tsconfig, &known_files)
                        {
                            push_edge(SemanticEdge {
                                from_file: rel.clone(),
                                from_symbol: "*".to_string(),
                                from_line: *line,
                                to_file: mod_file,
                                to_symbol: "*".to_string(),
                                to_line: 1,
                                kind: EdgeKind::ReExports,
                                source: EdgeSource::SyntaxInferred,
                                detail: mod_via,
                            });
                        }
                    }
                }
            }
        }

        // Resolve call / JSX / implements / type references against file's resolved imports
        {
            for (from_sym, line, ident, kind) in &extracted.usages {
                if let Some((ns, member)) = ident.split_once('.')
                    && let Some((ns_file, ns_via)) = namespace_bindings.get(ns)
                {
                    let (to_file, to_sym, to_line, chain) = match resolver.resolve(ns_file, member)
                    {
                        TsExportResolution::Found(origin) => origin,
                        _ => (
                            ns_file.clone(),
                            member.to_string(),
                            1,
                            "ns_member".to_string(),
                        ),
                    };
                    push_edge(SemanticEdge {
                        from_file: rel.clone(),
                        from_symbol: from_sym.clone(),
                        from_line: *line,
                        to_file,
                        to_symbol: to_sym,
                        to_line,
                        kind: *kind,
                        source: EdgeSource::SyntaxInferred,
                        detail: format!("{ns_via}|{chain}"),
                    });
                    continue;
                }
                if let Some((to_file, to_sym, to_line, detail)) = resolved_bindings.get(ident) {
                    push_edge(SemanticEdge {
                        from_file: rel.clone(),
                        from_symbol: from_sym.clone(),
                        from_line: *line,
                        to_file: to_file.clone(),
                        to_symbol: to_sym.clone(),
                        to_line: *to_line,
                        kind: *kind,
                        source: EdgeSource::SyntaxInferred,
                        detail: detail.clone(),
                    });
                } else if let Some((ns_file, ns_via)) = namespace_bindings.get(ident) {
                    // Direct call / instantiation on a CommonJS `const Foo = require("./foo")`
                    // binding whose target exports via `module.exports = Foo`.
                    if let TsExportResolution::Found((to_file, to_sym, to_line, chain)) =
                        resolver.resolve(ns_file, "default")
                    {
                        push_edge(SemanticEdge {
                            from_file: rel.clone(),
                            from_symbol: from_sym.clone(),
                            from_line: *line,
                            to_file,
                            to_symbol: to_sym,
                            to_line,
                            kind: *kind,
                            source: EdgeSource::SyntaxInferred,
                            detail: format!("{ns_via}|{chain}"),
                        });
                    }
                } else if *kind == EdgeKind::Calls
                    && !imps.iter().any(|imp| imp.local_name == *ident)
                    && let Some((to_sym, to_line, detail)) =
                        resolve_local_call(&extracted.local_defs, *line, ident)
                {
                    push_edge(SemanticEdge {
                        from_file: rel.clone(),
                        from_symbol: from_sym.clone(),
                        from_line: *line,
                        to_file: rel.clone(),
                        to_symbol: to_sym,
                        to_line,
                        kind: *kind,
                        source: EdgeSource::SyntaxInferred,
                        detail,
                    });
                }
            }
        }
        let mut dependencies: Vec<String> = extracted
            .imports
            .iter()
            .map(|imp| imp.specifier.as_str())
            .chain(extracted.reexports.iter().map(|rex| match rex {
                TsReExport::Named { specifier, .. } | TsReExport::Star { specifier, .. } => {
                    specifier.as_str()
                }
            }))
            .filter_map(|specifier| {
                resolve_ts_module_specifier(rel, specifier, &tsconfig, &known_files)
                    .map(|(file, _)| file)
            })
            .collect();
        dependencies.sort_unstable();
        dependencies.dedup();
        linked_files.insert(
            rel.clone(),
            Arc::new(TsLinkedFile {
                hash: extracted.blake3_hash,
                grammar: extracted.grammar,
                interface_hash: extracted.interface_hash,
                edges,
                dependencies,
            }),
        );
    }

    let edges = extracted_files
        .iter()
        .flat_map(|(rel, _, _)| linked_files[rel].edges.iter().cloned())
        .collect();
    let mut reverse: HashMap<String, HashSet<String>> = HashMap::new();
    for (rel, file) in &linked_files {
        for dep in &file.dependencies {
            reverse.entry(dep.clone()).or_default().insert(rel.clone());
        }
    }
    let linked = Arc::new(TsWorkspaceLinks {
        config_hash: config_hash.clone(),
        files: linked_files,
        reverse,
    });
    if let Ok(mut cache) = link_cache.write() {
        cache.remove(&canon_root);
        let bytes = linked.approx_bytes();
        if bytes <= MAX_TS_FILE_CACHE_BYTES {
            if cache.len() >= 2
                || cache.values().map(|p| p.approx_bytes()).sum::<usize>() + bytes
                    > MAX_TS_FILE_CACHE_BYTES
            {
                cache.clear();
            }
            cache.insert(canon_root, linked);
        }
    }
    Ok(SemanticIndexSnapshot {
        worktree_id: worktree_id.to_string(),
        lang: "typescript".to_string(),
        config_hash,
        tree_stamp,
        edges,
        exports,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn ts_fixture(rel: &str, source: &str) -> CachedTsFileExtracted {
        let (exports, reexports, imports, usages, local_defs) =
            parse_ts_file(rel, GrammarId::TypeScript, source);
        let mut file = CachedTsFileExtracted {
            blake3_hash: *blake3::hash(source.as_bytes()).as_bytes(),
            interface_hash: [0; 32],
            grammar: GrammarId::TypeScript,
            exports,
            reexports,
            imports,
            usages,
            local_defs,
            approx_bytes: 0,
            access_tick: std::sync::atomic::AtomicU64::new(0),
        };
        file.interface_hash = ts_interface_hash(&file);
        file
    }

    #[test]
    fn ts_export_memo_handles_cycles_diamonds_ambiguity_and_default() {
        let sources = [
            ("a.ts", "export * from './b'; export * from './leaf';"),
            ("b.ts", "export * from './a';"),
            (
                "leaf.ts",
                "export function foo() {}\nexport default function main() {}",
            ),
            ("other.ts", "export function foo() {}"),
            (
                "diamond.ts",
                "export * from './left'; export * from './right';",
            ),
            ("left.ts", "export * from './leaf';"),
            ("right.ts", "export * from './leaf';"),
            (
                "ambiguous.ts",
                "export * from './leaf'; export * from './other';",
            ),
            (
                "named.ts",
                "export * from './other'; export { foo } from './leaf';",
            ),
            ("c.ts", "export { missing } from './d';"),
            ("d.ts", "export { missing } from './c';"),
        ];
        let extracted: Vec<_> = sources
            .iter()
            .map(|(rel, src)| (*rel, ts_fixture(rel, src)))
            .collect();
        let files = extracted.iter().map(|(rel, file)| (*rel, file)).collect();
        let known_files = sources.iter().map(|(rel, _)| rel.to_string()).collect();
        let cfg = TsConfigResolved::default();
        let mut resolver = TsExportResolver {
            tsconfig: &cfg,
            known_files: &known_files,
            files: &files,
            memo: HashMap::new(),
            cycle_hits: 0,
        };
        for file in ["a.ts", "b.ts", "diamond.ts", "named.ts"] {
            assert!(
                matches!(resolver.resolve(file, "foo"), TsExportResolution::Found((f, _, _, _)) if f == "leaf.ts")
            );
        }
        let memo_len = resolver.memo.len();
        let first = resolver.resolve("diamond.ts", "foo");
        assert_eq!(first, resolver.resolve("diamond.ts", "foo"));
        assert_eq!(memo_len, resolver.memo.len());
        assert_eq!(
            resolver.resolve("ambiguous.ts", "foo"),
            TsExportResolution::Ambiguous
        );
        assert_eq!(
            resolver.resolve("diamond.ts", "default"),
            TsExportResolution::Missing
        );
        assert_eq!(
            resolver.resolve("c.ts", "missing"),
            TsExportResolution::Cycle
        );
        assert_eq!(
            resolver.resolve("d.ts", "missing"),
            TsExportResolution::Cycle
        );
        assert!(
            !resolver
                .memo
                .contains_key(&("c.ts".to_string(), "missing".to_string()))
        );
    }

    #[test]
    fn ts_dirty_plan_propagates_interfaces_and_falls_back_on_config_or_membership() {
        let sources = [
            ("leaf.ts", "export function foo() { return 1; }"),
            ("barrel.ts", "export * from './leaf';"),
            (
                "caller.ts",
                "import { foo } from './barrel'; function call() { foo(); }",
            ),
            ("idle.ts", "export function idle() {}"),
        ];
        let mut extracted: HashMap<_, _> = sources
            .iter()
            .map(|(rel, source)| (*rel, ts_fixture(rel, source)))
            .collect();
        let mut previous = TsWorkspaceLinks {
            config_hash: "cfg".to_string(),
            files: HashMap::new(),
            reverse: HashMap::new(),
        };
        for (&rel, file) in &extracted {
            previous.files.insert(
                rel.to_string(),
                Arc::new(TsLinkedFile {
                    hash: file.blake3_hash,
                    grammar: file.grammar,
                    interface_hash: file.interface_hash,
                    edges: Vec::new(),
                    dependencies: Vec::new(),
                }),
            );
        }
        previous.reverse.insert(
            "leaf.ts".to_string(),
            HashSet::from(["barrel.ts".to_string()]),
        );
        previous.reverse.insert(
            "barrel.ts".to_string(),
            HashSet::from(["caller.ts".to_string()]),
        );
        let cfg = TsConfigResolved::default();
        let dirty = |files: &HashMap<&str, CachedTsFileExtracted>, cfg_hash: &str| {
            let borrowed = files.iter().map(|(&rel, file)| (rel, file)).collect();
            ts_dirty_link_files(cfg_hash, &cfg, &borrowed, Some(&previous))
        };
        assert!(dirty(&extracted, "cfg").is_empty());
        extracted.insert(
            "leaf.ts",
            ts_fixture("leaf.ts", "export function foo() { return 222; }"),
        );
        assert_eq!(
            dirty(&extracted, "cfg"),
            HashSet::from(["leaf.ts".to_string()])
        );
        extracted.insert(
            "leaf.ts",
            ts_fixture("leaf.ts", "\nexport function renamed() {}"),
        );
        assert_eq!(
            dirty(&extracted, "cfg"),
            HashSet::from([
                "leaf.ts".to_string(),
                "barrel.ts".to_string(),
                "caller.ts".to_string()
            ])
        );
        extracted.insert("leaf.ts", ts_fixture("leaf.ts", sources[0].1));
        extracted.insert(
            "barrel.ts",
            ts_fixture("barrel.ts", "export * from './idle';"),
        );
        assert_eq!(
            dirty(&extracted, "cfg"),
            HashSet::from(["barrel.ts".to_string(), "caller.ts".to_string()])
        );
        assert_eq!(dirty(&extracted, "cfg-changed").len(), 4);
        // Reset barrel.ts to unchanged and test incremental add/delete
        extracted.insert("barrel.ts", ts_fixture("barrel.ts", sources[1].1));
        extracted.insert("new.ts", ts_fixture("new.ts", "export const newValue = 1;"));
        assert_eq!(
            dirty(&extracted, "cfg"),
            HashSet::from(["new.ts".to_string()])
        );
        extracted.remove("new.ts");
        extracted.remove("leaf.ts");
        assert_eq!(
            dirty(&extracted, "cfg"),
            HashSet::from(["barrel.ts".to_string(), "caller.ts".to_string()])
        );
        // Exceeding 256 structural changes falls back to full re-link
        extracted.insert("leaf.ts", ts_fixture("leaf.ts", sources[0].1));
        let mut owned_bulk: Vec<(String, CachedTsFileExtracted)> = extracted
            .keys()
            .map(|k| ((*k).to_string(), ts_fixture(k, if *k == "leaf.ts" { sources[0].1 } else if *k == "barrel.ts" { sources[1].1 } else if *k == "caller.ts" { sources[2].1 } else { sources[3].1 })))
            .collect();
        for i in 0..=MAX_TS_INCREMENTAL_STRUCTURAL_CHANGES {
            let name = format!("extra_{i:03}.ts");
            let fixture = ts_fixture(&name, "export const x = 1;");
            owned_bulk.push((name, fixture));
        }
        let bulk_borrowed: HashMap<&str, &CachedTsFileExtracted> = owned_bulk
            .iter()
            .map(|(k, v)| (k.as_str(), v))
            .collect();
        assert_eq!(
            ts_dirty_link_files("cfg", &cfg, &bulk_borrowed, Some(&previous)).len(),
            owned_bulk.len()
        );
    }

    #[test]
    fn ts_export_resolution_keeps_first_definition_and_named_fallback_and_bounds_dense_cycles() {
        let mut sources = vec![
            ("merged.ts".to_string(), "export interface Shape { a: number }\nexport const Shape = { a: 1 };\nfunction inner() {}\nexport { inner as outer };\n".to_string()),
            ("opaque.ts".to_string(), "const unrelated = 1;\n".to_string()),
            ("barrel.ts".to_string(), "export { Gone } from './opaque';\n".to_string()),
        ];
        for i in 0..12 {
            let body: String = (0..12)
                .filter(|j| *j != i)
                .map(|j| format!("export * from './k{j}';\n"))
                .collect();
            sources.push((format!("k{i}.ts"), body));
        }
        let extracted: Vec<_> = sources
            .iter()
            .map(|(rel, src)| (rel.as_str(), ts_fixture(rel, src)))
            .collect();
        let files = extracted.iter().map(|(rel, file)| (*rel, file)).collect();
        let known_files = sources.iter().map(|(rel, _)| rel.clone()).collect();
        let cfg = TsConfigResolved::default();
        let mut resolver = TsExportResolver {
            tsconfig: &cfg,
            known_files: &known_files,
            files: &files,
            memo: HashMap::new(),
            cycle_hits: 0,
        };
        assert!(matches!(resolver.resolve("merged.ts", "Shape"),
            TsExportResolution::Found((f, sym, line, _)) if f == "merged.ts" && sym == "Shape" && line == 1));
        assert!(
            matches!(resolver.resolve("merged.ts", "outer"), TsExportResolution::Found((_, sym, _, _)) if sym == "outer")
        );
        assert!(matches!(resolver.resolve("barrel.ts", "Gone"),
            TsExportResolution::Found((f, sym, line, _)) if f == "opaque.ts" && sym == "Gone" && line == 1));
        assert!(!matches!(
            resolver.resolve("k0.ts", "nope"),
            TsExportResolution::Found(_)
        ));
    }

    #[test]
    fn ts_imports_through_cyclic_or_conflicting_barrels_still_emit_edges() {
        let dir = tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        fs::write(root.join("c.ts"), "export { lost } from './d';\n").unwrap();
        fs::write(root.join("d.ts"), "export { lost } from './c';\n").unwrap();
        fs::write(root.join("x.ts"), "export function dup() {}\n").unwrap();
        fs::write(root.join("y.ts"), "export function dup() {}\n").unwrap();
        fs::write(
            root.join("both.ts"),
            "export * from './x';\nexport * from './y';\n",
        )
        .unwrap();
        fs::write(root.join("caller.ts"), "import { lost } from './c';\nimport { dup } from './both';\nfunction run() { lost(); dup(); }\n").unwrap();
        let snapshot =
            index_typescript_worktree_inner(&root, "ts-fallback", &RwLock::new(HashMap::new()))
                .unwrap();
        for (file, sym) in [("c.ts", "lost"), ("both.ts", "dup")] {
            for kind in [EdgeKind::Imports, EdgeKind::Calls] {
                assert!(
                    snapshot.edges.iter().any(|e| e.from_file == "caller.ts"
                        && e.kind == kind
                        && e.to_file == file
                        && e.to_symbol == sym),
                    "{kind:?} {file} {sym}"
                );
            }
        }
    }

    #[test]
    fn ts_single_file_relink_shares_unchanged_edges_and_matches_cold_index() {
        let dir = tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        fs::write(
            root.join("leaf.ts"),
            "export function value() { return 1; }\n",
        )
        .unwrap();
        fs::write(root.join("barrel.ts"), "export * from './leaf';\n").unwrap();
        fs::write(
            root.join("caller.ts"),
            "import { value } from './barrel';\nfunction call() { value(); }\n",
        )
        .unwrap();
        fs::write(root.join("idle.ts"), "export function idle() {}\n").unwrap();
        let cache = RwLock::new(HashMap::new());
        index_typescript_worktree_inner(&root, "ts-relink", &cache).unwrap();
        let first = Arc::clone(&cache.read().unwrap()[&root]);
        fs::write(
            root.join("caller.ts"),
            "import { value } from './barrel';\nfunction call() { value(); value(); }\n",
        )
        .unwrap();
        let updated = index_typescript_worktree_inner(&root, "ts-relink", &cache).unwrap();
        let second = Arc::clone(&cache.read().unwrap()[&root]);
        assert!(!Arc::ptr_eq(
            &first.files["caller.ts"],
            &second.files["caller.ts"]
        ));
        for rel in ["leaf.ts", "barrel.ts", "idle.ts"] {
            assert!(Arc::ptr_eq(&first.files[rel], &second.files[rel]));
        }
        let keys = |snapshot: &SemanticIndexSnapshot| {
            let mut keys: Vec<_> = snapshot.edges.iter().map(|e| format!("{e:?}")).collect();
            keys.sort();
            keys
        };
        let cold =
            index_typescript_worktree_inner(&root, "ts-relink", &RwLock::new(HashMap::new()))
                .unwrap();
        assert_eq!(keys(&updated), keys(&cold));
        fs::write(
            root.join("leaf.ts"),
            "\n\nexport function value() { return 333; }\n",
        )
        .unwrap();
        let changed = index_typescript_worktree_inner(&root, "ts-relink", &cache).unwrap();
        let third = Arc::clone(&cache.read().unwrap()[&root]);
        for rel in ["leaf.ts", "barrel.ts", "caller.ts"] {
            assert!(!Arc::ptr_eq(&second.files[rel], &third.files[rel]));
        }
        assert!(Arc::ptr_eq(
            &second.files["idle.ts"],
            &third.files["idle.ts"]
        ));
        assert!(
            changed
                .edges
                .iter()
                .any(|e| e.from_file == "caller.ts" && e.kind == EdgeKind::Calls && e.to_line == 3)
        );
        let cold =
            index_typescript_worktree_inner(&root, "ts-relink", &RwLock::new(HashMap::new()))
                .unwrap();
        assert_eq!(keys(&changed), keys(&cold));
        fs::write(
            root.join("barrel.ts"),
            "export { idle as value } from './idle';\n",
        )
        .unwrap();
        let redirected = index_typescript_worktree_inner(&root, "ts-relink", &cache).unwrap();
        let fourth = Arc::clone(&cache.read().unwrap()[&root]);
        assert!(!Arc::ptr_eq(
            &third.files["caller.ts"],
            &fourth.files["caller.ts"]
        ));
        assert!(redirected.edges.iter().any(|e| e.from_file == "caller.ts"
            && e.kind == EdgeKind::Calls
            && e.to_file == "idle.ts"));
        let cold =
            index_typescript_worktree_inner(&root, "ts-relink", &RwLock::new(HashMap::new()))
                .unwrap();
        assert_eq!(keys(&redirected), keys(&cold));
        fs::write(root.join("leaf.ts"), "export function now_unused() {}\n").unwrap();
        index_typescript_worktree_inner(&root, "ts-relink", &cache).unwrap();
        let fifth = Arc::clone(&cache.read().unwrap()[&root]);
        assert!(Arc::ptr_eq(
            &fourth.files["caller.ts"],
            &fifth.files["caller.ts"]
        ));
    }

    #[test]
    fn identical_tsx_caller_resolves_differently_across_tsconfig_and_barrel_exports() {
        let dir = tempdir().unwrap();
        let wt_a = dir.path().join("wt_a");
        let wt_b = dir.path().join("wt_b");

        let caller_tsx = r#"import { Button } from "@ui/Button";
import { calcTotal } from "./service";

export function CheckoutPage() {
    const total = calcTotal(100);
    return <Button label={String(total)} />;
}
"#;

        // Worktree A: @ui/* -> src/v1/* and service/index.ts -> ./fast
        fs::create_dir_all(wt_a.join("src/v1")).unwrap();
        fs::create_dir_all(wt_a.join("src/service")).unwrap();
        fs::write(
            wt_a.join("tsconfig.json"),
            r#"{
                // JSONC comment in tsconfig
                "compilerOptions": {
                    "baseUrl": ".",
                    "paths": { "@ui/*": ["src/v1/*"], },
                }
            }"#,
        )
        .unwrap();
        fs::write(
            wt_a.join("src/v1/Button.tsx"),
            "export function Button(props: { label: string }) { return <button>{props.label}</button>; }\n",
        )
        .unwrap();
        fs::write(
            wt_a.join("src/service/fast.ts"),
            "export function calcTotal(x: number): number { return x * 2; }\n",
        )
        .unwrap();
        fs::write(
            wt_a.join("src/service/index.ts"),
            "export { calcTotal } from \"./fast\";\n",
        )
        .unwrap();
        fs::write(wt_a.join("src/App.tsx"), caller_tsx).unwrap();

        // Worktree B: IDENTICAL App.tsx bytes, but @ui/* -> src/v2/* and service/index.ts -> ./precise
        fs::create_dir_all(wt_b.join("src/v2")).unwrap();
        fs::create_dir_all(wt_b.join("src/service")).unwrap();
        fs::write(
            wt_b.join("tsconfig.json"),
            r#"{
                "compilerOptions": {
                    "baseUrl": ".",
                    "paths": { "@ui/*": ["src/v2/*"] }
                }
            }"#,
        )
        .unwrap();
        fs::write(
            wt_b.join("src/v2/Button.tsx"),
            "export function Button(props: { label: string }) { return <span>{props.label}</span>; }\n",
        )
        .unwrap();
        fs::write(
            wt_b.join("src/service/precise.ts"),
            "export function calcTotal(x: number): number { return Math.round(x * 1.1); }\n",
        )
        .unwrap();
        fs::write(
            wt_b.join("src/service/index.ts"),
            "export { calcTotal } from \"./precise\";\n",
        )
        .unwrap();
        fs::write(wt_b.join("src/App.tsx"), caller_tsx).unwrap();

        assert_eq!(
            fs::read(wt_a.join("src/App.tsx")).unwrap(),
            fs::read(wt_b.join("src/App.tsx")).unwrap()
        );

        let snap_a = index_typescript_worktree(&wt_a, "wt-a").unwrap();
        let snap_b = index_typescript_worktree(&wt_b, "wt-b").unwrap();

        assert_ne!(snap_a.config_hash, snap_b.config_hash);

        assert!(snap_a.edges.iter().any(|e| {
            e.from_file == "src/App.tsx"
                && e.from_symbol == "CheckoutPage"
                && e.to_file == "src/v1/Button.tsx"
                && e.to_symbol == "Button"
                && e.kind == EdgeKind::Calls
                && e.source == EdgeSource::SyntaxInferred
        }));
        assert!(snap_a.edges.iter().any(|e| {
            e.from_file == "src/App.tsx"
                && e.from_symbol == "CheckoutPage"
                && e.to_file == "src/service/fast.ts"
                && e.to_symbol == "calcTotal"
                && e.kind == EdgeKind::Calls
        }));

        assert!(snap_b.edges.iter().any(|e| {
            e.from_file == "src/App.tsx"
                && e.from_symbol == "CheckoutPage"
                && e.to_file == "src/v2/Button.tsx"
                && e.to_symbol == "Button"
                && e.kind == EdgeKind::Calls
        }));
        assert!(snap_b.edges.iter().any(|e| {
            e.from_file == "src/App.tsx"
                && e.from_symbol == "CheckoutPage"
                && e.to_file == "src/service/precise.ts"
                && e.to_symbol == "calcTotal"
                && e.kind == EdgeKind::Calls
        }));
    }

    #[tokio::test]
    async fn dual_worktree_identical_caller_coexists_in_sqlite_store() {
        let dir = tempdir().unwrap();
        let wt_a = dir.path().join("wt_a");
        let wt_b = dir.path().join("wt_b");
        let caller =
            "import { fmt } from \"@lib/fmt\";\nexport function run() { return fmt(1); }\n";

        fs::create_dir_all(wt_a.join("src/a")).unwrap();
        fs::write(
            wt_a.join("tsconfig.json"),
            r#"{"compilerOptions":{"baseUrl":".","paths":{"@lib/*":["src/a/*"]}}}"#,
        )
        .unwrap();
        fs::write(
            wt_a.join("src/a/fmt.ts"),
            "export function fmt(x: number) { return x; }\n",
        )
        .unwrap();
        fs::write(wt_a.join("src/App.tsx"), caller).unwrap();

        fs::create_dir_all(wt_b.join("src/b")).unwrap();
        fs::write(
            wt_b.join("tsconfig.json"),
            r#"{"compilerOptions":{"baseUrl":".","paths":{"@lib/*":["src/b/*"]}}}"#,
        )
        .unwrap();
        fs::write(
            wt_b.join("src/b/fmt.ts"),
            "export function fmt(x: number) { return x + 1; }\n",
        )
        .unwrap();
        fs::write(wt_b.join("src/App.tsx"), caller).unwrap();

        let snap_a = index_typescript_worktree(&wt_a, "wt-a").unwrap();
        let snap_b = index_typescript_worktree(&wt_b, "wt-b").unwrap();

        let store = olem_store::StoreHandle::open(dir.path().join("olem.db")).unwrap();
        store.save_semantic_index(snap_a.clone()).await.unwrap();
        store.save_semantic_index(snap_b.clone()).await.unwrap();

        let load_a = store
            .load_semantic_index(
                "wt-a",
                "typescript",
                &snap_a.config_hash,
                &snap_a.tree_stamp,
            )
            .await
            .unwrap()
            .expect("wt-a snapshot must persist");
        let load_b = store
            .load_semantic_index(
                "wt-b",
                "typescript",
                &snap_b.config_hash,
                &snap_b.tree_stamp,
            )
            .await
            .unwrap()
            .expect("wt-b snapshot must persist");

        assert!(
            load_a
                .edges
                .iter()
                .any(|e| e.to_file == "src/a/fmt.ts" && e.source == EdgeSource::SyntaxInferred)
        );
        assert!(!load_a.edges.iter().any(|e| e.to_file == "src/b/fmt.ts"));
        assert!(
            load_b
                .edges
                .iter()
                .any(|e| e.to_file == "src/b/fmt.ts" && e.source == EdgeSource::SyntaxInferred)
        );
        assert!(!load_b.edges.iter().any(|e| e.to_file == "src/a/fmt.ts"));
        store.shutdown().await;
    }

    #[test]
    fn ts_nodenext_resolves_cjs_to_cts_and_mjs_to_mts() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("esm")).unwrap();
        fs::create_dir_all(root.join("common")).unwrap();
        fs::write(
            root.join("tsconfig.json"),
            r#"{"compilerOptions":{"module":"NodeNext","moduleResolution":"NodeNext","noEmit":true}}"#,
        )
        .unwrap();
        fs::write(
            root.join("esm/main.mts"),
            "import { p } from \"./cost.mjs\";\nexport function esmTotal() { return p(); }\n",
        )
        .unwrap();
        fs::write(
            root.join("esm/cost.mts"),
            "export function p() { return 2; }\n",
        )
        .unwrap();
        fs::write(
            root.join("common/main.cts"),
            "import { p } from \"./cost.cjs\";\nexport function commonTotal() { return p(); }\n",
        )
        .unwrap();
        fs::write(
            root.join("common/cost.cts"),
            "export function p() { return 3; }\n",
        )
        .unwrap();
        fs::write(
            root.join("common/req.cjs"),
            "const { p } = require(\"./cost.cjs\");\nfunction cjsTotal() { return p(); }\nmodule.exports = { cjsTotal };\n",
        )
        .unwrap();

        let snap = index_typescript_worktree(root, "wt-nodenext").unwrap();
        assert!(
            snap.edges.iter().any(|e| {
                e.from_file == "esm/main.mts"
                    && e.to_file == "esm/cost.mts"
                    && e.kind == EdgeKind::Imports
            }),
            "expected esm/main.mts -> esm/cost.mts import: {:?}",
            snap.edges
        );
        assert!(
            snap.edges.iter().any(|e| {
                e.from_file == "common/main.cts"
                    && e.to_file == "common/cost.cts"
                    && e.kind == EdgeKind::Imports
            }),
            "expected common/main.cts -> common/cost.cts import: {:?}",
            snap.edges
        );
        assert!(
            snap.edges.iter().any(|e| {
                e.from_file == "common/main.cts"
                    && e.to_file == "common/cost.cts"
                    && e.kind == EdgeKind::Calls
                    && e.to_symbol == "p"
            }),
            "expected common/main.cts -> common/cost.cts call edge: {:?}",
            snap.edges
        );
        assert!(
            snap.edges.iter().any(|e| {
                e.from_file == "common/req.cjs"
                    && e.to_file == "common/cost.cts"
                    && e.kind == EdgeKind::Imports
            }),
            "expected common/req.cjs require('./cost.cjs') -> common/cost.cts import: {:?}",
            snap.edges
        );
    }
    #[test]
    fn same_file_this_and_local_calls_resolve_but_imports_keep_priority() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("src/svc.ts"),
            "export class Svc {\n  run() {\n    this.helper();\n    format(1);\n    other.helper();\n  }\n  helper() {\n    return 1;\n  }\n}\nclass Other {\n  helper() {\n    return 2;\n  }\n}\nfunction format(x: number) {\n  return x;\n}\nexport const arrow = () => {\n  format(2);\n};\n",
        )
        .unwrap();
        fs::write(
            root.join("src/fmt.ts"),
            "export function format(x: number) {\n  return x;\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/use.ts"),
            "import { format } from \"./fmt\";\nfunction format2() {}\nexport function go() {\n  format(3);\n}\nfunction format() {}\n",
        )
        .unwrap();
        let snap = index_typescript_worktree(root, "wt-ts-local").unwrap();
        let from = |file: &str, sym: &str| -> Vec<&SemanticEdge> {
            snap.edges
                .iter()
                .filter(|e| {
                    e.from_file == file && e.from_symbol == sym && e.kind == EdgeKind::Calls
                })
                .collect()
        };
        let run = from("src/svc.ts", "run");
        assert!(
            run.iter()
                .any(|e| e.to_file == "src/svc.ts" && e.to_symbol == "helper" && e.to_line == 7),
            "{run:?}"
        );
        assert!(
            run.iter()
                .any(|e| e.to_symbol == "format" && e.to_line == 16),
            "{run:?}"
        );
        assert!(
            !snap
                .edges
                .iter()
                .any(|e| e.to_file == "src/svc.ts" && e.to_line == 12),
            "{:?}",
            snap.edges
        );
        let arrow = from("src/svc.ts", "arrow");
        assert!(
            arrow
                .iter()
                .any(|e| e.to_symbol == "format" && e.to_line == 16),
            "{arrow:?}"
        );
        let go = from("src/use.ts", "go");
        assert!(
            go.iter()
                .any(|e| e.to_file == "src/fmt.ts" && e.to_symbol == "format"),
            "{go:?}"
        );
        assert!(!go.iter().any(|e| e.to_file == "src/use.ts"), "{go:?}");
    }

    #[test]
    fn ts_incremental_add_delete_relinks_only_affected_files_and_matches_cold_index() {
        let dir = tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::write(
            root.join("leaf.ts"),
            "export function value() { return 1; }\n",
        )
        .unwrap();
        fs::write(
            root.join("waiting_barrel.ts"),
            "export * from './future';\n",
        )
        .unwrap();
        fs::write(
            root.join("waiting_caller.ts"),
            "import { greet } from './waiting_barrel';\nexport function run() { greet(); }\n",
        )
        .unwrap();
        fs::write(
            root.join("idx_caller.ts"),
            "import { idxFn } from './sub';\nexport function callIdx() { idxFn(); }\n",
        )
        .unwrap();
        fs::write(root.join("idle.ts"), "export function idle() {}\n").unwrap();

        let keys = |snapshot: &SemanticIndexSnapshot| {
            let mut ks: Vec<_> = snapshot.edges.iter().map(|e| format!("{e:?}")).collect();
            ks.sort();
            ks
        };

        let cache = RwLock::new(HashMap::new());
        index_typescript_worktree_inner(&root, "ts-add-del", &cache).unwrap();
        let state0 = Arc::clone(&cache.read().unwrap()[&root]);

        // 1. Adding an unreferenced file leaves all existing linked files Arc::ptr_eq
        fs::write(root.join("brand_new.ts"), "export const v = 1;\n").unwrap();
        let snap1 = index_typescript_worktree_inner(&root, "ts-add-del", &cache).unwrap();
        let state1 = Arc::clone(&cache.read().unwrap()[&root]);
        for rel in [
            "leaf.ts",
            "waiting_barrel.ts",
            "waiting_caller.ts",
            "idx_caller.ts",
            "idle.ts",
        ] {
            assert!(
                Arc::ptr_eq(&state0.files[rel], &state1.files[rel]),
                "unrelated file {rel} must not be re-linked on adding brand_new.ts"
            );
        }
        let cold1 =
            index_typescript_worktree_inner(&root, "ts-add-del", &RwLock::new(HashMap::new()))
                .unwrap();
        assert_eq!(keys(&snap1), keys(&cold1));

        // 2. Adding `future.ts` and `sub/index.ts` re-links waiting_barrel, waiting_caller, idx_caller, NOT idle.ts/leaf.ts
        fs::write(root.join("future.ts"), "export function greet() {}\n").unwrap();
        fs::write(root.join("sub/index.ts"), "export function idxFn() {}\n").unwrap();
        let snap2 = index_typescript_worktree_inner(&root, "ts-add-del", &cache).unwrap();
        let state2 = Arc::clone(&cache.read().unwrap()[&root]);
        assert!(Arc::ptr_eq(&state1.files["idle.ts"], &state2.files["idle.ts"]));
        assert!(Arc::ptr_eq(&state1.files["leaf.ts"], &state2.files["leaf.ts"]));
        assert!(!Arc::ptr_eq(
            &state1.files["waiting_barrel.ts"],
            &state2.files["waiting_barrel.ts"]
        ));
        assert!(!Arc::ptr_eq(
            &state1.files["waiting_caller.ts"],
            &state2.files["waiting_caller.ts"]
        ));
        assert!(!Arc::ptr_eq(
            &state1.files["idx_caller.ts"],
            &state2.files["idx_caller.ts"]
        ));
        assert!(snap2.edges.iter().any(|e| {
            e.from_file == "waiting_caller.ts"
                && e.to_file == "future.ts"
                && e.to_symbol == "greet"
                && e.kind == EdgeKind::Calls
        }));
        assert!(snap2.edges.iter().any(|e| {
            e.from_file == "idx_caller.ts"
                && e.to_file == "sub/index.ts"
                && e.to_symbol == "idxFn"
                && e.kind == EdgeKind::Calls
        }));
        let cold2 =
            index_typescript_worktree_inner(&root, "ts-add-del", &RwLock::new(HashMap::new()))
                .unwrap();
        assert_eq!(keys(&snap2), keys(&cold2));

        // 3. Deleting `future.ts` re-links waiting_barrel & waiting_caller, leaves idle/leaf/idx_caller untouched
        fs::remove_file(root.join("future.ts")).unwrap();
        let snap3 = index_typescript_worktree_inner(&root, "ts-add-del", &cache).unwrap();
        let state3 = Arc::clone(&cache.read().unwrap()[&root]);
        assert!(Arc::ptr_eq(&state2.files["idle.ts"], &state3.files["idle.ts"]));
        assert!(Arc::ptr_eq(&state2.files["leaf.ts"], &state3.files["leaf.ts"]));
        assert!(Arc::ptr_eq(
            &state2.files["idx_caller.ts"],
            &state3.files["idx_caller.ts"]
        ));
        assert!(!Arc::ptr_eq(
            &state2.files["waiting_caller.ts"],
            &state3.files["waiting_caller.ts"]
        ));
        assert!(!snap3.edges.iter().any(|e| e.to_file == "future.ts"));
        let cold3 =
            index_typescript_worktree_inner(&root, "ts-add-del", &RwLock::new(HashMap::new()))
                .unwrap();
        assert_eq!(keys(&snap3), keys(&cold3));
    }

    #[test]
    fn ts_dirty_link_handles_wildcard_tsconfig_aliases_on_file_add() {
        let mut cfg = TsConfigResolved {
            base_url: Some(".".to_string()),
            paths: BTreeMap::new(),
            source_files: vec!["tsconfig.json".to_string()],
        };
        cfg.paths
            .insert("@/*".to_string(), vec!["src/*".to_string()]);
        cfg.paths
            .insert("@app/*".to_string(), vec!["src/foo*".to_string()]);
        cfg.paths
            .insert("@fb/*".to_string(), vec!["src/fallback".to_string()]);

        let base_sources = [
            (
                "root_idx_caller.ts",
                "import { rootFn } from '@/';\nexport function a() { rootFn(); }",
            ),
            (
                "prefix_caller.ts",
                "import { barFn } from '@app/bar';\nexport function b() { barFn(); }",
            ),
            (
                "fallback_caller.ts",
                "import { fbFn } from '@fb/anything';\nexport function c() { fbFn(); }",
            ),
            ("idle.ts", "export function idle() {}"),
        ];
        let mut extracted: HashMap<&str, CachedTsFileExtracted> = base_sources
            .iter()
            .map(|(rel, src)| (*rel, ts_fixture(rel, src)))
            .collect();
        let mut previous = TsWorkspaceLinks {
            config_hash: "cfg".to_string(),
            files: HashMap::new(),
            reverse: HashMap::new(),
        };
        for (&rel, file) in &extracted {
            previous.files.insert(
                rel.to_string(),
                Arc::new(TsLinkedFile {
                    hash: file.blake3_hash,
                    grammar: file.grammar,
                    interface_hash: file.interface_hash,
                    edges: Vec::new(),
                    dependencies: Vec::new(),
                }),
            );
        }

        // 1. Adding `src/index.ts` must mark `root_idx_caller.ts` (imports `"@/"`) dirty, not idle/others
        extracted.insert("src/index.ts", ts_fixture("src/index.ts", "export function rootFn() {}"));
        let borrowed: HashMap<&str, &CachedTsFileExtracted> =
            extracted.iter().map(|(&k, v)| (k, v)).collect();
        assert_eq!(
            ts_dirty_link_files("cfg", &cfg, &borrowed, Some(&previous)),
            HashSet::from(["src/index.ts".to_string(), "root_idx_caller.ts".to_string()])
        );
        extracted.remove("src/index.ts");

        // 2. Adding `src/foobar.ts` must mark `prefix_caller.ts` (imports `"@app/bar"`) dirty
        extracted.insert("src/foobar.ts", ts_fixture("src/foobar.ts", "export function barFn() {}"));
        let borrowed: HashMap<&str, &CachedTsFileExtracted> =
            extracted.iter().map(|(&k, v)| (k, v)).collect();
        assert_eq!(
            ts_dirty_link_files("cfg", &cfg, &borrowed, Some(&previous)),
            HashSet::from(["src/foobar.ts".to_string(), "prefix_caller.ts".to_string()])
        );
        extracted.remove("src/foobar.ts");

        // 3. Adding `src/fallback.ts` must mark `fallback_caller.ts` (imports `"@fb/anything"`) dirty
        extracted.insert(
            "src/fallback.ts",
            ts_fixture("src/fallback.ts", "export function fbFn() {}"),
        );
        let borrowed: HashMap<&str, &CachedTsFileExtracted> =
            extracted.iter().map(|(&k, v)| (k, v)).collect();
        assert_eq!(
            ts_dirty_link_files("cfg", &cfg, &borrowed, Some(&previous)),
            HashSet::from(["src/fallback.ts".to_string(), "fallback_caller.ts".to_string()])
        );
    }

    #[test]
    fn ts_export_resolver_memoizes_once_unwound_above_cycle_without_tainting_nested_scc() {
        let sources = [
            ("entry.ts", "export * from './a';"),
            ("a.ts", "export * from './b'; export * from './leaf';"),
            ("b.ts", "export * from './a';"),
            ("leaf.ts", "export function foo() {}"),
            ("entry_cyc.ts", "export * from './c';"),
            ("c.ts", "export * from './d';"),
            ("d.ts", "export * from './c';"),
            // Nested SCC: x -> p -> q -> {p, x}, x -> other, p -> leaf
            // Starting at x, p's result depends on x being active, so p must NOT memoize Found(leaf)
            ("x.ts", "export * from './p'; export * from './other';"),
            ("p.ts", "export * from './q'; export * from './leaf';"),
            ("q.ts", "export * from './p'; export * from './x';"),
            ("other.ts", "export function foo() {}"),
        ];
        let extracted: Vec<_> = sources
            .iter()
            .map(|(rel, src)| (*rel, ts_fixture(rel, src)))
            .collect();
        let files = extracted.iter().map(|(rel, file)| (*rel, file)).collect();
        let known_files = sources.iter().map(|(rel, _)| rel.to_string()).collect();
        let cfg = TsConfigResolved::default();
        let mut resolver = TsExportResolver {
            tsconfig: &cfg,
            known_files: &known_files,
            files: &files,
            memo: HashMap::new(),
            cycle_hits: 0,
        };

        assert!(matches!(
            resolver.resolve("entry.ts", "foo"),
            TsExportResolution::Found((f, _, _, _)) if f == "leaf.ts"
        ));
        // Both `entry.ts` (strictly above cycle) and `a.ts` (closed cycle root returning Found) are memoized!
        assert!(
            resolver
                .memo
                .contains_key(&("entry.ts".to_string(), "foo".to_string()))
        );
        assert!(
            resolver
                .memo
                .contains_key(&("a.ts".to_string(), "foo".to_string()))
        );

        assert_eq!(
            resolver.resolve("entry_cyc.ts", "missing"),
            TsExportResolution::Cycle
        );
        // `entry_cyc.ts` is strictly above `c <-> d`, so it IS memoized once unwound above the cycle
        assert!(
            resolver
                .memo
                .contains_key(&("entry_cyc.ts".to_string(), "missing".to_string()))
        );

        // Nested SCC soundness: resolving x.ts returns Ambiguous, and resolving p.ts directly must ALSO return Ambiguous!
        assert_eq!(
            resolver.resolve("x.ts", "foo"),
            TsExportResolution::Ambiguous
        );
        assert_eq!(
            resolver.resolve("p.ts", "foo"),
            TsExportResolution::Ambiguous
        );
    }

    #[test]
    fn ts_stamp_memo_reuses_hashes_and_invalidates_on_epoch_bump() {
        let dir = tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("tsconfig.json"), r#"{"compilerOptions":{}}"#).unwrap();
        for i in 0..260 {
            fs::write(
                root.join(format!("src/m_{i:03}.ts")),
                format!("export function f_{i:03}() {{ return {i}; }}\n"),
            )
            .unwrap();
        }

        let (_, _, cfg0, tree0, mut prev_hashes) =
            get_or_compute_ts_stamps(&root, TsStampLookupMode::ComputeStamps);
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            let mut reused_on_zero_events = false;
            for _ in 0..10 {
                let (_, _, cfg1, tree1, next_hashes) =
                    get_or_compute_ts_stamps(&root, TsStampLookupMode::ComputeStamps);
                assert_eq!((cfg0.as_str(), tree0.as_str()), (cfg1.as_str(), tree1.as_str()));
                if Arc::ptr_eq(&prev_hashes, &next_hashes) {
                    reused_on_zero_events = true;
                    break;
                }
                prev_hashes = next_hashes;
                std::thread::sleep(std::time::Duration::from_millis(15));
            }
            assert!(
                reused_on_zero_events,
                "expected fswatch zero-event stamp memo Arc reuse on unchanged 260-file TS repo"
            );
        }

        let (_, _, _, _, stamp_hashes) =
            get_or_compute_ts_stamps(&root, TsStampLookupMode::ComputeStamps);
        let (_, _, cfg_full, tree_full, full_hashes) =
            get_or_compute_ts_stamps(&root, TsStampLookupMode::FullIndex);
        assert_eq!((cfg0.as_str(), tree0.as_str()), (cfg_full.as_str(), tree_full.as_str()));
        if !Arc::ptr_eq(&stamp_hashes, &full_hashes) {
            let (_, _, _, _, s2) =
                get_or_compute_ts_stamps(&root, TsStampLookupMode::ComputeStamps);
            let (_, _, _, _, f2) = get_or_compute_ts_stamps(&root, TsStampLookupMode::FullIndex);
            assert!(
                Arc::ptr_eq(&s2, &f2),
                "expected FullIndex right after ComputeStamps to reuse memoized hashes Arc"
            );
        }

        let snap = index_typescript_worktree(&root, "wt-memo-ts").unwrap();
        assert_eq!(snap.tree_stamp, tree0);

        fs::write(
            root.join("src/m_000.ts"),
            "export function f_000() { return 999; }\n",
        )
        .unwrap();
        crate::search::invalidate_walk_cache_for_root(&root);
        let (_, _, cfg2, tree2, hashes2) =
            get_or_compute_ts_stamps(&root, TsStampLookupMode::ComputeStamps);
        assert_eq!(cfg0, cfg2);
        assert_ne!(tree0, tree2);
        assert!(!Arc::ptr_eq(&prev_hashes, &hashes2));
    }

    #[test]
    fn indexes_commonjs_default_export_and_jsconfig_aliases() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src/lib")).unwrap();
        fs::write(
            root.join("jsconfig.json"),
            r#"{ "compilerOptions": { "baseUrl": ".", "paths": { "@lib/*": ["src/lib/*"] } } }"#,
        )
        .unwrap();
        fs::write(
            root.join("src/lib/client.js"),
            "class HttpClient { fetch() { return 1; } }\nmodule.exports = HttpClient;\n",
        )
        .unwrap();
        fs::write(
            root.join("src/app.js"),
            "const HttpClient = require('@lib/client');\nfunction main() { return new HttpClient(); }\n",
        )
        .unwrap();

        let snap = index_typescript_worktree(root, "wt-cjs-jsconfig").unwrap();
        assert!(snap.edges.iter().any(|e| {
            e.from_file == "src/app.js"
                && e.from_symbol == "main"
                && e.to_file == "src/lib/client.js"
                && e.to_symbol == "HttpClient"
                && e.kind == EdgeKind::Calls
        }), "{:#?}", snap.edges);
    }
}
