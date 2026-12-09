use anyhow::Result;
use olem_proto::{
    DecodedFile, EdgeKind, EdgeSource, ExportedSymbolSig, GrammarId, SemanticDeltaUpdate,
    SemanticEdge, SemanticIndexSnapshot, symbol_tail_name,
};
use parking_lot::RwLock;
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tree_sitter::Node;

use crate::grammars::parse_tree;
use crate::scip_wire::{decode_scip_index, extract_edges_from_scip};
use crate::search::{
    cached_file_blake3, collect_walk_files_cached, current_walk_invalidation_epoch,
    load_cached_search_text, now_monotonic_ms,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
enum RustItemKind {
    Fn,
    Struct,
    Enum,
    Type,
    Const,
    Static,
    Trait,
    Item,
}

impl RustItemKind {
    #[inline]
    fn as_str(self) -> &'static str {
        match self {
            Self::Fn => "fn",
            Self::Struct => "struct",
            Self::Enum => "enum",
            Self::Type => "type",
            Self::Const => "const",
            Self::Static => "static",
            Self::Trait => "trait",
            Self::Item => "item",
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct PackedRustDef {
    name_off: u32,
    name_len: u16,
    qual_off: u32,
    qual_len: u16,
    sub_mod_off: u32,
    sub_mod_len: u16,
    kind: RustItemKind,
    is_pub: bool,
    line: u32,
}

fn pack_file_defs(defs: Vec<CompactRustDef>) -> (Box<[PackedRustDef]>, Box<str>) {
    let total_chars: usize = defs
        .iter()
        .map(|d| {
            d.name.len()
                + d.qualified.as_ref().map_or(0, |q| q.len())
                + d.sub_mod.as_ref().map_or(0, |m| m.len())
        })
        .sum();
    let mut arena = String::with_capacity(total_chars);
    let mut packed = Vec::with_capacity(defs.len());
    for d in defs {
        let name_off = arena.len() as u32;
        let name_len = d.name.len().min(u16::MAX as usize) as u16;
        arena.push_str(&d.name[..name_len as usize]);

        let (qual_off, qual_len) = if let Some(ref q) = d.qualified {
            let off = arena.len() as u32;
            let len = q.len().min(u16::MAX as usize) as u16;
            arena.push_str(&q[..len as usize]);
            (off, len)
        } else {
            (0, 0)
        };

        let (sub_mod_off, sub_mod_len) = if let Some(ref sm) = d.sub_mod {
            let off = arena.len() as u32;
            let len = sm.len().min(u16::MAX as usize) as u16;
            arena.push_str(&sm[..len as usize]);
            (off, len)
        } else {
            (0, 0)
        };

        packed.push(PackedRustDef {
            name_off,
            name_len,
            qual_off,
            qual_len,
            sub_mod_off,
            sub_mod_len,
            kind: d.kind,
            is_pub: d.is_pub,
            line: d.line,
        });
    }
    (packed.into_boxed_slice(), arena.into_boxed_str())
}

#[derive(Debug, Clone)]
struct CompactRustDef {
    /// `None` when equal to the enclosing file's `mod_path`; `Some(...)` only for inline `mod sub {}`.
    sub_mod: Option<Box<str>>,
    name: Box<str>,
    /// `None` when equal to `name`; `Some("Type::method")` only for `impl` / `trait` items.
    qualified: Option<Box<str>>,
    line: u32,
    kind: RustItemKind,
    is_pub: bool,
}

impl CompactRustDef {
    #[allow(dead_code)]
    #[inline]
    fn qualified_str(&self) -> &str {
        self.qualified.as_deref().unwrap_or(&self.name)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DefRef {
    file_idx: u32,
    def_idx: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CargoDepTarget {
    WorkspaceLib { pkg_dir: String, lib_unit: String },
    ExternalOrAmbiguous,
}

#[derive(Debug, Clone)]
struct RawDepSpec {
    explicit_package: Option<String>,
    resolved_pkg_dir: Option<String>,
    has_outside_path: bool,
}

#[derive(Debug, Clone)]
struct RustCargoTarget {
    unit_id: String,
    root_file: String,
    root_dir: String,
}

#[derive(Debug, Clone)]
struct RustCargoPkg {
    pkg_dir: String,
    crate_ident: String,
    has_src_lib: bool,
    has_src_main: bool,
    lib_root_rel: Option<String>,
    lib_root_dir: Option<String>,
    explicit_targets: Vec<RustCargoTarget>,
    autobins: bool,
    autotests: bool,
    autoexamples: bool,
    autobenches: bool,
    has_any_dep_table: bool,
    normal_deps: HashMap<String, CargoDepTarget>,
    dev_deps: HashMap<String, CargoDepTarget>,
}

#[derive(Debug, Clone)]
struct RustImport {
    scope_mod: String,
    fn_span: Option<(usize, usize)>,
    alias: String,
    target_path: String,
    is_glob: bool,
    is_pub: bool,
    is_extern_crate: bool,
    line: usize,
}

#[derive(Debug, Clone)]
struct RustCallSite {
    caller_fn: String,
    call_mod: String,
    call_byte: usize,
    line: usize,
    callee: String,
    is_method: bool,
    on_self: bool,
}

type RustTraitImpl = (String, String, String, usize, Vec<(String, usize)>);

fn normalize_sig(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Bump whenever Rust semantic resolution rules change so stale SQLite snapshots invalidate.
pub const RUST_SEMANTIC_ANALYZER_VERSION: &str = "rust-sem-v10";

static SEMANTIC_POOL_INSTALLS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub(crate) fn semantic_pool() -> &'static rayon::ThreadPool {
    static POOL: OnceLock<rayon::ThreadPool> = OnceLock::new();
    POOL.get_or_init(|| {
        let threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2)
            .max(2);
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .thread_name(|i| format!("olem-semantic-{i}"))
            .build()
            .expect("failed to build semantic index thread pool")
    })
}

pub(crate) fn run_on_semantic_pool<R: Send>(f: impl FnOnce() -> R + Send) -> R {
    SEMANTIC_POOL_INSTALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    semantic_pool().install(f)
}

/// Number of times semantic indexing work was dispatched to the dedicated pool (test observability).
#[doc(hidden)]
pub fn semantic_pool_install_count() -> u64 {
    SEMANTIC_POOL_INSTALLS.load(std::sync::atomic::Ordering::Relaxed)
}

/// Computes `(config_hash, tree_stamp)` for Rust files and Cargo manifests in a worktree.
pub fn compute_rust_stamps(root: &Path) -> (String, String) {
    run_on_semantic_pool(|| compute_rust_stamps_inner(root))
}

const RUST_STAMP_MEMO_CAP: usize = 8;
const RUST_STAMP_FSWATCH_MIN_FILES: usize = 256;
const RUST_STAMP_UNSUPPORTED_COHERENCE_MS: u64 = 1_500;

struct RustStampMemoEntry {
    walk_epoch: u64,
    watch_seq: u64,
    env_key: [u8; 32],
    config_hash: String,
    tree_stamp: String,
    hashes: Arc<HashMap<String, [u8; 32]>>,
    walked: Arc<Vec<crate::search::WalkedFileEntry>>,
    computed_at_ms: u64,
    last_access_tick: u64,
    pending_index_handoff: bool,
}

fn rust_stamp_memo() -> &'static Mutex<HashMap<PathBuf, RustStampMemoEntry>> {
    static MEMO: OnceLock<Mutex<HashMap<PathBuf, RustStampMemoEntry>>> = OnceLock::new();
    MEMO.get_or_init(|| Mutex::new(HashMap::new()))
}

fn rust_stamp_env_key(canon_root: &Path) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    for name in [
        "OLEM_FORCE_RA_SCIP",
        "OLEM_DISABLE_RA",
        "OLEM_RUST_ANALYZER_BIN",
        "OLEM_SCIP_PATH",
        "PATH",
        "RUSTUP_TOOLCHAIN",
        "RUSTUP_HOME",
        "CARGO_HOME",
        "OLEM_RA_SCIP_TIMEOUT_SECS",
    ] {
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

enum RustStampLookupMode<'a> {
    ComputeStamps,
    DeltaExpected {
        expected_cfg: &'a str,
        expected_tree: &'a str,
    },
    FullIndex,
}

type RustWalkAndStamps = (
    Arc<Vec<crate::search::WalkedFileEntry>>,
    String,
    String,
    Arc<HashMap<String, [u8; 32]>>,
);

fn current_watch_seq_for_root(canon_root: &Path) -> Option<u64> {
    match crate::fswatch::query_watch_delta(canon_root, 0) {
        crate::fswatch::WatchDelta::Events { latest_seq, .. }
        | crate::fswatch::WatchDelta::Overflow(latest_seq) => Some(latest_seq),
        crate::fswatch::WatchDelta::Unsupported => None,
    }
}

fn get_or_compute_rust_stamps(
    canon_root: &Path,
    mode: RustStampLookupMode<'_>,
) -> RustWalkAndStamps {
    let cur_epoch = current_walk_invalidation_epoch();
    let env_key = rust_stamp_env_key(canon_root);
    let now_ms = now_monotonic_ms();

    let candidate = rust_stamp_memo().lock().ok().and_then(|guard| {
        let entry = guard.get(canon_root)?;
        if entry.walk_epoch != cur_epoch || entry.env_key != env_key {
            return None;
        }
        let eligible = match mode {
            RustStampLookupMode::ComputeStamps => {
                entry.watch_seq != 0 && entry.walked.len() >= RUST_STAMP_FSWATCH_MIN_FILES
            }
            RustStampLookupMode::DeltaExpected {
                expected_cfg,
                expected_tree,
            } => entry.config_hash == expected_cfg && entry.tree_stamp == expected_tree,
            RustStampLookupMode::FullIndex => {
                entry.pending_index_handoff
                    || (entry.watch_seq != 0 && entry.walked.len() >= RUST_STAMP_FSWATCH_MIN_FILES)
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
            Arc::clone(&entry.hashes),
        ))
    });

    if let Some((
        saved_seq,
        computed_at_ms,
        pending_handoff,
        walked,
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
                if !matches!(mode, RustStampLookupMode::ComputeStamps)
                    && (matches!(mode, RustStampLookupMode::DeltaExpected { .. })
                        || pending_handoff)
                    && now_ms.saturating_sub(computed_at_ms)
                        <= RUST_STAMP_UNSUPPORTED_COHERENCE_MS =>
            {
                Some(0)
            }
            _ => None,
        };
        if let Some(next_seq) = reuse_seq {
            if let Ok(mut guard) = rust_stamp_memo().lock()
                && let Some(entry) = guard.get_mut(canon_root)
                && entry.walk_epoch == cur_epoch
                && entry.env_key == env_key
                && entry.config_hash == config_hash
                && entry.tree_stamp == tree_stamp
            {
                if next_seq != 0 {
                    entry.watch_seq = next_seq;
                }
                entry.last_access_tick = next_rust_sem_tick();
                entry.pending_index_handoff = matches!(mode, RustStampLookupMode::ComputeStamps);
            }
            return (walked, config_hash, tree_stamp, hashes);
        }
    }

    let pre_epoch = current_walk_invalidation_epoch();
    let pre_watch_seq = current_watch_seq_for_root(canon_root);
    let walked = collect_walk_files_cached(canon_root).unwrap_or_default();
    let watch_seq = pre_watch_seq
        .or_else(|| current_watch_seq_for_root(canon_root))
        .or_else(|| crate::fswatch::ensure_root_watcher(canon_root, None))
        .unwrap_or(0);
    let (config_hash, tree_stamp, hashes) = rust_stamps_from_walk(canon_root, &walked);
    let hashes = Arc::new(hashes);

    if current_walk_invalidation_epoch() == pre_epoch
        && let Ok(mut guard) = rust_stamp_memo().lock()
    {
        if !guard.contains_key(canon_root)
            && guard.len() >= RUST_STAMP_MEMO_CAP
            && let Some(victim) = guard
                .iter()
                .min_by_key(|(_, e)| e.last_access_tick)
                .map(|(k, _)| k.clone())
        {
            guard.remove(&victim);
        }
        guard.insert(
            canon_root.to_path_buf(),
            RustStampMemoEntry {
                walk_epoch: pre_epoch,
                watch_seq,
                env_key,
                config_hash: config_hash.clone(),
                tree_stamp: tree_stamp.clone(),
                hashes: Arc::clone(&hashes),
                walked: Arc::clone(&walked),
                computed_at_ms: now_monotonic_ms(),
                last_access_tick: next_rust_sem_tick(),
                pending_index_handoff: matches!(mode, RustStampLookupMode::ComputeStamps),
            },
        );
    }

    (walked, config_hash, tree_stamp, hashes)
}

fn compute_rust_stamps_inner(root: &Path) -> (String, String) {
    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let (_, cfg, tree, _) =
        get_or_compute_rust_stamps(&canon_root, RustStampLookupMode::ComputeStamps);
    (cfg, tree)
}

fn rust_stamps_from_walk(
    canon_root: &Path,
    walked: &[crate::search::WalkedFileEntry],
) -> (String, String, HashMap<String, [u8; 32]>) {
    let mut cfg_hasher = blake3::Hasher::new();
    cfg_hasher.update(b"analyzer:");
    cfg_hasher.update(RUST_SEMANTIC_ANALYZER_VERSION.as_bytes());
    cfg_hasher.update(b"\n");
    let mut tree_hasher = blake3::Hasher::new();

    let mut cfg_files: Vec<(&str, &Path)> = Vec::new();
    let mut rs_files: Vec<(&str, &Path)> = Vec::new();
    for entry in walked.iter() {
        let rel_s = entry.rel_path.as_str();
        if rel_s.ends_with("Cargo.toml")
            || rel_s.ends_with("Cargo.lock")
            || rel_s == ".cargo/config.toml"
            || rel_s == ".cargo/config"
            || rel_s.ends_with("/.cargo/config.toml")
            || rel_s.ends_with("/.cargo/config")
        {
            cfg_files.push((rel_s, entry.abs_path.as_path()));
        } else if rel_s.ends_with(".rs") {
            rs_files.push((rel_s, entry.abs_path.as_path()));
        }
    }

    if let Some(bin) = configured_rust_analyzer(None, rs_files.len()) {
        cfg_hasher.update(rust_analyzer_key(canon_root, &bin).as_bytes());
    }
    for (rel, path) in cfg_files {
        cfg_hasher.update(rel.as_bytes());
        cfg_hasher.update(b"\0");
        if let Some(hash) = cached_file_blake3(path) {
            cfg_hasher.update(&hash);
        }
        cfg_hasher.update(b"\n");
    }

    // Include SCIP file presence/hash in config stamp so adding/updating index.scip refreshes cache
    let scip_candidate = std::env::var("OLEM_SCIP_PATH")
        .ok()
        .map(PathBuf::from)
        .unwrap_or_else(|| canon_root.join("index.scip"));
    if let Some(hash) = cached_file_blake3(&scip_candidate) {
        cfg_hasher.update(b"scip:");
        cfg_hasher.update(&hash);
    }

    let rs_hashes: Vec<(&str, Option<[u8; 32]>)> = rs_files
        .par_iter()
        .map(|&(rel, path)| (rel, cached_file_blake3(path)))
        .collect();
    let mut hashes = HashMap::with_capacity(rs_hashes.len());
    for (rel, hash_opt) in rs_hashes {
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

fn configured_rust_analyzer(override_bin: Option<&str>, file_count: usize) -> Option<String> {
    if override_bin.is_none()
        && file_count > 1_500
        && std::env::var("OLEM_FORCE_RA_SCIP").ok().as_deref() != Some("1")
    {
        return None;
    }
    if override_bin.is_none() && std::env::var("OLEM_DISABLE_RA").ok().as_deref() == Some("1") {
        return None;
    }
    let bin = override_bin
        .map(str::to_string)
        .or_else(|| {
            std::env::var("OLEM_RUST_ANALYZER_BIN")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or_else(|| "rust-analyzer".to_string());

    Some(bin)
}

fn rust_analyzer_key(root: &Path, bin: &str) -> String {
    let mut h = blake3::Hasher::new();
    h.update(root.as_os_str().as_encoded_bytes());
    h.update(bin.as_bytes());
    for name in [
        "PATH",
        "RUSTUP_TOOLCHAIN",
        "RUSTUP_HOME",
        "CARGO_HOME",
        "OLEM_RA_SCIP_TIMEOUT_SECS",
    ] {
        h.update(name.as_bytes());
        h.update(
            std::env::var_os(name)
                .unwrap_or_default()
                .as_encoded_bytes(),
        );
        h.update(b"\0");
    }
    for name in ["rust-toolchain", "rust-toolchain.toml"] {
        h.update(name.as_bytes());
        if let Some(hash) = cached_file_blake3(&root.join(name)) {
            h.update(&hash);
        }
    }
    let path = Path::new(bin);
    let resolved = if path.components().count() > 1 {
        Some(root.join(path))
    } else {
        std::env::var_os("PATH").and_then(|paths| {
            std::env::split_paths(&paths)
                .map(|p| root.join(p).join(bin))
                .find(|p| p.is_file())
        })
    };
    if let Some(path) = resolved {
        h.update(path.as_os_str().as_encoded_bytes());
        if let Ok(meta) = fs::metadata(path) {
            h.update(
                format!(
                    "{:?}:{:?}:{:?}",
                    meta.len(),
                    meta.modified(),
                    meta.permissions()
                )
                .as_bytes(),
            );
        }
    }
    h.finalize().to_hex().to_string()
}

fn probe_runnable_rust_analyzer(root: &Path, bin: &str) -> bool {
    static PROBE_CACHE: OnceLock<Mutex<HashMap<String, (bool, Instant)>>> = OnceLock::new();
    let key = rust_analyzer_key(root, bin);
    let cache = PROBE_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some(&(ok, expires)) = guard.get(&key)
        && Instant::now() < expires
    {
        return ok;
    }
    let ok = run_rust_analyzer_probe(root, bin, Duration::from_secs(5));
    if let Ok(mut guard) = cache.lock() {
        if guard.len() >= 32 {
            guard.clear();
        }
        guard.insert(
            key,
            (
                ok,
                Instant::now() + Duration::from_secs(if ok { 300 } else { 30 }),
            ),
        );
    }
    ok
}

fn run_rust_analyzer_probe(root: &Path, bin: &str, timeout: Duration) -> bool {
    olem_proto::run_command_bounded_sync(
        bin,
        &["--version".to_string()],
        root,
        &[],
        timeout,
        16 * 1024,
    )
    .is_ok_and(|run| run.success)
}

fn try_run_rust_analyzer_scip(root: &Path, ra_bin: &str) -> Option<Vec<SemanticEdge>> {
    let tmp = tempfile::tempdir().ok()?;
    let out_scip = tmp.path().join("ra_index.scip");
    let timeout_secs = std::env::var("OLEM_RA_SCIP_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&n| n >= 1)
        .unwrap_or(45);
    let args = vec![
        "scip".to_string(),
        root.to_string_lossy().into_owned(),
        "--output".to_string(),
        out_scip.to_string_lossy().into_owned(),
    ];
    let run = olem_proto::run_command_bounded_sync(
        ra_bin,
        &args,
        root,
        &[],
        std::time::Duration::from_secs(timeout_secs),
        256 * 1024,
    )
    .ok()?;
    if !run.success || !out_scip.is_file() {
        return None;
    }
    let bytes = fs::read(&out_scip).ok()?;
    let index = decode_scip_index(&bytes);
    extract_edges_from_scip(root, &index, "rust", EdgeSource::RustAnalyzer)
}

fn cargo_manifest_dir(rel_path: &str) -> String {
    rel_path
        .strip_suffix("/Cargo.toml")
        .unwrap_or_else(|| {
            if rel_path == "Cargo.toml" {
                ""
            } else {
                rel_path
            }
        })
        .to_string()
}

fn normalize_cargo_rel_path(base_dir: &str, rel_dep_path: &str) -> Option<String> {
    let mut stack: Vec<String> = base_dir
        .split('/')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    for seg in rel_dep_path.replace('\\', "/").split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                stack.pop()?;
            }
            other => stack.push(other.to_string()),
        }
    }
    Some(stack.join("/"))
}

fn parse_raw_dep_spec(manifest_dir: &str, val: &toml::Value) -> RawDepSpec {
    let Some(tbl) = val.as_table() else {
        return RawDepSpec {
            explicit_package: None,
            resolved_pkg_dir: None,
            has_outside_path: false,
        };
    };
    let explicit_package = tbl
        .get("package")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let (resolved_pkg_dir, has_outside_path) = match tbl.get("path").and_then(|v| v.as_str()) {
        Some(p) => match normalize_cargo_rel_path(manifest_dir, p) {
            Some(norm) => (Some(norm), false),
            None => (None, true),
        },
        None => (None, false),
    };
    RawDepSpec {
        explicit_package,
        resolved_pkg_dir,
        has_outside_path,
    }
}

fn parent_rel_dir(rel_file: &str) -> String {
    rel_file
        .rsplit_once('/')
        .map(|(d, _)| d.to_string())
        .unwrap_or_default()
}

fn file_stem_str(rel_file: &str) -> String {
    let fname = rel_file.rsplit('/').next().unwrap_or(rel_file);
    fname.strip_suffix(".rs").unwrap_or(fname).to_string()
}

fn collect_rust_cargo_pkgs_from_walk(
    walked: &[crate::search::WalkedFileEntry],
) -> Vec<RustCargoPkg> {
    let rs_paths: HashSet<&str> = walked
        .iter()
        .filter(|e| e.rel_path.ends_with(".rs"))
        .map(|e| e.rel_path.as_str())
        .collect();

    struct ParsedPkgManifest {
        pkg_dir: String,
        package_name: String,
        crate_ident: String,
        has_src_lib: bool,
        has_src_main: bool,
        lib_root_rel: Option<String>,
        lib_root_dir: Option<String>,
        explicit_targets: Vec<RustCargoTarget>,
        autobins: bool,
        autotests: bool,
        autoexamples: bool,
        autobenches: bool,
        table: toml::Table,
    }

    let mut ws_deps_list: Vec<(String, HashMap<String, RawDepSpec>)> = Vec::new();
    let mut parsed_pkgs: Vec<ParsedPkgManifest> = Vec::new();

    // Pass 1: parse all Cargo.toml manifests for `[workspace.dependencies]` and `[package]` headers
    for entry in walked {
        if entry.abs_path.file_name().and_then(|s| s.to_str()) != Some("Cargo.toml") {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&entry.abs_path) else {
            continue;
        };
        let Ok(val) = raw.parse::<toml::Table>() else {
            continue;
        };
        let manifest_dir = cargo_manifest_dir(&entry.rel_path);

        if let Some(ws_tbl) = val.get("workspace").and_then(|v| v.as_table()) {
            let mut ws_map = HashMap::new();
            if let Some(deps_tbl) = ws_tbl.get("dependencies").and_then(|v| v.as_table()) {
                for (dep_key, dep_val) in deps_tbl {
                    ws_map.insert(dep_key.clone(), parse_raw_dep_spec(&manifest_dir, dep_val));
                }
            }
            ws_deps_list.push((manifest_dir.clone(), ws_map));
        }

        let Some(pkg) = val.get("package").and_then(|v| v.as_table()) else {
            continue;
        };
        let Some(pkg_name) = pkg.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        let autolib = pkg.get("autolib").and_then(|v| v.as_bool()).unwrap_or(true);
        let autobins = pkg
            .get("autobins")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let autotests = pkg
            .get("autotests")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let autoexamples = pkg
            .get("autoexamples")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let autobenches = pkg
            .get("autobenches")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let lib_tbl = val.get("lib").and_then(|v| v.as_table());
        let lib_name = lib_tbl.and_then(|l| l.get("name")).and_then(|v| v.as_str());
        let crate_ident = lib_name.unwrap_or(pkg_name).replace('-', "_");
        let lib_cand = if let Some(explicit_p) =
            lib_tbl.and_then(|l| l.get("path")).and_then(|v| v.as_str())
        {
            normalize_cargo_rel_path(&manifest_dir, explicit_p)
        } else if lib_tbl.is_some() || autolib {
            normalize_cargo_rel_path(&manifest_dir, "src/lib.rs")
        } else {
            None
        };
        let lib_root_rel = lib_cand.filter(|p| rs_paths.contains(p.as_str()));
        let lib_root_dir = lib_root_rel.as_deref().map(parent_rel_dir);

        let mut explicit_targets = Vec::new();
        for (arr_key, tag) in [
            ("bin", "bin"),
            ("test", "test"),
            ("example", "example"),
            ("bench", "bench"),
        ] {
            if let Some(arr) = val.get(arr_key).and_then(|v| v.as_array()) {
                for item in arr {
                    let Some(tbl) = item.as_table() else {
                        continue;
                    };
                    let t_name_opt = tbl.get("name").and_then(|v| v.as_str());
                    let cand_rel = if let Some(rp) = tbl.get("path").and_then(|v| v.as_str()) {
                        normalize_cargo_rel_path(&manifest_dir, rp)
                    } else if arr_key == "bin" && t_name_opt == Some(pkg_name) {
                        normalize_cargo_rel_path(&manifest_dir, "src/main.rs")
                    } else {
                        None
                    };
                    if let Some(valid_rel) = cand_rel.filter(|p| rs_paths.contains(p.as_str())) {
                        let t_name = t_name_opt
                            .map(str::to_string)
                            .unwrap_or_else(|| file_stem_str(&valid_rel));
                        explicit_targets.push(RustCargoTarget {
                            unit_id: format!("{manifest_dir}#{tag}:{t_name}"),
                            root_dir: parent_rel_dir(&valid_rel),
                            root_file: valid_rel,
                        });
                    }
                }
            }
        }

        let has_default_main = autobins
            && normalize_cargo_rel_path(&manifest_dir, "src/main.rs")
                .is_some_and(|m| rs_paths.contains(m.as_str()));
        let has_src_main =
            has_default_main || explicit_targets.iter().any(|t| t.unit_id.contains("#bin:"));
        parsed_pkgs.push(ParsedPkgManifest {
            pkg_dir: manifest_dir,
            package_name: pkg_name.to_string(),
            crate_ident,
            has_src_lib: lib_root_rel.is_some(),
            has_src_main,
            lib_root_rel,
            lib_root_dir,
            explicit_targets,
            autobins,
            autotests,
            autoexamples,
            autobenches,
            table: val,
        });
    }

    // Match most-specific (deepest) workspace and package prefixes first
    ws_deps_list.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
    parsed_pkgs.sort_by(|a, b| {
        b.pkg_dir
            .len()
            .cmp(&a.pkg_dir.len())
            .then_with(|| a.pkg_dir.cmp(&b.pkg_dir))
    });

    let mut pkg_idx_by_dir: HashMap<&str, usize> = HashMap::new();
    let mut pkg_indices_by_name: HashMap<&str, Vec<usize>> = HashMap::new();
    for (idx, p) in parsed_pkgs.iter().enumerate() {
        pkg_idx_by_dir.insert(p.pkg_dir.as_str(), idx);
        pkg_indices_by_name
            .entry(p.package_name.as_str())
            .or_default()
            .push(idx);
    }

    let resolve_dep_entry = |pkg_dir: &str,
                             dep_key: &str,
                             dep_val: &toml::Value,
                             ws_deps: Option<&HashMap<String, RawDepSpec>>|
     -> (String, Option<String>, CargoDepTarget) {
        let extern_ident = dep_key.replace('-', "_");
        let (explicit_pkg_opt, resolved_dir_opt, has_outside_path, is_renamed) =
            if let Some(tbl) = dep_val.as_table() {
                let is_ws = tbl
                    .get("workspace")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let local_pkg = tbl
                    .get("package")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                let local_path_raw = tbl.get("path").and_then(|v| v.as_str());
                let ws_spec = if is_ws {
                    ws_deps.and_then(|m| {
                        local_pkg
                            .as_deref()
                            .and_then(|lp| m.get(lp))
                            .or_else(|| m.get(dep_key))
                    })
                } else {
                    None
                };
                let effective_explicit_pkg = ws_spec
                    .and_then(|s| s.explicit_package.clone())
                    .or_else(|| local_pkg.clone());
                let (effective_dir, outside) = if let Some(p) = local_path_raw {
                    match normalize_cargo_rel_path(pkg_dir, p) {
                        Some(norm) => (Some(norm), false),
                        None => (None, true),
                    }
                } else if let Some(ws) = ws_spec {
                    (ws.resolved_pkg_dir.clone(), ws.has_outside_path)
                } else {
                    (None, false)
                };
                let renamed =
                    local_pkg.is_some() || ws_spec.is_some_and(|s| s.explicit_package.is_some());
                (effective_explicit_pkg, effective_dir, outside, renamed)
            } else {
                (None, None, false, false)
            };

        let target_idx_opt = if has_outside_path {
            None
        } else if let Some(ref dir) = resolved_dir_opt {
            pkg_idx_by_dir.get(dir.as_str()).copied().filter(|&idx| {
                let tp = &parsed_pkgs[idx];
                tp.has_src_lib
                    && explicit_pkg_opt
                        .as_deref()
                        .is_none_or(|ep| ep == tp.package_name)
            })
        } else {
            let lookup_name = explicit_pkg_opt.as_deref().unwrap_or(dep_key);
            pkg_indices_by_name
                .get(lookup_name)
                .filter(|idxs| idxs.len() == 1)
                .map(|idxs| idxs[0])
                .filter(|&idx| parsed_pkgs[idx].has_src_lib)
        };

        if let Some(tidx) = target_idx_opt {
            let tp = &parsed_pkgs[tidx];
            let extra_lib_ident =
                (!is_renamed && tp.crate_ident != extern_ident).then(|| tp.crate_ident.clone());
            (
                extern_ident,
                extra_lib_ident,
                CargoDepTarget::WorkspaceLib {
                    pkg_dir: tp.pkg_dir.clone(),
                    lib_unit: format!("{}#lib", tp.pkg_dir),
                },
            )
        } else {
            (extern_ident, None, CargoDepTarget::ExternalOrAmbiguous)
        }
    };

    // Pass 2: resolve per-package dependency tables against enclosing workspace & discovered crates
    let mut pkgs: Vec<RustCargoPkg> = Vec::with_capacity(parsed_pkgs.len());
    for p in &parsed_pkgs {
        let ws_deps = ws_deps_list
            .iter()
            .find(|(ws_dir, _)| {
                ws_dir.is_empty()
                    || p.pkg_dir == *ws_dir
                    || p.pkg_dir.starts_with(&format!("{ws_dir}/"))
            })
            .map(|(_, m)| m);

        let mut has_any_dep_table = false;
        let mut normal_deps: HashMap<String, CargoDepTarget> = HashMap::new();
        let mut dev_deps: HashMap<String, CargoDepTarget> = HashMap::new();

        let mut ingest_table = |tbl: &toml::Table, dst: &mut HashMap<String, CargoDepTarget>| {
            has_any_dep_table = true;
            for (dep_key, dep_val) in tbl {
                let (ident, extra_ident, target) =
                    resolve_dep_entry(&p.pkg_dir, dep_key, dep_val, ws_deps);
                if let Some(extra) = extra_ident {
                    dst.insert(extra, target.clone());
                }
                dst.insert(ident, target);
            }
        };

        for key in ["dependencies", "build-dependencies"] {
            if let Some(tbl) = p.table.get(key).and_then(|v| v.as_table()) {
                ingest_table(tbl, &mut normal_deps);
            }
        }
        if let Some(tbl) = p.table.get("dev-dependencies").and_then(|v| v.as_table()) {
            ingest_table(tbl, &mut dev_deps);
        }
        if let Some(target_tbl) = p.table.get("target").and_then(|v| v.as_table()) {
            for cfg_val in target_tbl.values() {
                if let Some(cfg_tbl) = cfg_val.as_table() {
                    for key in ["dependencies", "build-dependencies"] {
                        if let Some(tbl) = cfg_tbl.get(key).and_then(|v| v.as_table()) {
                            ingest_table(tbl, &mut normal_deps);
                        }
                    }
                    if let Some(tbl) = cfg_tbl.get("dev-dependencies").and_then(|v| v.as_table()) {
                        ingest_table(tbl, &mut dev_deps);
                    }
                }
            }
        }

        pkgs.push(RustCargoPkg {
            pkg_dir: p.pkg_dir.clone(),
            crate_ident: p.crate_ident.clone(),
            has_src_lib: p.has_src_lib,
            has_src_main: p.has_src_main,
            lib_root_rel: p.lib_root_rel.clone(),
            lib_root_dir: p.lib_root_dir.clone(),
            explicit_targets: p.explicit_targets.clone(),
            autobins: p.autobins,
            autotests: p.autotests,
            autoexamples: p.autoexamples,
            autobenches: p.autobenches,
            has_any_dep_table,
            normal_deps,
            dev_deps,
        });
    }

    pkgs
}

const PREPARED_RUST_WORKSPACE_CACHE_CAP: usize = 8;

struct PreparedRustWorkspace {
    pkg_layout_key: String,
    packages: Vec<RustCargoPkg>,
    units: HashMap<String, (String, String, String)>,
}

struct CachedPreparedRustWorkspace {
    key: String,
    last_used: u64,
    prepared: Arc<PreparedRustWorkspace>,
}

fn compute_rust_pkg_layout_key(config_hash: &str, packages: &[RustCargoPkg]) -> String {
    let mut h = blake3::Hasher::new();
    h.update(&(config_hash.len() as u64).to_le_bytes());
    h.update(config_hash.as_bytes());
    h.update(&(packages.len() as u64).to_le_bytes());
    for p in packages {
        for s in [p.pkg_dir.as_str(), p.crate_ident.as_str()] {
            h.update(&(s.len() as u64).to_le_bytes());
            h.update(s.as_bytes());
        }
        h.update(&[
            u8::from(p.has_src_lib),
            u8::from(p.has_src_main),
            u8::from(p.autobins),
            u8::from(p.autotests),
            u8::from(p.autoexamples),
            u8::from(p.autobenches),
        ]);
        match &p.lib_root_rel {
            Some(rel) => {
                h.update(&[1]);
                h.update(&(rel.len() as u64).to_le_bytes());
                h.update(rel.as_bytes());
            }
            None => {
                h.update(&[0]);
            }
        }
        h.update(&(p.explicit_targets.len() as u64).to_le_bytes());
        for t in &p.explicit_targets {
            for s in [
                t.unit_id.as_str(),
                t.root_file.as_str(),
                t.root_dir.as_str(),
            ] {
                h.update(&(s.len() as u64).to_le_bytes());
                h.update(s.as_bytes());
            }
        }
    }
    h.finalize().to_hex().to_string()
}

fn prepare_rust_workspace(
    root: &Path,
    config_hash: &str,
    walked: &[crate::search::WalkedFileEntry],
) -> Arc<PreparedRustWorkspace> {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, CachedPreparedRustWorkspace>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut h = blake3::Hasher::new();
    h.update(config_hash.as_bytes());
    for e in walked.iter().filter(|e| e.rel_path.ends_with(".rs")) {
        h.update(e.rel_path.as_bytes());
        h.update(b"\0");
    }
    let key = h.finalize().to_hex().to_string();
    let prev_cached = if let Ok(mut guard) = cache.lock() {
        if let Some(hit) = guard.get_mut(root) {
            if hit.key == key {
                hit.last_used = next_rust_sem_tick();
                return Arc::clone(&hit.prepared);
            }
            Some(Arc::clone(&hit.prepared))
        } else {
            None
        }
    } else {
        None
    };
    let packages = collect_rust_cargo_pkgs_from_walk(walked);
    let pkg_layout_key = compute_rust_pkg_layout_key(config_hash, &packages);
    if let Some(prev) = prev_cached
        && prev.pkg_layout_key == pkg_layout_key
    {
        if let Ok(mut guard) = cache.lock()
            && let Some(hit) = guard.get_mut(root)
            && hit.prepared.pkg_layout_key == pkg_layout_key
        {
            hit.key = key;
            hit.last_used = next_rust_sem_tick();
        }
        return prev;
    }
    let units = walked
        .par_iter()
        .filter(|e| e.rel_path.ends_with(".rs"))
        .map(|e| {
            (
                e.rel_path.clone(),
                classify_rust_file_unit(&e.rel_path, &packages),
            )
        })
        .collect();
    let prepared = Arc::new(PreparedRustWorkspace {
        pkg_layout_key,
        packages,
        units,
    });
    if let Ok(mut guard) = cache.lock() {
        if !guard.contains_key(root)
            && guard.len() >= PREPARED_RUST_WORKSPACE_CACHE_CAP
            && let Some(victim) = guard
                .iter()
                .min_by_key(|(_, e)| e.last_used)
                .map(|(k, _)| k.clone())
        {
            guard.remove(&victim);
        }
        guard.insert(
            root.to_path_buf(),
            CachedPreparedRustWorkspace {
                key,
                last_used: next_rust_sem_tick(),
                prepared: Arc::clone(&prepared),
            },
        );
    }
    prepared
}

fn rust_module_path_from_rel_in_root_dir(rel_in_root: &str) -> String {
    let no_ext = rel_in_root.strip_suffix(".rs").unwrap_or(rel_in_root);
    let trimmed = no_ext.strip_suffix("/mod").unwrap_or(no_ext);
    if trimmed.is_empty() || trimmed == "mod" {
        "crate".to_string()
    } else {
        format!("crate::{}", trimmed.replace('/', "::"))
    }
}

fn classify_rust_file_unit(rel: &str, pkgs: &[RustCargoPkg]) -> (String, String, String) {
    let norm = rel.replace('\\', "/");

    // 1. Exact target root match (`[lib].path`, `src/lib.rs`, `[[bin]]`, `[[test]]`, `[[example]]`, `[[bench]]`)
    for p in pkgs {
        if p.lib_root_rel.as_deref() == Some(norm.as_str()) {
            return (
                p.pkg_dir.clone(),
                format!("{}#lib", p.pkg_dir),
                "crate".to_string(),
            );
        }
    }
    for p in pkgs {
        if let Some(t) = p.explicit_targets.iter().find(|t| t.root_file == norm) {
            return (p.pkg_dir.clone(), t.unit_id.clone(), "crate".to_string());
        }
    }

    // 2. Submodule nested inside a custom non-standard target directory (e.g. `library/sub.rs`
    //    for `[lib] path = "library/entry.rs"`, or `cmd/args.rs` for `[[bin]] path = "cmd/main.rs"`).
    //    Exclude `pkg_dir` itself and `pkg_dir/src` here so standard `src/bin/`, `tests/`, etc.
    //    are still classified accurately in Step 3.
    let mut best_custom: Option<(&str, String, &str, bool)> = None;
    for p in pkgs {
        let std_src = if p.pkg_dir.is_empty() {
            "src".to_string()
        } else {
            format!("{}/src", p.pkg_dir)
        };
        if let Some(ref ldir) = p.lib_root_dir
            && !ldir.is_empty()
            && ldir != &p.pkg_dir
            && ldir != &std_src
        {
            let prefix = format!("{ldir}/");
            if norm.starts_with(&prefix) {
                let take = best_custom.as_ref().is_none_or(|(_, _, cur_dir, cur_lib)| {
                    ldir.len() > cur_dir.len() || (ldir.len() == cur_dir.len() && !*cur_lib)
                });
                if take {
                    best_custom = Some((
                        p.pkg_dir.as_str(),
                        format!("{}#lib", p.pkg_dir),
                        ldir.as_str(),
                        true,
                    ));
                }
            }
        }
        for t in &p.explicit_targets {
            if !t.root_dir.is_empty() && t.root_dir != p.pkg_dir && t.root_dir != std_src {
                let prefix = format!("{}/", t.root_dir);
                if norm.starts_with(&prefix) {
                    let take = best_custom
                        .as_ref()
                        .is_none_or(|(_, _, cur_dir, _)| t.root_dir.len() > cur_dir.len());
                    if take {
                        best_custom = Some((
                            p.pkg_dir.as_str(),
                            t.unit_id.clone(),
                            t.root_dir.as_str(),
                            false,
                        ));
                    }
                }
            }
        }
    }
    if let Some((pkg_dir, unit_id, root_dir, _)) = best_custom {
        let rest = norm
            .strip_prefix(&format!("{root_dir}/"))
            .unwrap_or(norm.as_str());
        return (
            pkg_dir.to_string(),
            unit_id,
            rust_module_path_from_rel_in_root_dir(rest),
        );
    }

    // 3. Enclosing package standard auto-targets & `src/` (or package-root `[lib] path = "lib.rs"`) submodules
    let matched_pkg = pkgs.iter().find(|p| {
        p.pkg_dir.is_empty() || norm == p.pkg_dir || norm.starts_with(&format!("{}/", p.pkg_dir))
    });
    let (pkg_dir, has_src_lib, has_src_main, autobins, autotests, autoexamples, autobenches) =
        match matched_pkg {
            Some(p) => (
                p.pkg_dir.as_str(),
                p.has_src_lib,
                p.has_src_main,
                p.autobins,
                p.autotests,
                p.autoexamples,
                p.autobenches,
            ),
            None => ("", true, false, true, true, true, true),
        };
    let sub = if pkg_dir.is_empty() {
        norm.as_str()
    } else {
        norm.strip_prefix(&format!("{pkg_dir}/"))
            .unwrap_or(norm.as_str())
    };

    if sub == "src/lib.rs" && matched_pkg.is_none() {
        return (
            pkg_dir.to_string(),
            format!("{pkg_dir}#lib"),
            "crate".to_string(),
        );
    }
    if autobins && sub == "src/main.rs" {
        return (
            pkg_dir.to_string(),
            format!("{pkg_dir}#bin:main"),
            "crate".to_string(),
        );
    }
    if autobins && let Some(rest) = sub.strip_prefix("src/bin/") {
        if let Some((bin_dir, tail)) = rest.split_once('/') {
            let no_ext = tail.strip_suffix(".rs").unwrap_or(tail);
            let mpath = if no_ext == "main" {
                "crate".to_string()
            } else {
                let trimmed = no_ext.strip_suffix("/mod").unwrap_or(no_ext);
                format!("crate::{}", trimmed.replace('/', "::"))
            };
            return (
                pkg_dir.to_string(),
                format!("{pkg_dir}#bin:{bin_dir}"),
                mpath,
            );
        } else {
            let bname = rest.strip_suffix(".rs").unwrap_or(rest);
            return (
                pkg_dir.to_string(),
                format!("{pkg_dir}#bin:{bname}"),
                "crate".to_string(),
            );
        }
    }
    for (dir_prefix, tag, enabled) in [
        ("tests/", "test", autotests),
        ("examples/", "example", autoexamples),
        ("benches/", "bench", autobenches),
    ] {
        if !enabled {
            continue;
        }
        if let Some(rest) = sub.strip_prefix(dir_prefix) {
            if let Some((top, tail)) = rest.split_once('/') {
                let no_ext = tail.strip_suffix(".rs").unwrap_or(tail);
                let trimmed = no_ext.strip_suffix("/mod").unwrap_or(no_ext);
                let mpath = if trimmed == "main" || trimmed == "mod" || trimmed.is_empty() {
                    "crate".to_string()
                } else {
                    format!("crate::{}", trimmed.replace('/', "::"))
                };
                return (pkg_dir.to_string(), format!("{pkg_dir}#{tag}:{top}"), mpath);
            } else {
                let tname = rest.strip_suffix(".rs").unwrap_or(rest);
                return (
                    pkg_dir.to_string(),
                    format!("{pkg_dir}#{tag}:{tname}"),
                    "crate".to_string(),
                );
            }
        }
    }

    let inner = matched_pkg
        .and_then(|p| p.lib_root_dir.as_deref())
        .and_then(|ldir| {
            if ldir.is_empty() {
                Some(norm.as_str())
            } else {
                norm.strip_prefix(&format!("{ldir}/"))
            }
        })
        .unwrap_or_else(|| sub.strip_prefix("src/").unwrap_or(sub));
    let no_ext = inner.strip_suffix(".rs").unwrap_or(inner);
    let default_unit = if has_src_lib || !has_src_main {
        format!("{pkg_dir}#lib")
    } else if let Some(bin_t) = matched_pkg.and_then(|p| {
        p.explicit_targets
            .iter()
            .find(|t| t.unit_id.contains("#bin:"))
    }) {
        bin_t.unit_id.clone()
    } else {
        format!("{pkg_dir}#bin:main")
    };
    let mpath = if no_ext == "lib" || no_ext == "main" {
        "crate".to_string()
    } else {
        let trimmed = no_ext.strip_suffix("/mod").unwrap_or(no_ext);
        format!("crate::{}", trimmed.replace('/', "::"))
    };
    (pkg_dir.to_string(), default_unit, mpath)
}

fn has_pub_visibility(node: Node<'_>, source: &str) -> bool {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == "visibility_modifier" {
            let txt = &source[child.start_byte()..child.end_byte()];
            return txt.starts_with("pub");
        }
    }
    false
}

fn signature_header(node: Node<'_>, source: &str) -> String {
    let slice = &source[node.start_byte()..node.end_byte()];
    let before_brace = slice.split('{').next().unwrap_or(slice);
    normalize_sig(before_brace)
}

fn expand_use_tree(
    prefix: &str,
    tree_text: &str,
    is_pub: bool,
    line: usize,
    out: &mut Vec<RustImport>,
) {
    let trimmed = tree_text.trim().trim_end_matches(';').trim();
    if trimmed.is_empty() {
        return;
    }
    if let Some(brace_start) = trimmed.find('{')
        && let Some(brace_end) = trimmed.rfind('}')
    {
        let head = trimmed[..brace_start].trim().trim_end_matches("::");
        let combined_prefix = if prefix.is_empty() {
            head.to_string()
        } else if head.is_empty() {
            prefix.to_string()
        } else {
            format!("{prefix}::{head}")
        };
        let inner = &trimmed[brace_start + 1..brace_end];
        // Split top-level comma items inside braces
        let mut depth = 0usize;
        let mut start = 0usize;
        for (i, ch) in inner.char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => depth = depth.saturating_sub(1),
                ',' if depth == 0 => {
                    expand_use_tree(&combined_prefix, &inner[start..i], is_pub, line, out);
                    start = i + 1;
                }
                _ => {}
            }
        }
        expand_use_tree(&combined_prefix, &inner[start..], is_pub, line, out);
        return;
    }

    let (raw_path, explicit_alias) = if let Some((lhs, rhs)) = trimmed.split_once(" as ") {
        (lhs.trim(), Some(rhs.trim().to_string()))
    } else {
        (trimmed, None)
    };

    if raw_path == "self" {
        let alias = explicit_alias
            .unwrap_or_else(|| prefix.rsplit("::").next().unwrap_or(prefix).to_string());
        out.push(RustImport {
            scope_mod: String::new(),
            fn_span: None,
            alias,
            target_path: prefix.to_string(),
            is_glob: false,
            is_pub,
            is_extern_crate: false,
            line,
        });
        return;
    }

    let full_path = if prefix.is_empty() {
        raw_path.to_string()
    } else if raw_path == "*" {
        format!("{prefix}::*")
    } else {
        format!("{prefix}::{raw_path}")
    };

    if full_path.ends_with("::*") {
        out.push(RustImport {
            scope_mod: String::new(),
            fn_span: None,
            alias: "*".to_string(),
            target_path: full_path.trim_end_matches("::*").to_string(),
            is_glob: true,
            is_pub,
            is_extern_crate: false,
            line,
        });
    } else {
        let alias = explicit_alias.unwrap_or_else(|| {
            full_path
                .rsplit("::")
                .next()
                .unwrap_or(&full_path)
                .to_string()
        });
        out.push(RustImport {
            scope_mod: String::new(),
            fn_span: None,
            alias,
            target_path: full_path,
            is_glob: false,
            is_pub,
            is_extern_crate: false,
            line,
        });
    }
}

fn resolve_relative_rust_path(cur_module: &str, raw_path: &str) -> String {
    let trimmed = raw_path.trim();
    if trimmed.starts_with("::") {
        return trimmed.to_string();
    }
    if trimmed.starts_with("crate::") || trimmed == "crate" {
        return trimmed.to_string();
    }
    if trimmed == "self" {
        return cur_module.to_string();
    }
    if let Some(rest) = trimmed.strip_prefix("self::") {
        return format!("{cur_module}::{rest}");
    }
    if trimmed == "super" {
        return cur_module
            .rsplit_once("::")
            .map(|(p, _)| p)
            .unwrap_or("crate")
            .to_string();
    }
    if let Some(rest) = trimmed.strip_prefix("super::") {
        let parent = cur_module
            .rsplit_once("::")
            .map(|(p, _)| p)
            .unwrap_or("crate");
        return resolve_relative_rust_path(parent, rest);
    }
    // Preserve explicit crate prefixes (e.g. `aa_review::foo`) so resolution targets that exact Cargo package!
    trimmed.to_string()
}

fn extract_use_or_extern_import(
    node: Node<'_>,
    module_path: &str,
    fn_span: Option<(usize, usize)>,
    source: &str,
    imports: &mut Vec<RustImport>,
) -> bool {
    match node.kind() {
        "use_declaration" => {
            let is_pub = fn_span.is_none() && has_pub_visibility(node, source);
            let line = node.start_position().row + 1;
            let txt = &source[node.start_byte()..node.end_byte()];
            if let Some(idx) = txt.find("use ") {
                let arg = &txt[idx + 4..];
                let mut parsed = Vec::new();
                expand_use_tree("", arg, is_pub, line, &mut parsed);
                for mut imp in parsed {
                    imp.scope_mod = module_path.to_string();
                    imp.fn_span = fn_span;
                    imp.target_path = resolve_relative_rust_path(module_path, &imp.target_path);
                    imports.push(imp);
                }
            }
            true
        }
        "extern_crate_declaration" => {
            let is_pub = fn_span.is_none() && has_pub_visibility(node, source);
            let line = node.start_position().row + 1;
            let crate_name = node
                .child_by_field_name("name")
                .map(|n| {
                    source[n.start_byte()..n.end_byte()]
                        .trim()
                        .trim_start_matches("r#")
                        .to_string()
                })
                .or_else(|| {
                    let txt = source[node.start_byte()..node.end_byte()].trim();
                    let after = txt.split_once("extern crate ")?.1.trim_start();
                    let raw_name = after
                        .split(|c: char| c.is_whitespace() || c == ';')
                        .next()?
                        .trim_start_matches("r#");
                    (!raw_name.is_empty()).then(|| raw_name.to_string())
                });
            if let Some(raw_crate) = crate_name {
                let alias = node
                    .child_by_field_name("alias")
                    .map(|n| {
                        source[n.start_byte()..n.end_byte()]
                            .trim()
                            .trim_start_matches("r#")
                            .to_string()
                    })
                    .or_else(|| {
                        let txt = source[node.start_byte()..node.end_byte()]
                            .trim()
                            .trim_end_matches(';')
                            .trim();
                        txt.split_once(" as ")
                            .map(|(_, rhs)| rhs.trim().trim_start_matches("r#").to_string())
                    })
                    .unwrap_or_else(|| raw_crate.clone());
                if alias != "_" {
                    // Prefix external crate names with `::` so they always resolve against Cargo
                    // extern prelude rather than being re-mapped by crate-root aliases.
                    let target_path = if raw_crate == "self" {
                        "crate".to_string()
                    } else {
                        format!("::{raw_crate}")
                    };
                    imports.push(RustImport {
                        scope_mod: module_path.to_string(),
                        fn_span,
                        alias,
                        target_path,
                        is_glob: false,
                        is_pub,
                        is_extern_crate: true,
                        line,
                    });
                }
            }
            true
        }
        _ => false,
    }
}

fn collect_fn_body_imports(
    node: Node<'_>,
    module_path: &str,
    fn_span: (usize, usize),
    source: &str,
    imports: &mut Vec<RustImport>,
) {
    match node.kind() {
        "mod_item" => return,
        "function_item" => {
            if let Some(body) = node.child_by_field_name("body") {
                collect_fn_body_imports(
                    body,
                    module_path,
                    (node.start_byte(), node.end_byte()),
                    source,
                    imports,
                );
            }
            return;
        }
        _ => {
            if extract_use_or_extern_import(node, module_path, Some(fn_span), source, imports) {
                return;
            }
        }
    }
    let mut c = node.walk();
    for child in node.named_children(&mut c) {
        collect_fn_body_imports(child, module_path, fn_span, source, imports);
    }
}

fn static_rust_item_kind(ts_kind: &str) -> RustItemKind {
    match ts_kind {
        "struct_item" => RustItemKind::Struct,
        "enum_item" => RustItemKind::Enum,
        "type_item" => RustItemKind::Type,
        "const_item" => RustItemKind::Const,
        "static_item" => RustItemKind::Static,
        _ => RustItemKind::Item,
    }
}

#[inline]
fn short_sig_hash_hex(sig: &str) -> String {
    blake3::hash(sig.as_bytes()).to_hex()[..16].to_string()
}

type ExtractedRustAst = (
    Vec<CompactRustDef>,
    Vec<RustImport>,
    Vec<RustTraitImpl>,
    Vec<RustCallSite>,
    Vec<ExportedSymbolSig>,
);

fn extract_rust_file_ast(
    rel_for_exports: Option<&str>,
    file_mod_path: &str,
    source: &str,
) -> ExtractedRustAst {
    #[cfg(test)]
    {
        let mut counts = tests::rust_parse_counts().lock().unwrap();
        *counts
            .entry(*blake3::hash(source.as_bytes()).as_bytes())
            .or_default() += 1;
    }
    let mut defs = Vec::new();
    let mut imports = Vec::new();
    let mut trait_impls: Vec<RustTraitImpl> = Vec::new();
    let mut calls: Vec<RustCallSite> = Vec::new();
    let mut exports: Vec<ExportedSymbolSig> = Vec::new();

    let Some(tree) = parse_tree(GrammarId::Rust, source) else {
        return (defs, imports, trait_impls, calls, exports);
    };

    #[allow(clippy::too_many_arguments)]
    fn walk_defs(
        node: Node<'_>,
        rel_for_exports: Option<&str>,
        file_mod_path: &str,
        module_path: &str,
        source: &str,
        owner_type: Option<&str>,
        defs: &mut Vec<CompactRustDef>,
        imports: &mut Vec<RustImport>,
        trait_impls: &mut Vec<RustTraitImpl>,
        exports: &mut Vec<ExportedSymbolSig>,
    ) {
        let kind = node.kind();
        let sub_mod_opt =
            (module_path != file_mod_path).then(|| module_path.to_string().into_boxed_str());
        match kind {
            "use_declaration" | "extern_crate_declaration" => {
                extract_use_or_extern_import(node, module_path, None, source, imports);
                return;
            }
            "function_item" | "function_signature_item" => {
                if let Some(name_node) = node.child_by_field_name("name") {
                    let name = source[name_node.start_byte()..name_node.end_byte()].trim();
                    let qualified = owner_type.map(|o| format!("{o}::{name}").into_boxed_str());
                    let is_pub = has_pub_visibility(node, source) || owner_type.is_some();
                    let line_no = node.start_position().row + 1;
                    if is_pub && let Some(rel) = rel_for_exports {
                        let sig = signature_header(node, source);
                        let sig_hash = short_sig_hash_hex(&sig);
                        let sym = qualified
                            .as_deref()
                            .map_or_else(|| name.to_string(), str::to_string);
                        exports.push(ExportedSymbolSig {
                            file: rel.to_string(),
                            symbol: sym,
                            kind: "fn".to_string(),
                            signature: sig,
                            sig_hash,
                            line: line_no,
                        });
                    }
                    defs.push(CompactRustDef {
                        sub_mod: sub_mod_opt,
                        name: name.to_string().into_boxed_str(),
                        qualified,
                        line: line_no as u32,
                        kind: RustItemKind::Fn,
                        is_pub,
                    });
                }
                if kind == "function_item"
                    && let Some(body) = node.child_by_field_name("body")
                {
                    collect_fn_body_imports(
                        body,
                        module_path,
                        (node.start_byte(), node.end_byte()),
                        source,
                        imports,
                    );
                }
                return;
            }
            "struct_item" | "enum_item" | "type_item" | "const_item" | "static_item" => {
                if let Some(name_node) = node.child_by_field_name("name") {
                    let name = source[name_node.start_byte()..name_node.end_byte()].trim();
                    let is_pub = has_pub_visibility(node, source);
                    let ik = static_rust_item_kind(kind);
                    let line_no = node.start_position().row + 1;
                    if is_pub && let Some(rel) = rel_for_exports {
                        let sig = signature_header(node, source);
                        let sig_hash = short_sig_hash_hex(&sig);
                        exports.push(ExportedSymbolSig {
                            file: rel.to_string(),
                            symbol: name.to_string(),
                            kind: ik.as_str().to_string(),
                            signature: sig,
                            sig_hash,
                            line: line_no,
                        });
                    }
                    defs.push(CompactRustDef {
                        sub_mod: sub_mod_opt,
                        name: name.to_string().into_boxed_str(),
                        qualified: None,
                        line: line_no as u32,
                        kind: ik,
                        is_pub,
                    });
                }
                return;
            }
            "trait_item" => {
                if let Some(name_node) = node.child_by_field_name("name") {
                    let name = source[name_node.start_byte()..name_node.end_byte()]
                        .trim()
                        .to_string();
                    let is_pub = has_pub_visibility(node, source);
                    let line_no = node.start_position().row + 1;
                    if is_pub && let Some(rel) = rel_for_exports {
                        let sig = signature_header(node, source);
                        let sig_hash = short_sig_hash_hex(&sig);
                        exports.push(ExportedSymbolSig {
                            file: rel.to_string(),
                            symbol: name.clone(),
                            kind: "trait".to_string(),
                            signature: sig,
                            sig_hash,
                            line: line_no,
                        });
                    }
                    defs.push(CompactRustDef {
                        sub_mod: sub_mod_opt,
                        name: name.clone().into_boxed_str(),
                        qualified: None,
                        line: line_no as u32,
                        kind: RustItemKind::Trait,
                        is_pub,
                    });
                    if let Some(body) = node.child_by_field_name("body") {
                        let mut c = body.walk();
                        for child in body.named_children(&mut c) {
                            walk_defs(
                                child,
                                rel_for_exports,
                                file_mod_path,
                                module_path,
                                source,
                                Some(&name),
                                defs,
                                imports,
                                trait_impls,
                                exports,
                            );
                        }
                    }
                }
                return;
            }
            "impl_item" => {
                let ty_raw = node
                    .child_by_field_name("type")
                    .map(|n| source[n.start_byte()..n.end_byte()].trim().to_string())
                    .unwrap_or_default();
                let ty_clean = ty_raw
                    .split('<')
                    .next()
                    .unwrap_or(&ty_raw)
                    .rsplit("::")
                    .next()
                    .unwrap_or(&ty_raw)
                    .trim()
                    .to_string();
                let trait_raw = node
                    .child_by_field_name("trait")
                    .map(|n| source[n.start_byte()..n.end_byte()].trim().to_string());
                let impl_line = node.start_position().row + 1;
                let mut methods = Vec::new();
                if let Some(body) = node.child_by_field_name("body") {
                    let mut c = body.walk();
                    for child in body.named_children(&mut c) {
                        if child.kind() == "function_item"
                            && let Some(mn) = child.child_by_field_name("name")
                        {
                            let mname = source[mn.start_byte()..mn.end_byte()].trim().to_string();
                            methods.push((mname, child.start_position().row + 1));
                        }
                        walk_defs(
                            child,
                            rel_for_exports,
                            file_mod_path,
                            module_path,
                            source,
                            (!ty_clean.is_empty()).then_some(ty_clean.as_str()),
                            defs,
                            imports,
                            trait_impls,
                            exports,
                        );
                    }
                }
                if let Some(tr) = trait_raw {
                    let tr_clean = tr.split('<').next().unwrap_or(&tr).trim().to_string();
                    trait_impls.push((
                        module_path.to_string(),
                        ty_clean,
                        tr_clean,
                        impl_line,
                        methods,
                    ));
                }
                return;
            }
            "mod_item" => {
                if let Some(name_node) = node.child_by_field_name("name") {
                    let mname = source[name_node.start_byte()..name_node.end_byte()].trim();
                    let sub_mod = format!("{module_path}::{mname}");
                    if let Some(body) = node.child_by_field_name("body") {
                        let mut c = body.walk();
                        for child in body.named_children(&mut c) {
                            walk_defs(
                                child,
                                rel_for_exports,
                                file_mod_path,
                                &sub_mod,
                                source,
                                None,
                                defs,
                                imports,
                                trait_impls,
                                exports,
                            );
                        }
                    }
                }
                return;
            }
            _ => {}
        }

        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            walk_defs(
                child,
                rel_for_exports,
                file_mod_path,
                module_path,
                source,
                owner_type,
                defs,
                imports,
                trait_impls,
                exports,
            );
        }
    }

    walk_defs(
        tree.root_node(),
        rel_for_exports,
        file_mod_path,
        file_mod_path,
        source,
        None,
        &mut defs,
        &mut imports,
        &mut trait_impls,
        &mut exports,
    );
    collect_rust_calls_from_root(tree.root_node(), file_mod_path, source, &mut calls);
    defs.shrink_to_fit();
    imports.shrink_to_fit();
    trait_impls.shrink_to_fit();
    calls.shrink_to_fit();

    (defs, imports, trait_impls, calls, exports)
}

fn collect_rust_calls_from_root(
    root: Node<'_>,
    file_root_mod: &str,
    source: &str,
    calls: &mut Vec<RustCallSite>,
) {
    fn walk(
        node: Node<'_>,
        source: &str,
        cur_mod: &str,
        owner: Option<&str>,
        cur_fn: Option<&str>,
        calls: &mut Vec<RustCallSite>,
    ) {
        match node.kind() {
            "mod_item" => {
                if let Some(name_node) = node.child_by_field_name("name") {
                    let mname = source[name_node.start_byte()..name_node.end_byte()].trim();
                    let sub_mod = format!("{cur_mod}::{mname}");
                    if let Some(body) = node.child_by_field_name("body") {
                        let mut c = body.walk();
                        for ch in body.named_children(&mut c) {
                            walk(ch, source, &sub_mod, None, None, calls);
                        }
                    }
                }
                return;
            }
            "impl_item" => {
                let ty = node.child_by_field_name("type").map(|n| {
                    let s = source[n.start_byte()..n.end_byte()].trim();
                    s.split('<')
                        .next()
                        .unwrap_or(s)
                        .rsplit("::")
                        .next()
                        .unwrap_or(s)
                        .trim()
                        .to_string()
                });
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    walk(ch, source, cur_mod, ty.as_deref(), cur_fn, calls);
                }
                return;
            }
            "function_item" => {
                let fname = node
                    .child_by_field_name("name")
                    .map(|n| source[n.start_byte()..n.end_byte()].trim().to_string())
                    .unwrap_or_else(|| "<fn>".to_string());
                let full = match owner {
                    Some(o) => format!("{o}::{fname}"),
                    None => fname,
                };
                if let Some(body) = node.child_by_field_name("body") {
                    walk(body, source, cur_mod, owner, Some(&full), calls);
                }
                return;
            }
            "call_expression" => {
                if let Some(func_node) = node.child_by_field_name("function") {
                    let line = node.start_position().row + 1;
                    let call_byte = node.start_byte();
                    let caller = cur_fn.unwrap_or("<module>").to_string();
                    if func_node.kind() == "field_expression" {
                        if let Some(field_n) = func_node.child_by_field_name("field") {
                            let mname = source[field_n.start_byte()..field_n.end_byte()]
                                .trim()
                                .to_string();
                            let on_self = func_node
                                .child_by_field_name("value")
                                .is_some_and(|v| &source[v.start_byte()..v.end_byte()] == "self");
                            calls.push(RustCallSite {
                                caller_fn: caller,
                                call_mod: cur_mod.to_string(),
                                call_byte,
                                line,
                                callee: mname,
                                is_method: true,
                                on_self,
                            });
                        }
                    } else {
                        let raw = source[func_node.start_byte()..func_node.end_byte()]
                            .trim()
                            .replace(' ', "");
                        // Strip turbofish `::<...>`
                        let clean = raw.split("::<").next().unwrap_or(&raw).to_string();
                        calls.push(RustCallSite {
                            caller_fn: caller,
                            call_mod: cur_mod.to_string(),
                            call_byte,
                            line,
                            callee: clean,
                            is_method: false,
                            on_self: false,
                        });
                    }
                }
            }
            _ => {}
        }

        let mut c = node.walk();
        for ch in node.named_children(&mut c) {
            walk(ch, source, cur_mod, owner, cur_fn, calls);
        }
    }

    walk(root, source, file_root_mod, None, None, calls);
}

/// Computes exported signature diffs between a previous and current snapshot for Rust or TS.
pub fn diff_exported_signatures(
    prev: &[ExportedSymbolSig],
    curr: &[ExportedSymbolSig],
) -> Vec<String> {
    let refs: Vec<&ExportedSymbolSig> = curr.iter().collect();
    diff_exported_signatures_refs(prev, &refs)
}

pub fn diff_exported_signatures_refs(
    prev: &[ExportedSymbolSig],
    curr: &[&ExportedSymbolSig],
) -> Vec<String> {
    let prev_map: HashMap<(&str, &str), &ExportedSymbolSig> = prev
        .iter()
        .map(|s| ((s.file.as_str(), s.symbol.as_str()), s))
        .collect();
    let curr_map: HashMap<(&str, &str), &ExportedSymbolSig> = curr
        .iter()
        .copied()
        .map(|s| ((s.file.as_str(), s.symbol.as_str()), s))
        .collect();

    let mut changes = Vec::new();
    for ((file, sym), cur) in &curr_map {
        if let Some(old) = prev_map.get(&(file, sym))
            && old.sig_hash != cur.sig_hash
        {
            changes.push(format!(
                "changed {file}:{sym} `{}` -> `{}`",
                old.signature, cur.signature
            ));
        }
    }
    for ((file, sym), old) in &prev_map {
        if !curr_map.contains_key(&(file, sym)) {
            changes.push(format!("removed {file}:{sym} `{}`", old.signature));
        }
    }
    changes.sort();
    changes
}

/// Builds the cross-file Rust semantic index for a worktree:
/// 1. Existing fresh `index.scip` (`EdgeSource::Scip`)
/// 2. Runnable `rust-analyzer scip` (`EdgeSource::RustAnalyzer`)
/// 3. Traceable Tree-sitter cross-file inference (`EdgeSource::SyntaxInferred`)
pub fn index_rust_worktree(root: &Path, worktree_id: &str) -> Result<SemanticIndexSnapshot> {
    index_rust_worktree_with_ra_bin(root, worktree_id, None)
}

const RUST_FILE_SEMANTIC_CACHE_CAP: usize = 131_072;
const MAX_RUST_FILE_CACHE_BYTES: usize = 128 * 1024 * 1024;
const MAX_INCREMENTAL_DIRTY_FILES: usize = 1_024;
const STRIP_CACHED_CALLS_FILE_THRESHOLD: usize = 2_000;

type TransientRustBody = (Vec<RustImport>, Vec<RustTraitImpl>, Vec<RustCallSite>);

#[inline]
fn hash_ident_u64(ident: &str) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    ident.hash(&mut h);
    h.finish()
}

const REF_BLOOM_MIN_BITS: usize = 512;
const REF_BLOOM_MAX_BITS: usize = 65_536;
const MAX_AFFECTED_DEF_HASHES: usize = 4_096;

#[derive(Clone)]
struct RefBloom {
    bits: Box<[u64]>,
}

impl RefBloom {
    fn bit_len_for(distinct: usize) -> usize {
        distinct
            .saturating_mul(16)
            .max(REF_BLOOM_MIN_BITS)
            .next_power_of_two()
            .min(REF_BLOOM_MAX_BITS)
    }

    fn from_hashes(mut hashes: Vec<u64>) -> Self {
        hashes.sort_unstable();
        hashes.dedup();
        let m = Self::bit_len_for(hashes.len());
        let mut bloom = Self {
            bits: vec![0u64; m / 64].into_boxed_slice(),
        };
        for h in hashes {
            bloom.insert_hash(h);
        }
        bloom
    }

    #[inline]
    fn positions(&self, h: u64) -> [usize; 4] {
        let mask = self.bits.len() * 64 - 1;
        let h2 = h.wrapping_mul(0x9E37_79B9_7F4A_7C15).rotate_left(17);
        [
            (h as usize) & mask,
            ((h >> 13) as usize) & mask,
            (h2 as usize) & mask,
            ((h2 >> 19) as usize) & mask,
        ]
    }

    #[inline]
    fn insert_hash(&mut self, h: u64) {
        for s in self.positions(h) {
            self.bits[s >> 6] |= 1u64 << (s & 63);
        }
    }

    #[inline]
    fn contains_hash(&self, h: u64) -> bool {
        self.positions(h)
            .into_iter()
            .all(|s| self.bits[s >> 6] & (1u64 << (s & 63)) != 0)
    }

    #[cfg(test)]
    fn bit_len(&self) -> usize {
        self.bits.len() * 64
    }

    fn approx_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + self.bits.len() * 8
    }
}

#[inline]
fn push_ident_hash(hashes: &mut Vec<u64>, ident: &str) {
    if !ident.is_empty() {
        hashes.push(hash_ident_u64(ident));
    }
}

fn compute_rust_file_fingerprints(
    defs: &[CompactRustDef],
    imports: &[RustImport],
    trait_impls: &[RustTraitImpl],
    calls: &[RustCallSite],
) -> (u64, u64, u64, RefBloom) {
    let mut def_h = std::collections::hash_map::DefaultHasher::new();
    for d in defs {
        d.sub_mod.hash(&mut def_h);
        d.name.hash(&mut def_h);
        d.qualified.hash(&mut def_h);
        d.kind.hash(&mut def_h);
        d.line.hash(&mut def_h);
        d.is_pub.hash(&mut def_h);
    }

    let mut reexp_h = std::collections::hash_map::DefaultHasher::new();
    let mut priv_h = std::collections::hash_map::DefaultHasher::new();
    let mut ref_hashes: Vec<u64> = Vec::new();

    for imp in imports {
        let tail = symbol_tail_name(&imp.target_path);
        push_ident_hash(&mut ref_hashes, tail);
        if imp.fn_span.is_none() {
            if imp.is_pub || imp.is_extern_crate {
                imp.scope_mod.hash(&mut reexp_h);
                imp.alias.hash(&mut reexp_h);
                imp.target_path.hash(&mut reexp_h);
                imp.is_glob.hash(&mut reexp_h);
                imp.is_extern_crate.hash(&mut reexp_h);
            } else {
                imp.scope_mod.hash(&mut priv_h);
                imp.alias.hash(&mut priv_h);
                imp.target_path.hash(&mut priv_h);
                imp.is_glob.hash(&mut priv_h);
            }
        }
    }

    for (_, _, tr_raw, _, methods) in trait_impls {
        let short = symbol_tail_name(tr_raw);
        push_ident_hash(&mut ref_hashes, short);
        for (mname, _) in methods {
            push_ident_hash(&mut ref_hashes, mname);
        }
    }

    for c in calls {
        let short = symbol_tail_name(&c.callee);
        push_ident_hash(&mut ref_hashes, short);
    }

    (
        def_h.finish(),
        reexp_h.finish(),
        priv_h.finish(),
        RefBloom::from_hashes(ref_hashes),
    )
}

struct CachedRustFileExtracted {
    blake3_hash: [u8; 32],
    pkg_dir: Box<str>,
    unit_id: Box<str>,
    mod_path: Box<str>,
    defs: Box<[PackedRustDef]>,
    sym_arena: Box<str>,
    imports: Vec<RustImport>,
    trait_impls: Vec<RustTraitImpl>,
    calls: Vec<RustCallSite>,
    calls_stripped: bool,
    defs_fingerprint: u64,
    reexport_fingerprint: u64,
    priv_mod_import_fingerprint: u64,
    ref_bloom: RefBloom,
    approx_bytes: usize,
    access_tick: std::sync::atomic::AtomicU64,
}

impl CachedRustFileExtracted {
    #[inline]
    fn def_name(&self, d: &PackedRustDef) -> &str {
        let s = d.name_off as usize;
        &self.sym_arena[s..s + d.name_len as usize]
    }

    #[inline]
    fn def_qualified_opt(&self, d: &PackedRustDef) -> Option<&str> {
        (d.qual_len > 0).then(|| {
            let s = d.qual_off as usize;
            &self.sym_arena[s..s + d.qual_len as usize]
        })
    }

    #[inline]
    fn def_qualified_str(&self, d: &PackedRustDef) -> &str {
        self.def_qualified_opt(d)
            .unwrap_or_else(|| self.def_name(d))
    }

    #[inline]
    fn def_mod_path_str(&self, d: &PackedRustDef) -> &str {
        if d.sub_mod_len > 0 {
            let s = d.sub_mod_off as usize;
            &self.sym_arena[s..s + d.sub_mod_len as usize]
        } else {
            &self.mod_path
        }
    }

    fn compute_def_sym_shapes(&self) -> Box<[(u64, u64)]> {
        let mut out: Vec<(u64, u64)> = Vec::with_capacity(self.defs.len());
        for d in &self.defs {
            let name = self.def_name(d);
            let name_h = hash_ident_u64(name);
            let mut sh = std::collections::hash_map::DefaultHasher::new();
            self.def_mod_path_str(d).hash(&mut sh);
            name.hash(&mut sh);
            self.def_qualified_opt(d).hash(&mut sh);
            d.kind.hash(&mut sh);
            d.is_pub.hash(&mut sh);
            out.push((name_h, sh.finish()));
        }
        out.sort_unstable();
        out.dedup();
        out.into_boxed_slice()
    }
}

type RustRootFileMap = HashMap<String, Arc<CachedRustFileExtracted>>;
type RustFileSemanticCacheMap = HashMap<PathBuf, RustRootFileMap>;

fn rust_file_semantic_cache() -> &'static RwLock<RustFileSemanticCacheMap> {
    static CACHE: OnceLock<RwLock<RustFileSemanticCacheMap>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

fn next_rust_sem_tick() -> u64 {
    static TICK: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    TICK.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

fn hash_unit_mod(unit_id: &str, mod_path: &str) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    unit_id.hash(&mut h);
    0xffu8.hash(&mut h);
    mod_path.hash(&mut h);
    h.finish()
}

struct PrevRustFileLinkMeta {
    blake3_hash: [u8; 32],
    unit_mod_fp: u64,
    defs_fingerprint: u64,
    reexport_fingerprint: u64,
    priv_mod_import_fingerprint: u64,
    ref_bloom: RefBloom,
    def_sym_shapes: Box<[(u64, u64)]>,
    outgoing_to_files: Box<[Box<str>]>,
}

struct RustWorkspacePrevState {
    root: PathBuf,
    worktree_id: String,
    config_hash: String,
    tree_stamp: String,
    preparation_key: String,
    ra_key: Option<String>,
    ra_retry_after: Option<Instant>,
    files: HashMap<String, PrevRustFileLinkMeta>,
}

fn rust_syntax_delta_ready(
    state: &RustWorkspacePrevState,
    ra_key: &Option<String>,
    now: Instant,
) -> bool {
    state.ra_key == *ra_key && state.ra_retry_after.is_none_or(|deadline| now < deadline)
}

type RustWorkspaceTracker = Mutex<Vec<RustWorkspacePrevState>>;

fn rust_workspace_tracker() -> &'static RustWorkspaceTracker {
    static TRACKER: OnceLock<RustWorkspaceTracker> = OnceLock::new();
    TRACKER.get_or_init(RustWorkspaceTracker::default)
}

fn add_all_def_shapes_to_hashes(hashes: &mut Vec<u64>, shapes: &[(u64, u64)]) {
    for &(name_h, _) in shapes {
        hashes.push(name_h);
    }
}

fn add_symmetric_diff_def_shapes_to_hashes(
    hashes: &mut Vec<u64>,
    old_shapes: &[(u64, u64)],
    new_shapes: &[(u64, u64)],
) {
    let mut i = 0usize;
    let mut j = 0usize;
    while i < old_shapes.len() && j < new_shapes.len() {
        match old_shapes[i].cmp(&new_shapes[j]) {
            std::cmp::Ordering::Equal => {
                i += 1;
                j += 1;
            }
            std::cmp::Ordering::Less => {
                hashes.push(old_shapes[i].0);
                i += 1;
            }
            std::cmp::Ordering::Greater => {
                hashes.push(new_shapes[j].0);
                j += 1;
            }
        }
    }
    while i < old_shapes.len() {
        hashes.push(old_shapes[i].0);
        i += 1;
    }
    while j < new_shapes.len() {
        hashes.push(new_shapes[j].0);
        j += 1;
    }
}

fn build_prev_file_link_meta(
    ext: &CachedRustFileExtracted,
    edges: &[SemanticEdge],
) -> PrevRustFileLinkMeta {
    let mut targets: Vec<Box<str>> = edges
        .iter()
        .map(|e| e.to_file.clone().into_boxed_str())
        .collect();
    targets.sort_unstable();
    targets.dedup();
    PrevRustFileLinkMeta {
        blake3_hash: ext.blake3_hash,
        unit_mod_fp: hash_unit_mod(&ext.unit_id, &ext.mod_path),
        defs_fingerprint: ext.defs_fingerprint,
        reexport_fingerprint: ext.reexport_fingerprint,
        priv_mod_import_fingerprint: ext.priv_mod_import_fingerprint,
        ref_bloom: ext.ref_bloom.clone(),
        def_sym_shapes: ext.compute_def_sym_shapes(),
        outgoing_to_files: targets.into_boxed_slice(),
    }
}

fn parse_rust_body_and_exports(
    canon_root: &Path,
    rel: &str,
    file_mod_path: &str,
) -> (TransientRustBody, Vec<ExportedSymbolSig>) {
    let abs = canon_root.join(rel);
    let Some(text) = load_cached_search_text(&abs).or_else(|| {
        fs::read(&abs)
            .ok()
            .map(|b| Arc::from(DecodedFile::decode_text(&b)))
    }) else {
        return ((Vec::new(), Vec::new(), Vec::new()), Vec::new());
    };
    let (_, imports, traits, calls, exports) =
        extract_rust_file_ast(Some(rel), file_mod_path, &text);
    (
        (
            imports
                .into_iter()
                .filter(|i| i.fn_span.is_some())
                .collect(),
            traits,
            calls,
        ),
        exports,
    )
}

type ExtractedAllRustOut = (
    Vec<(String, Arc<CachedRustFileExtracted>)>,
    Vec<Option<Vec<ExportedSymbolSig>>>,
    Option<Vec<Option<TransientRustBody>>>,
);

fn extract_all_rust_files_cached(
    canon_root: &Path,
    rs_entries: &[&crate::search::WalkedFileEntry],
    prepared: &PreparedRustWorkspace,
    hashes: &HashMap<String, [u8; 32]>,
    collect_exports: bool,
    keep_transient_bodies: bool,
    dirty_candidates: Option<&HashSet<String>>,
) -> ExtractedAllRustOut {
    let strip_bodies = rs_entries.len() > STRIP_CACHED_CALLS_FILE_THRESHOLD;
    type ExtractedQuad = (
        String,
        Arc<CachedRustFileExtracted>,
        bool,
        Option<Vec<ExportedSymbolSig>>,
        Option<TransientRustBody>,
    );
    let extracted_raw: Vec<ExtractedQuad> = rs_entries
        .par_iter()
        .filter_map(|e| {
            let file_hash = *hashes.get(&e.rel_path)?;
            let keep_transient_bodies = keep_transient_bodies
                && dirty_candidates.is_none_or(|files| files.contains(&e.rel_path));
            let want_exports = collect_exports || keep_transient_bodies;
            let classified_owned;
            let (pkg_dir, unit_id, mod_path) = match prepared.units.get(&e.rel_path) {
                Some(hit) => hit,
                None => {
                    classified_owned = classify_rust_file_unit(&e.rel_path, &prepared.packages);
                    &classified_owned
                }
            };
            {
                let guard = rust_file_semantic_cache().read();
                if let Some(root_map) = guard.get(canon_root)
                    && let Some(hit) = root_map.get(e.rel_path.as_str())
                    && hit.blake3_hash == file_hash
                    && hit.calls_stripped == strip_bodies
                    && hit.pkg_dir.as_ref() == pkg_dir.as_str()
                    && hit.unit_id.as_ref() == unit_id.as_str()
                    && hit.mod_path.as_ref() == mod_path.as_str()
                {
                    hit.access_tick
                        .store(next_rust_sem_tick(), std::sync::atomic::Ordering::Relaxed);
                    let hit = Arc::clone(hit);
                    drop(guard);
                    let need_body = hit.calls_stripped && keep_transient_bodies;
                    let (exps, body) =
                        if want_exports && (need_body || hit.defs.iter().any(|d| d.is_pub)) {
                            let (body, exports) =
                                parse_rust_body_and_exports(canon_root, &e.rel_path, mod_path);
                            (Some(exports), need_body.then_some(body))
                        } else {
                            (want_exports.then(Vec::new), None)
                        };
                    return Some((e.rel_path.clone(), hit, false, exps, body));
                }
            }

            let text = load_cached_search_text(&e.abs_path).or_else(|| {
                fs::read(&e.abs_path)
                    .ok()
                    .map(|b| Arc::from(DecodedFile::decode_text(&b)))
            })?;
            let (defs, imports, trait_impls, calls, exps) =
                extract_rust_file_ast(want_exports.then_some(e.rel_path.as_str()), mod_path, &text);
            let (defs_fp, reexp_fp, priv_fp, ref_bloom) =
                compute_rust_file_fingerprints(&defs, &imports, &trait_impls, &calls);
            let (packed_defs, sym_arena) = pack_file_defs(defs);

            let (cached_imports, cached_traits, cached_calls, transient_body) = if strip_bodies {
                let mut mod_imps = Vec::new();
                let mut fn_imps = Vec::new();
                for imp in imports {
                    if imp.fn_span.is_none() {
                        mod_imps.push(imp);
                    } else if keep_transient_bodies {
                        fn_imps.push(imp);
                    }
                }
                let tbody = if keep_transient_bodies {
                    Some((fn_imps, trait_impls, calls))
                } else {
                    None
                };
                (mod_imps, Vec::new(), Vec::new(), tbody)
            } else {
                (imports, trait_impls, calls, None)
            };

            let approx_bytes = std::mem::size_of::<CachedRustFileExtracted>()
                + 64
                + pkg_dir.len()
                + unit_id.len()
                + mod_path.len()
                + packed_defs.len() * std::mem::size_of::<PackedRustDef>()
                + sym_arena.len()
                + cached_imports.len() * (std::mem::size_of::<RustImport>() + 64)
                + cached_traits.len() * 160
                + cached_calls.len() * (std::mem::size_of::<RustCallSite>() + 96)
                + ref_bloom.approx_bytes();
            let fresh = Arc::new(CachedRustFileExtracted {
                blake3_hash: file_hash,
                pkg_dir: pkg_dir.clone().into_boxed_str(),
                unit_id: unit_id.clone().into_boxed_str(),
                mod_path: mod_path.clone().into_boxed_str(),
                defs: packed_defs,
                sym_arena,
                imports: cached_imports,
                trait_impls: cached_traits,
                calls: cached_calls,
                calls_stripped: strip_bodies,
                defs_fingerprint: defs_fp,
                reexport_fingerprint: reexp_fp,
                priv_mod_import_fingerprint: priv_fp,
                ref_bloom,
                approx_bytes,
                access_tick: std::sync::atomic::AtomicU64::new(next_rust_sem_tick()),
            });
            Some((
                e.rel_path.clone(),
                fresh,
                true,
                want_exports.then_some(exps),
                transient_body,
            ))
        })
        .collect();

    if extracted_raw.iter().any(|(_, _, is_new, _, _)| *is_new) {
        let mut guard = rust_file_semantic_cache().write();
        {
            let root_map = guard.entry(canon_root.to_path_buf()).or_default();
            for (rel, arc, is_new, _, _) in &extracted_raw {
                if *is_new {
                    root_map.insert(rel.clone(), Arc::clone(arc));
                }
            }
        }
        let total_len: usize = guard.values().map(HashMap::len).sum();
        let total_bytes: usize = guard
            .values()
            .flat_map(|m| m.values())
            .map(|v| v.approx_bytes)
            .sum();
        if total_len > RUST_FILE_SEMANTIC_CACHE_CAP || total_bytes > MAX_RUST_FILE_CACHE_BYTES {
            let mut ticks: Vec<(PathBuf, String, u64, usize)> = guard
                .iter()
                .flat_map(|(rk, m)| {
                    m.iter().map(move |(fk, v)| {
                        (
                            rk.clone(),
                            fk.clone(),
                            v.access_tick.load(std::sync::atomic::Ordering::Relaxed),
                            v.approx_bytes,
                        )
                    })
                })
                .collect();
            ticks.sort_unstable_by_key(|(_, _, t, _)| *t);
            let target_len = RUST_FILE_SEMANTIC_CACHE_CAP * 4 / 5;
            let target_bytes = MAX_RUST_FILE_CACHE_BYTES * 4 / 5;
            let mut cur_len = total_len;
            let mut cur_bytes = total_bytes;
            for (rk, fk, _, b) in ticks {
                if cur_len <= target_len && cur_bytes <= target_bytes {
                    break;
                }
                if let Some(rm) = guard.get_mut(&rk)
                    && rm.remove(&fk).is_some()
                {
                    cur_len = cur_len.saturating_sub(1);
                    cur_bytes = cur_bytes.saturating_sub(b);
                }
            }
            guard.retain(|_, rm| !rm.is_empty());
        }
    }

    let mut files_out = Vec::with_capacity(extracted_raw.len());
    let mut exports_out = Vec::new();
    let mut transients_out = keep_transient_bodies.then(|| Vec::with_capacity(extracted_raw.len()));
    for (rel, arc, _, exps, tbody) in extracted_raw {
        files_out.push((rel, arc));
        exports_out.push(exps);
        if let Some(ref mut tv) = transients_out {
            tv.push(tbody);
        }
    }
    (files_out, exports_out, transients_out)
}

fn hydrate_dirty_rust_files(
    root: &Path,
    files: &[(String, Arc<CachedRustFileExtracted>)],
    exports: &mut [Option<Vec<ExportedSymbolSig>>],
    bodies: &mut [Option<TransientRustBody>],
    indices: &[usize],
) {
    for &fi in indices {
        if exports[fi].is_none() {
            let (rel, ext) = &files[fi];
            let (body, file_exports) = parse_rust_body_and_exports(root, rel, &ext.mod_path);
            exports[fi] = Some(file_exports);
            if ext.calls_stripped {
                bodies[fi] = Some(body);
            }
        }
    }
}

fn resolve_rust_files_subset(
    canon_root: &Path,
    extracted_files: &[(String, Arc<CachedRustFileExtracted>)],
    transient_bodies: Option<&[Option<TransientRustBody>]>,
    subset_indices: Option<&[usize]>,
    cargo_pkgs: &[RustCargoPkg],
    exact_covered_from_files: &HashSet<String>,
) -> Vec<(usize, Vec<SemanticEdge>)> {
    let pkg_by_dir: HashMap<&str, &RustCargoPkg> =
        cargo_pkgs.iter().map(|p| (p.pkg_dir.as_str(), p)).collect();
    let mut crate_ident_to_lib_units: HashMap<String, Vec<String>> = HashMap::new();
    for pkg in cargo_pkgs {
        if pkg.has_src_lib {
            crate_ident_to_lib_units
                .entry(pkg.crate_ident.clone())
                .or_default()
                .push(format!("{}#lib", pkg.pkg_dir));
        }
    }

    // Index `pub use` re-exports, private parent-module `use` bindings (visible to child submodules
    // via `use super::*;`), `pub use <mod>::*;` glob re-exports, and `extern crate` aliases.
    let mut unit_reexports: HashMap<(&str, String), String> = HashMap::new();
    let mut unit_private_mod_imports: HashMap<(&str, String), String> = HashMap::new();
    let mut unit_glob_reexports: HashMap<(&str, &str), Vec<String>> = HashMap::new();
    let mut unit_root_extern_crates: HashMap<(&str, &str), &str> = HashMap::new();

    for (_, ext) in extracted_files {
        let unit_id: &str = &ext.unit_id;
        for imp in &ext.imports {
            if imp.fn_span.is_some() && imp.is_extern_crate && imp.scope_mod == "crate" {
                continue;
            }
            if imp.fn_span.is_none() && imp.is_extern_crate && imp.scope_mod == "crate" {
                unit_root_extern_crates.insert(
                    (unit_id, imp.alias.as_str()),
                    imp.target_path.trim_start_matches("::"),
                );
            }
        }
    }

    let normalize_import_target_in_pkg =
        |pkg_dir: &str, unit_id: &str, scope_mod: &str, target_path: &str| -> String {
            if target_path.starts_with("crate::")
                || target_path == "crate"
                || target_path.starts_with("::")
            {
                return target_path.to_string();
            }
            let head = target_path.split("::").next().unwrap_or(target_path);
            if matches!(head, "std" | "core" | "alloc" | "proc_macro")
                || unit_root_extern_crates.contains_key(&(unit_id, head))
            {
                return target_path.to_string();
            }
            let is_ext = if let Some(pkg) = pkg_by_dir.get(pkg_dir) {
                pkg.normal_deps.contains_key(head)
                    || pkg.dev_deps.contains_key(head)
                    || (head == pkg.crate_ident && pkg.has_src_lib)
                    || (!pkg.has_any_dep_table && crate_ident_to_lib_units.contains_key(head))
            } else {
                crate_ident_to_lib_units.contains_key(head)
            };
            if is_ext {
                target_path.to_string()
            } else {
                format!("{scope_mod}::{target_path}")
            }
        };

    for (_, ext) in extracted_files {
        let unit_id: &str = &ext.unit_id;
        let pkg_dir: &str = &ext.pkg_dir;
        for imp in &ext.imports {
            if imp.fn_span.is_some() {
                continue;
            }
            let norm_target =
                normalize_import_target_in_pkg(pkg_dir, unit_id, &imp.scope_mod, &imp.target_path);
            if imp.is_glob {
                if imp.is_pub {
                    unit_glob_reexports
                        .entry((unit_id, imp.scope_mod.as_str()))
                        .or_default()
                        .push(norm_target);
                }
                continue;
            }
            let key = (unit_id, format!("{}::{}", imp.scope_mod, imp.alias));
            if imp.is_pub || imp.is_extern_crate {
                unit_reexports.insert(key, norm_target);
            } else {
                unit_private_mod_imports.insert(key, norm_target);
            }
        }
    }

    // Pre-load on-demand bodies ONLY when resolving a small incremental dirty subset whose
    // calls were stripped from `rust_file_semantic_cache()` (`<= 1,024` files -> a few ms).
    let subset_parsed_bodies: HashMap<usize, TransientRustBody> = if let Some(idxs) = subset_indices
    {
        idxs.par_iter()
            .filter_map(|&fi| {
                let (ref rel, ref ext) = extracted_files[fi];
                if !ext.calls_stripped
                    || transient_bodies
                        .and_then(|tb| tb.get(fi))
                        .is_some_and(Option::is_some)
                {
                    return None;
                }
                let abs = canon_root.join(rel);
                let text = load_cached_search_text(&abs).or_else(|| {
                    fs::read(&abs)
                        .ok()
                        .map(|b| Arc::from(DecodedFile::decode_text(&b)))
                })?;
                let (_, all_imps, trs, cls, _) = extract_rust_file_ast(None, &ext.mod_path, &text);
                let fn_imps: Vec<RustImport> = all_imps
                    .into_iter()
                    .filter(|i| i.fn_span.is_some())
                    .collect();
                Some((fi, (fn_imps, trs, cls)))
            })
            .collect()
    } else {
        HashMap::new()
    };

    // When resolving a small incremental dirty subset (`<= 1,024` files), filter definitions to ONLY
    // trailing symbol names referenced by those dirty files (plus module re-export targets) —
    // shrinking lookup map construction from 2,000,000 symbols to ~50 symbols!
    let needed_tails_opt: Option<HashSet<String>> = subset_indices
        .filter(|idxs| idxs.len() <= MAX_INCREMENTAL_DIRTY_FILES)
        .map(|idxs| {
            let mut tails: HashSet<String> = HashSet::new();
            for &fi in idxs {
                let ext = &extracted_files[fi].1;
                for imp in &ext.imports {
                    let t = symbol_tail_name(&imp.target_path);
                    if !t.is_empty() {
                        tails.insert(t.to_string());
                    }
                }
                let body_opt = transient_bodies
                    .and_then(|tb| tb.get(fi))
                    .and_then(Option::as_ref)
                    .or_else(|| subset_parsed_bodies.get(&fi));
                let (fn_imps, tr_slice, call_slice): (
                    &[RustImport],
                    &[RustTraitImpl],
                    &[RustCallSite],
                ) = if let Some((fi_v, tr_v, cl_v)) = body_opt {
                    (fi_v.as_slice(), tr_v.as_slice(), cl_v.as_slice())
                } else {
                    (&[], ext.trait_impls.as_slice(), ext.calls.as_slice())
                };
                for imp in fn_imps {
                    let t = symbol_tail_name(&imp.target_path);
                    if !t.is_empty() {
                        tails.insert(t.to_string());
                    }
                }
                for (_, _, tr_raw, _, methods) in tr_slice {
                    let t = symbol_tail_name(tr_raw);
                    if !t.is_empty() {
                        tails.insert(t.to_string());
                    }
                    for (mname, _) in methods {
                        tails.insert(mname.clone());
                    }
                }
                for c in call_slice {
                    let t = symbol_tail_name(&c.callee);
                    if !t.is_empty() {
                        tails.insert(t.to_string());
                    }
                }
            }
            for target in unit_reexports.values() {
                let t = symbol_tail_name(target);
                if !t.is_empty() {
                    tails.insert(t.to_string());
                }
            }
            for target in unit_private_mod_imports.values() {
                let t = symbol_tail_name(target);
                if !t.is_empty() {
                    tails.insert(t.to_string());
                }
            }
            tails
        });

    #[inline]
    fn unit_mod_item_hash(unit: &str, mod_p: &str, item: &str) -> u64 {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        unit.hash(&mut h);
        0xffu8.hash(&mut h);
        mod_p.hash(&mut h);
        0xffu8.hash(&mut h);
        item.hash(&mut h);
        h.finish()
    }

    let mut by_unit_mod_item: HashMap<u64, Vec<DefRef>> = HashMap::new();
    let mut by_qualified: HashMap<&str, Vec<DefRef>> = HashMap::new();
    let mut by_name: HashMap<&str, Vec<DefRef>> = HashMap::new();

    if let Some(ref needed_tails) = needed_tails_opt {
        let matching_defs: Vec<DefRef> = extracted_files
            .par_iter()
            .enumerate()
            .flat_map_iter(|(fi, (_, ext))| {
                ext.defs.iter().enumerate().filter_map(move |(di, d)| {
                    if needed_tails.contains(ext.def_name(d)) || d.kind == RustItemKind::Trait {
                        Some(DefRef {
                            file_idx: fi as u32,
                            def_idx: di as u32,
                        })
                    } else {
                        None
                    }
                })
            })
            .collect();
        for dr in matching_defs {
            let ext = &extracted_files[dr.file_idx as usize].1;
            let d = &ext.defs[dr.def_idx as usize];
            let unit_s: &str = &ext.unit_id;
            let mpath = ext.def_mod_path_str(d);
            let d_name = ext.def_name(d);
            by_unit_mod_item
                .entry(unit_mod_item_hash(unit_s, mpath, d_name))
                .or_default()
                .push(dr);
            if let Some(q) = ext.def_qualified_opt(d) {
                by_unit_mod_item
                    .entry(unit_mod_item_hash(unit_s, mpath, q))
                    .or_default()
                    .push(dr);
                by_qualified.entry(q).or_default().push(dr);
            }
            by_name.entry(d_name).or_default().push(dr);
        }
    } else {
        for (fi, (_, ext)) in extracted_files.iter().enumerate() {
            let unit_s: &str = &ext.unit_id;
            for (di, d) in ext.defs.iter().enumerate() {
                let dr = DefRef {
                    file_idx: fi as u32,
                    def_idx: di as u32,
                };
                let mpath = ext.def_mod_path_str(d);
                let d_name = ext.def_name(d);
                by_unit_mod_item
                    .entry(unit_mod_item_hash(unit_s, mpath, d_name))
                    .or_default()
                    .push(dr);
                if let Some(q) = ext.def_qualified_opt(d) {
                    by_unit_mod_item
                        .entry(unit_mod_item_hash(unit_s, mpath, q))
                        .or_default()
                        .push(dr);
                    by_qualified.entry(q).or_default().push(dr);
                }
                by_name.entry(d_name).or_default().push(dr);
            }
        }
    }

    fn lookup_pkg_dep<'a>(pkg: &'a RustCargoPkg, head: &str) -> Option<&'a CargoDepTarget> {
        pkg.normal_deps.get(head).or_else(|| pkg.dev_deps.get(head))
    }

    let lookup_exact_triple = |cur_unit: &str, mod_p: &str, item: &str| -> Option<DefRef> {
        let candidates = by_unit_mod_item.get(&unit_mod_item_hash(cur_unit, mod_p, item))?;
        let mut first_match: Option<DefRef> = None;
        for &dr in candidates {
            let ext = &extracted_files[dr.file_idx as usize].1;
            let d = &ext.defs[dr.def_idx as usize];
            if ext.unit_id.as_ref() == cur_unit
                && ext.def_mod_path_str(d) == mod_p
                && (ext.def_name(d) == item || ext.def_qualified_opt(d) == Some(item))
            {
                match first_match {
                    None => first_match = Some(dr),
                    Some(prev) if prev.file_idx == dr.file_idx => {}
                    Some(_) => return None,
                }
            }
        }
        first_match
    };

    let lookup_unit_full_path = |cur_unit: &str, cur_path: &str| -> Option<DefRef> {
        let (mod_p, tail1) = cur_path.rsplit_once("::")?;
        let h1 = unit_mod_item_hash(cur_unit, mod_p, tail1);
        if by_unit_mod_item.contains_key(&h1) {
            let mut matched: Vec<DefRef> = Vec::new();
            if let Some(cands) = by_unit_mod_item.get(&h1) {
                for &dr in cands {
                    let ext = &extracted_files[dr.file_idx as usize].1;
                    let d = &ext.defs[dr.def_idx as usize];
                    if ext.unit_id.as_ref() == cur_unit
                        && ext.def_mod_path_str(d) == mod_p
                        && (ext.def_name(d) == tail1 || ext.def_qualified_opt(d) == Some(tail1))
                    {
                        matched.push(dr);
                    }
                }
            }
            if !matched.is_empty() {
                let f0 = matched[0].file_idx;
                return matched
                    .iter()
                    .all(|id| id.file_idx == f0)
                    .then_some(matched[0]);
            }
        }
        if let Some((mod_p2, _)) = mod_p.rsplit_once("::") {
            let tail2 = &cur_path[mod_p2.len() + 2..];
            return lookup_exact_triple(cur_unit, mod_p2, tail2);
        }
        None
    };

    let is_extern_crate_head = |caller_pkg_dir: &str, caller_unit: &str, head: &str| -> bool {
        let clean_head = head.trim_start_matches("::");
        if unit_root_extern_crates.contains_key(&(caller_unit, clean_head)) {
            return true;
        }
        if let Some(pkg) = pkg_by_dir.get(caller_pkg_dir) {
            lookup_pkg_dep(pkg, clean_head).is_some()
                || (clean_head == pkg.crate_ident && pkg.has_src_lib)
                || (!pkg.has_any_dep_table && crate_ident_to_lib_units.contains_key(clean_head))
        } else {
            crate_ident_to_lib_units.contains_key(clean_head)
        }
    };

    let resolve_target_in_unit = |start_pkg_dir: &str,
                                  start_unit: &str,
                                  raw: &str|
     -> Option<DefRef> {
        let mut cur_pkg_dir = start_pkg_dir.to_string();
        let mut cur_unit = start_unit.to_string();
        let mut cur = raw.trim().to_string();
        for _ in 0..6 {
            let forced_extern = cur.starts_with("::");
            if forced_extern {
                cur = cur.trim_start_matches("::").to_string();
            }
            if !cur.starts_with("crate::")
                && cur != "crate"
                && let Some((head, tail)) = cur.split_once("::")
            {
                let root_mapped = if forced_extern {
                    None
                } else {
                    unit_root_extern_crates
                        .get(&(cur_unit.as_str(), head))
                        .copied()
                };
                if root_mapped == Some("crate") {
                    cur = format!("crate::{tail}");
                } else {
                    let effective_head = root_mapped.unwrap_or(head);
                    if let Some(pkg) = pkg_by_dir.get(cur_pkg_dir.as_str()) {
                        if let Some(dep_target) = lookup_pkg_dep(pkg, effective_head) {
                            match dep_target {
                                CargoDepTarget::WorkspaceLib { pkg_dir, lib_unit } => {
                                    cur_pkg_dir = pkg_dir.clone();
                                    cur_unit = lib_unit.clone();
                                    cur = format!("crate::{tail}");
                                }
                                CargoDepTarget::ExternalOrAmbiguous => return None,
                            }
                        } else if effective_head == pkg.crate_ident && pkg.has_src_lib {
                            cur_unit = format!("{}#lib", pkg.pkg_dir);
                            cur = format!("crate::{tail}");
                        } else if !pkg.has_any_dep_table
                            && let Some(lib_units) = crate_ident_to_lib_units.get(effective_head)
                        {
                            if lib_units.len() == 1 {
                                cur_unit = lib_units[0].clone();
                                cur_pkg_dir =
                                    cur_unit.strip_suffix("#lib").unwrap_or("").to_string();
                                cur = format!("crate::{tail}");
                            } else {
                                return None;
                            }
                        }
                    } else if let Some(lib_units) = crate_ident_to_lib_units.get(effective_head) {
                        if lib_units.len() == 1 {
                            cur_unit = lib_units[0].clone();
                            cur_pkg_dir = cur_unit.strip_suffix("#lib").unwrap_or("").to_string();
                            cur = format!("crate::{tail}");
                        } else {
                            return None;
                        }
                    }
                }
            }
            match lookup_unit_full_path(&cur_unit, &cur) {
                Some(resolved) => return Some(resolved),
                None => {
                    // Distinguish "ambiguous multiple files matched" (must stop & return None!)
                    // from "not defined directly here" (should continue checking re-exports!).
                    if let Some((mp, t1)) = cur.rsplit_once("::") {
                        let h1 = unit_mod_item_hash(&cur_unit, mp, t1);
                        if let Some(cands) = by_unit_mod_item.get(&h1) {
                            let matching_files: HashSet<u32> = cands
                                .iter()
                                .filter(|&&dr| {
                                    let ext = &extracted_files[dr.file_idx as usize].1;
                                    let d = &ext.defs[dr.def_idx as usize];
                                    ext.unit_id.as_ref() == cur_unit
                                        && ext.def_mod_path_str(d) == mp
                                        && (ext.def_name(d) == t1
                                            || ext.def_qualified_opt(d) == Some(t1))
                                })
                                .map(|dr| dr.file_idx)
                                .collect();
                            if matching_files.len() > 1 {
                                return None;
                            }
                        }
                    }
                }
            }
            if let Some(next) = unit_reexports.get(&(cur_unit.as_str(), cur.clone())) {
                cur = next.clone();
            } else if cur_unit == start_unit
                && let Some(priv_next) =
                    unit_private_mod_imports.get(&(cur_unit.as_str(), cur.clone()))
            {
                cur = priv_next.clone();
            } else if let Some((mod_prefix, sym_tail)) = cur.rsplit_once("::")
                && let Some(glob_targets) =
                    unit_glob_reexports.get(&(cur_unit.as_str(), mod_prefix))
                && glob_targets.len() == 1
            {
                cur = format!("{}::{sym_tail}", glob_targets[0]);
            } else if cur.starts_with("crate::") {
                let mut probe = cur.as_str();
                let mut rewrote = false;
                while let Some((prefix, _)) = probe.rsplit_once("::") {
                    if prefix == "crate" {
                        break;
                    }
                    if let Some(reexp_target) =
                        unit_reexports.get(&(cur_unit.as_str(), prefix.to_string()))
                    {
                        let rem = &cur[prefix.len() + 2..];
                        cur = format!("{reexp_target}::{rem}");
                        rewrote = true;
                        break;
                    }
                    probe = prefix;
                }
                if rewrote {
                    continue;
                }
                break;
            } else {
                break;
            }
        }
        None
    };

    let empty_aliases: HashMap<&str, String> = HashMap::new();
    let empty_externs: HashSet<&str> = HashSet::new();
    let empty_globs: Vec<String> = Vec::new();

    let resolve_one_file = |file_idx: usize| -> (usize, Vec<SemanticEdge>) {
        let (ref rel, ref extracted) = extracted_files[file_idx];
        if exact_covered_from_files.contains(rel) {
            return (file_idx, Vec::new());
        }
        let mut local_edges: Vec<SemanticEdge> = Vec::new();
        let mut local_seen: HashSet<(String, usize, String, String, EdgeKind)> = HashSet::new();
        let mut push_local = |edge: SemanticEdge| {
            let key = (
                edge.from_symbol.clone(),
                edge.from_line,
                edge.to_file.clone(),
                edge.to_symbol.clone(),
                edge.kind,
            );
            if local_seen.insert(key) {
                local_edges.push(edge);
            }
        };

        let caller_pkg_dir: &str = &extracted.pkg_dir;
        let caller_unit: &str = &extracted.unit_id;
        let mut mod_aliases: HashMap<&str, HashMap<&str, String>> = HashMap::new();
        let mut mod_extern_heads: HashMap<&str, HashSet<&str>> = HashMap::new();
        let mut mod_globs: HashMap<&str, Vec<String>> = HashMap::new();
        let mut fn_local_imps: Vec<&RustImport> = Vec::new();

        // If `calls_stripped` is true and no pre-extracted transient body was passed (e.g. cached hit on cold rebuild),
        // parse the transient body for this single file on the fly and drop it at the end of `resolve_one_file`!
        let on_the_fly_body: Option<TransientRustBody> = if extracted.calls_stripped
            && transient_bodies
                .and_then(|tb| tb.get(file_idx))
                .is_none_or(Option::is_none)
            && !subset_parsed_bodies.contains_key(&file_idx)
        {
            let abs = canon_root.join(rel);
            load_cached_search_text(&abs)
                .or_else(|| {
                    fs::read(&abs)
                        .ok()
                        .map(|b| Arc::from(DecodedFile::decode_text(&b)))
                })
                .map(|text| {
                    let (_, all_imps, trs, cls, _) =
                        extract_rust_file_ast(None, &extracted.mod_path, &text);
                    let fn_imps: Vec<RustImport> = all_imps
                        .into_iter()
                        .filter(|i| i.fn_span.is_some())
                        .collect();
                    (fn_imps, trs, cls)
                })
        } else {
            None
        };

        let active_body: Option<&TransientRustBody> = transient_bodies
            .and_then(|tb| tb.get(file_idx))
            .and_then(Option::as_ref)
            .or_else(|| subset_parsed_bodies.get(&file_idx))
            .or(on_the_fly_body.as_ref());

        let (extra_fn_imps, trait_impls_slice, calls_slice): (
            &[RustImport],
            &[RustTraitImpl],
            &[RustCallSite],
        ) = if let Some((fi_v, tr_v, cl_v)) = active_body {
            (fi_v.as_slice(), tr_v.as_slice(), cl_v.as_slice())
        } else {
            (
                &[],
                extracted.trait_impls.as_slice(),
                extracted.calls.as_slice(),
            )
        };

        for imp in extracted.imports.iter().chain(extra_fn_imps.iter()) {
            let norm_imp_target = normalize_import_target_in_pkg(
                caller_pkg_dir,
                caller_unit,
                &imp.scope_mod,
                &imp.target_path,
            );
            if imp.fn_span.is_some() {
                fn_local_imps.push(imp);
            } else if imp.is_glob {
                mod_globs
                    .entry(imp.scope_mod.as_str())
                    .or_default()
                    .push(norm_imp_target.clone());
            } else {
                mod_aliases
                    .entry(imp.scope_mod.as_str())
                    .or_default()
                    .insert(imp.alias.as_str(), norm_imp_target.clone());
                if imp.is_extern_crate {
                    mod_extern_heads
                        .entry(imp.scope_mod.as_str())
                        .or_default()
                        .insert(imp.alias.as_str());
                }
            }
            if !imp.is_glob
                && let Some(dr) =
                    resolve_target_in_unit(caller_pkg_dir, caller_unit, &norm_imp_target)
                && dr.file_idx as usize != file_idx
            {
                let (ref to_f, ref to_ext) = extracted_files[dr.file_idx as usize];
                let def = &to_ext.defs[dr.def_idx as usize];
                push_local(SemanticEdge {
                    from_file: rel.clone(),
                    from_symbol: "<module>".to_string(),
                    from_line: imp.line,
                    to_file: to_f.clone(),
                    to_symbol: to_ext.def_qualified_str(def).to_string(),
                    to_line: def.line as usize,
                    kind: if imp.is_pub {
                        EdgeKind::ReExports
                    } else {
                        EdgeKind::Imports
                    },
                    source: EdgeSource::SyntaxInferred,
                    detail: format!("rust_use:{}", imp.target_path.trim_start_matches("::")),
                });
            }
        }

        for (impl_mod, ty_name, tr_raw, impl_line, methods) in trait_impls_slice {
            let alias_map = mod_aliases.get(impl_mod.as_str()).unwrap_or(&empty_aliases);
            let tr_resolved = alias_map
                .get(tr_raw.as_str())
                .map(|s| (*s).to_string())
                .or_else(|| {
                    tr_raw
                        .split_once("::")
                        .and_then(|(h, t)| alias_map.get(h).map(|mh| format!("{mh}::{t}")))
                })
                .unwrap_or_else(|| resolve_relative_rust_path(impl_mod, tr_raw));
            let tr_def =
                resolve_target_in_unit(caller_pkg_dir, caller_unit, &tr_resolved).or_else(|| {
                    let short = tr_raw.rsplit("::").next().unwrap_or(tr_raw);
                    let ids = by_name.get(short)?;
                    let traits_in_unit: Vec<DefRef> = ids
                        .iter()
                        .copied()
                        .filter(|&dr| {
                            let ext = &extracted_files[dr.file_idx as usize].1;
                            ext.defs[dr.def_idx as usize].kind == RustItemKind::Trait
                                && ext.unit_id.as_ref() == caller_unit
                        })
                        .collect();
                    if traits_in_unit.len() == 1 {
                        return Some(traits_in_unit[0]);
                    }
                    let traits_in_pkg: Vec<DefRef> = ids
                        .iter()
                        .copied()
                        .filter(|&dr| {
                            let ext = &extracted_files[dr.file_idx as usize].1;
                            ext.defs[dr.def_idx as usize].kind == RustItemKind::Trait
                                && ext.pkg_dir.as_ref() == caller_pkg_dir
                        })
                        .collect();
                    if traits_in_pkg.len() == 1 {
                        return Some(traits_in_pkg[0]);
                    }
                    let all_traits: Vec<DefRef> = ids
                        .iter()
                        .copied()
                        .filter(|&dr| {
                            extracted_files[dr.file_idx as usize].1.defs[dr.def_idx as usize].kind
                                == RustItemKind::Trait
                        })
                        .collect();
                    (all_traits.len() == 1).then(|| all_traits[0])
                });
            if let Some(tr_dr) = tr_def {
                let (ref tr_file, ref tr_ext) = extracted_files[tr_dr.file_idx as usize];
                let tr = &tr_ext.defs[tr_dr.def_idx as usize];
                let tr_name = tr_ext.def_name(tr);
                push_local(SemanticEdge {
                    from_file: rel.clone(),
                    from_symbol: ty_name.clone(),
                    from_line: *impl_line,
                    to_file: tr_file.clone(),
                    to_symbol: tr_ext.def_qualified_str(tr).to_string(),
                    to_line: tr.line as usize,
                    kind: EdgeKind::ImplementsTrait,
                    source: EdgeSource::SyntaxInferred,
                    detail: format!("rust_impl:{tr_name} for {ty_name}"),
                });
                for (mname, mline) in methods {
                    let trait_method_q = format!("{tr_name}::{mname}");
                    if let Some(tm_ids) = by_qualified.get(trait_method_q.as_str()) {
                        let same_tr_file: Vec<DefRef> = tm_ids
                            .iter()
                            .copied()
                            .filter(|&dr| dr.file_idx == tr_dr.file_idx)
                            .collect();
                        if same_tr_file.len() == 1 {
                            let tm_dr = same_tr_file[0];
                            let tm_ext = &extracted_files[tm_dr.file_idx as usize].1;
                            let tm = &tm_ext.defs[tm_dr.def_idx as usize];
                            push_local(SemanticEdge {
                                from_file: rel.clone(),
                                from_symbol: format!("{ty_name}::{mname}"),
                                from_line: *mline,
                                to_file: tr_file.clone(),
                                to_symbol: tm_ext.def_qualified_str(tm).to_string(),
                                to_line: tm.line as usize,
                                kind: EdgeKind::ImplementsTrait,
                                source: EdgeSource::SyntaxInferred,
                                detail: format!("rust_impl_method:{ty_name}::{mname}"),
                            });
                        }
                    }
                }
            }
        }

        for call in calls_slice {
            let caller_fn = call.caller_fn.as_str();
            let call_mod = call.call_mod.as_str();
            let call_byte = call.call_byte;
            let call_line = call.line;
            let callee = call.callee.as_str();
            let is_method = call.is_method;

            let base_aliases = mod_aliases.get(call_mod).unwrap_or(&empty_aliases);
            let base_externs = mod_extern_heads.get(call_mod).unwrap_or(&empty_externs);
            let base_globs = mod_globs.get(call_mod).unwrap_or(&empty_globs);

            let mut owned_aliases: Option<HashMap<&str, String>> = None;
            let mut owned_externs: Option<HashSet<&str>> = None;
            let mut owned_globs: Option<Vec<String>> = None;
            if !fn_local_imps.is_empty() {
                let mut active: Vec<((usize, usize), &RustImport)> = fn_local_imps
                    .iter()
                    .copied()
                    .filter_map(|imp| {
                        let span = imp.fn_span?;
                        (imp.scope_mod == call_mod && span.0 <= call_byte && call_byte <= span.1)
                            .then_some((span, imp))
                    })
                    .collect();
                if !active.is_empty() {
                    active.sort_by_key(|b| std::cmp::Reverse(b.0.1 - b.0.0));
                    let mut al = base_aliases.clone();
                    let mut ex = base_externs.clone();
                    let mut gl = base_globs.clone();
                    for (_, imp) in active {
                        let norm_fn_imp = normalize_import_target_in_pkg(
                            caller_pkg_dir,
                            caller_unit,
                            &imp.scope_mod,
                            &imp.target_path,
                        );
                        if imp.is_glob {
                            gl.push(norm_fn_imp);
                        } else {
                            al.insert(imp.alias.as_str(), norm_fn_imp);
                            if imp.is_extern_crate {
                                ex.insert(imp.alias.as_str());
                            } else {
                                ex.remove(imp.alias.as_str());
                            }
                        }
                    }
                    owned_aliases = Some(al);
                    owned_externs = Some(ex);
                    owned_globs = Some(gl);
                }
            }
            let alias_map = owned_aliases.as_ref().unwrap_or(base_aliases);
            let extern_alias_heads = owned_externs.as_ref().unwrap_or(base_externs);
            let glob_mods = owned_globs.as_ref().unwrap_or(base_globs);

            let mut target_dr: Option<DefRef> = None;
            let mut detail = String::new();

            let owner = caller_fn.rsplit_once("::").map(|(o, _)| o);
            let self_qualified = match owner {
                Some(o) if is_method && call.on_self => Some(format!("{o}::{callee}")),
                Some(o) if !is_method => callee
                    .strip_prefix("Self::")
                    .map(|rest| format!("{o}::{rest}")),
                _ => None,
            };
            if let Some(q) = self_qualified
                && let Some(ids) = by_qualified.get(q.as_str())
            {
                let in_unit: Vec<DefRef> = ids
                    .iter()
                    .copied()
                    .filter(|&dr| {
                        let ext = &extracted_files[dr.file_idx as usize].1;
                        ext.defs[dr.def_idx as usize].kind == RustItemKind::Fn
                            && ext.unit_id.as_ref() == caller_unit
                    })
                    .collect();
                let own_file: Vec<DefRef> = in_unit
                    .iter()
                    .copied()
                    .filter(|dr| dr.file_idx as usize == file_idx)
                    .collect();
                let pick = match in_unit.len() {
                    1 => Some(in_unit[0]),
                    _ if own_file.len() == 1 => Some(own_file[0]),
                    _ => None,
                };
                if let Some(dr) = pick {
                    target_dr = Some(dr);
                    detail = format!("rust_self_call:{q}");
                }
            }

            if is_method && target_dr.is_none() {
                if let Some(ids) = by_name.get(callee) {
                    let cross: Vec<DefRef> = ids
                        .iter()
                        .copied()
                        .filter(|&dr| {
                            if dr.file_idx as usize == file_idx {
                                return false;
                            }
                            let d =
                                &extracted_files[dr.file_idx as usize].1.defs[dr.def_idx as usize];
                            d.kind == RustItemKind::Fn && d.qual_len > 0
                        })
                        .collect();
                    let imported_matches: Vec<DefRef> = cross
                        .iter()
                        .copied()
                        .filter(|&dr| {
                            let d_ext = &extracted_files[dr.file_idx as usize].1;
                            let d = &d_ext.defs[dr.def_idx as usize];
                            let owner = d_ext.def_qualified_str(d).split("::").next().unwrap_or("");
                            if let Some(mapped) = alias_map.get(owner) {
                                resolve_target_in_unit(caller_pkg_dir, caller_unit, mapped)
                                    .is_some_and(|odr| odr.file_idx == dr.file_idx)
                            } else {
                                false
                            }
                        })
                        .collect();
                    if imported_matches.len() == 1 {
                        target_dr = Some(imported_matches[0]);
                        detail = format!("rust_method_call:.{callee}");
                    } else if imported_matches.is_empty() {
                        let same_unit_cross: Vec<DefRef> = cross
                            .iter()
                            .copied()
                            .filter(|&dr| {
                                extracted_files[dr.file_idx as usize].1.unit_id.as_ref()
                                    == caller_unit
                            })
                            .collect();
                        if same_unit_cross.len() == 1 {
                            target_dr = Some(same_unit_cross[0]);
                            detail = format!("rust_unique_method:.{callee}");
                        } else if same_unit_cross.is_empty()
                            && cross.len() == 1
                            && !glob_mods.is_empty()
                        {
                            target_dr = Some(cross[0]);
                            detail = format!("rust_unique_method:.{callee}");
                        }
                    }
                }
            } else if target_dr.is_none() {
                if let Some(mapped) = alias_map.get(callee) {
                    target_dr = resolve_target_in_unit(caller_pkg_dir, caller_unit, mapped);
                    detail = format!("rust_use_call:{}", mapped.trim_start_matches("::"));
                }
                if target_dr.is_none() {
                    if let Some((head, tail)) = callee.split_once("::") {
                        if let Some(mapped_head) = alias_map.get(head) {
                            let expanded = format!("{mapped_head}::{tail}");
                            target_dr =
                                resolve_target_in_unit(caller_pkg_dir, caller_unit, &expanded);
                            detail = format!(
                                "rust_scoped_use_call:{}",
                                expanded.trim_start_matches("::")
                            );
                        } else {
                            let rel_full = resolve_relative_rust_path(call_mod, callee);
                            target_dr =
                                resolve_target_in_unit(caller_pkg_dir, caller_unit, &rel_full);
                            detail =
                                format!("rust_path_call:{}", rel_full.trim_start_matches("::"));
                            if target_dr.is_none()
                                && !callee.starts_with("crate::")
                                && !callee.starts_with("self::")
                                && !callee.starts_with("super::")
                                && !callee.starts_with("::")
                                && !is_extern_crate_head(caller_pkg_dir, caller_unit, head)
                                && !crate_ident_to_lib_units.contains_key(head)
                            {
                                let child_path = format!("{call_mod}::{callee}");
                                if let Some(dr) =
                                    resolve_target_in_unit(caller_pkg_dir, caller_unit, &child_path)
                                {
                                    target_dr = Some(dr);
                                    detail = format!("rust_path_call:{child_path}");
                                }
                            }
                        }
                        let aliased_to_extern = extern_alias_heads.contains(head)
                            || alias_map.get(head).is_some_and(|mh| {
                                let clean_mh = mh.trim_start_matches("::");
                                let root_seg = clean_mh.split("::").next().unwrap_or(clean_mh);
                                is_extern_crate_head(caller_pkg_dir, caller_unit, root_seg)
                                    || crate_ident_to_lib_units.contains_key(root_seg)
                            });
                        if target_dr.is_none()
                            && !aliased_to_extern
                            && !callee.starts_with("crate::")
                            && !callee.starts_with("self::")
                            && !callee.starts_with("super::")
                            && !callee.starts_with("::")
                            && !is_extern_crate_head(caller_pkg_dir, caller_unit, head)
                            && !crate_ident_to_lib_units.contains_key(head)
                            && let Some(ids) = by_qualified.get(callee)
                        {
                            let in_unit: Vec<DefRef> = ids
                                .iter()
                                .copied()
                                .filter(|&dr| {
                                    extracted_files[dr.file_idx as usize].1.unit_id.as_ref()
                                        == caller_unit
                                })
                                .collect();
                            if in_unit.len() == 1 {
                                target_dr = Some(in_unit[0]);
                                detail = format!("rust_assoc_call:{callee}");
                            } else if in_unit.is_empty() {
                                let in_pkg: Vec<DefRef> = ids
                                    .iter()
                                    .copied()
                                    .filter(|&dr| {
                                        extracted_files[dr.file_idx as usize].1.pkg_dir.as_ref()
                                            == caller_pkg_dir
                                    })
                                    .collect();
                                if in_pkg.len() == 1 {
                                    target_dr = Some(in_pkg[0]);
                                    detail = format!("rust_assoc_call:{callee}");
                                } else if in_pkg.is_empty() && ids.len() == 1 {
                                    target_dr = Some(ids[0]);
                                    detail = format!("rust_assoc_call:{callee}");
                                }
                            }
                        }
                    } else {
                        for gm in glob_mods {
                            let cand = format!("{gm}::{callee}");
                            if let Some(dr) =
                                resolve_target_in_unit(caller_pkg_dir, caller_unit, &cand)
                            {
                                target_dr = Some(dr);
                                detail =
                                    format!("rust_glob_call:{}", cand.trim_start_matches("::"));
                                break;
                            }
                        }
                        if target_dr.is_none() {
                            let same_mod = format!("{call_mod}::{callee}");
                            if let Some(dr) =
                                resolve_target_in_unit(caller_pkg_dir, caller_unit, &same_mod)
                            {
                                target_dr = Some(dr);
                                detail = format!("rust_mod_call:{same_mod}");
                            }
                        }
                        if target_dr.is_none()
                            && let Some(ids) = by_name.get(callee)
                        {
                            let pub_fns: Vec<DefRef> = ids
                                .iter()
                                .copied()
                                .filter(|&dr| {
                                    if dr.file_idx as usize == file_idx {
                                        return false;
                                    }
                                    let ext = &extracted_files[dr.file_idx as usize].1;
                                    let d = &ext.defs[dr.def_idx as usize];
                                    d.kind == RustItemKind::Fn
                                        && d.is_pub
                                        && ext.pkg_dir.as_ref() == caller_pkg_dir
                                        && d.qual_len == 0
                                })
                                .collect();
                            if pub_fns.len() == 1 {
                                target_dr = Some(pub_fns[0]);
                                detail = format!("rust_unique_fn:{callee}");
                            }
                        }
                    }
                }
            }

            if let Some(dr) = target_dr {
                let (ref to_f, ref to_ext) = extracted_files[dr.file_idx as usize];
                let def = &to_ext.defs[dr.def_idx as usize];
                let to_qual = to_ext.def_qualified_str(def);
                if dr.file_idx as usize == file_idx && to_qual == caller_fn {
                    continue;
                }
                push_local(SemanticEdge {
                    from_file: rel.clone(),
                    from_symbol: caller_fn.to_string(),
                    from_line: call_line,
                    to_file: to_f.clone(),
                    to_symbol: to_qual.to_string(),
                    to_line: def.line as usize,
                    kind: EdgeKind::Calls,
                    source: EdgeSource::SyntaxInferred,
                    detail,
                });
            }
        }

        (file_idx, local_edges)
    };

    if let Some(idxs) = subset_indices {
        idxs.par_iter().copied().map(resolve_one_file).collect()
    } else {
        (0..extracted_files.len())
            .into_par_iter()
            .map(resolve_one_file)
            .collect()
    }
}

/// Incrementally computes a per-file `SemanticDeltaUpdate` when `<= 256` `.rs` files were
/// modified/added/deleted since `prev_tree_stamp` under the same `config_hash`, re-resolving
/// ONLY the dirty files and any callers whose referenced symbol names were touched!
pub fn try_index_rust_worktree_delta(
    root: &Path,
    worktree_id: &str,
    expected_cfg: &str,
    prev_tree_stamp: &str,
    new_tree_stamp: &str,
) -> Result<Option<SemanticDeltaUpdate>> {
    run_on_semantic_pool(|| {
        try_index_rust_worktree_delta_inner(
            root,
            worktree_id,
            expected_cfg,
            prev_tree_stamp,
            new_tree_stamp,
            None,
            rust_workspace_tracker(),
        )
    })
}

fn try_index_rust_worktree_delta_inner(
    root: &Path,
    worktree_id: &str,
    expected_cfg: &str,
    prev_tree_stamp: &str,
    new_tree_stamp: &str,
    ra_bin_override: Option<&str>,
    tracker: &RustWorkspaceTracker,
) -> Result<Option<SemanticDeltaUpdate>> {
    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let (walked, config_hash, tree_stamp, hashes) = get_or_compute_rust_stamps(
        &canon_root,
        RustStampLookupMode::DeltaExpected {
            expected_cfg,
            expected_tree: new_tree_stamp,
        },
    );
    if config_hash != expected_cfg || tree_stamp != new_tree_stamp {
        return Ok(None);
    }
    let rs_entries: Vec<&crate::search::WalkedFileEntry> = walked
        .iter()
        .filter(|e| e.rel_path.ends_with(".rs"))
        .collect();
    let ra_key = configured_rust_analyzer(ra_bin_override, rs_entries.len())
        .map(|bin| rust_analyzer_key(&canon_root, &bin));
    let prepared = prepare_rust_workspace(&canon_root, expected_cfg, &walked);
    let changed_files: HashSet<String> = {
        let guard = tracker.lock().unwrap_or_else(|e| e.into_inner());
        let Some(prev) = guard.iter().find(|st| {
            st.root == canon_root
                && st.worktree_id == worktree_id
                && st.config_hash == expected_cfg
                && st.tree_stamp == prev_tree_stamp
        }) else {
            return Ok(None);
        };
        if !rust_syntax_delta_ready(prev, &ra_key, Instant::now())
            || prev.preparation_key != prepared.pkg_layout_key
        {
            return Ok(None);
        }
        hashes
            .iter()
            .filter(|(rel, hash)| prev.files.get(*rel).is_none_or(|f| f.blake3_hash != **hash))
            .map(|(rel, _)| rel.clone())
            .collect()
    };
    if changed_files.len() > MAX_INCREMENTAL_DIRTY_FILES {
        return Ok(None);
    }
    let cargo_pkgs = &prepared.packages;
    let (extracted_files, mut file_exports, mut transient_bodies) = extract_all_rust_files_cached(
        &canon_root,
        &rs_entries,
        &prepared,
        &hashes,
        false,
        true,
        Some(&changed_files),
    );

    let (dirty_indices, removed_files) = {
        let guard = tracker.lock().unwrap_or_else(|e| e.into_inner());
        let Some(prev_state) = guard.iter().find(|st| {
            st.root == canon_root
                && st.worktree_id == worktree_id
                && st.config_hash == expected_cfg
                && st.tree_stamp == prev_tree_stamp
        }) else {
            return Ok(None);
        };

        let current_set: HashSet<&str> = extracted_files.iter().map(|(r, _)| r.as_str()).collect();
        let mut removed: Vec<String> = Vec::new();
        let mut affected_hashes: Vec<u64> = Vec::new();
        let mut def_changed_files: HashSet<String> = HashSet::new();
        let empty_fp = std::collections::hash_map::DefaultHasher::new().finish();

        for (old_rel, old_meta) in &prev_state.files {
            if !current_set.contains(old_rel.as_str()) {
                if old_meta.reexport_fingerprint != empty_fp {
                    return Ok(None);
                }
                removed.push(old_rel.clone());
                def_changed_files.insert(old_rel.clone());
                add_all_def_shapes_to_hashes(&mut affected_hashes, &old_meta.def_sym_shapes);
            }
        }

        let mut changed_or_added: Vec<usize> = Vec::new();
        let mut priv_import_scopes: Vec<(String, String)> = Vec::new();

        for (fi, (rel, ext)) in extracted_files.iter().enumerate() {
            match prev_state.files.get(rel) {
                None => {
                    if ext.reexport_fingerprint != empty_fp {
                        return Ok(None);
                    }
                    if ext.priv_mod_import_fingerprint != empty_fp {
                        priv_import_scopes
                            .push((ext.unit_id.to_string(), ext.mod_path.to_string()));
                    }
                    changed_or_added.push(fi);
                    def_changed_files.insert(rel.clone());
                    let new_shapes = ext.compute_def_sym_shapes();
                    add_all_def_shapes_to_hashes(&mut affected_hashes, &new_shapes);
                }
                Some(old_meta) => {
                    let cur_um_fp = hash_unit_mod(&ext.unit_id, &ext.mod_path);
                    if old_meta.blake3_hash != ext.blake3_hash || old_meta.unit_mod_fp != cur_um_fp
                    {
                        if old_meta.reexport_fingerprint != ext.reexport_fingerprint {
                            return Ok(None);
                        }
                        if old_meta.priv_mod_import_fingerprint != ext.priv_mod_import_fingerprint {
                            priv_import_scopes
                                .push((ext.unit_id.to_string(), ext.mod_path.to_string()));
                        }
                        changed_or_added.push(fi);
                        if old_meta.defs_fingerprint != ext.defs_fingerprint {
                            def_changed_files.insert(rel.clone());
                            let new_shapes = ext.compute_def_sym_shapes();
                            add_symmetric_diff_def_shapes_to_hashes(
                                &mut affected_hashes,
                                &old_meta.def_sym_shapes,
                                &new_shapes,
                            );
                        }
                    }
                }
            }
        }

        if removed.len() + changed_or_added.len() > MAX_INCREMENTAL_DIRTY_FILES {
            return Ok(None);
        }

        affected_hashes.sort_unstable();
        affected_hashes.dedup();
        if affected_hashes.len() > MAX_AFFECTED_DEF_HASHES {
            return Ok(None);
        }
        let has_bloom_bits = !affected_hashes.is_empty();
        let mut dirty_set: HashSet<usize> = changed_or_added.into_iter().collect();
        if has_bloom_bits || !def_changed_files.is_empty() || !priv_import_scopes.is_empty() {
            for (fi, (rel, ext)) in extracted_files.iter().enumerate() {
                if dirty_set.contains(&fi) {
                    continue;
                }
                if priv_import_scopes.iter().any(|(u, mp)| {
                    ext.unit_id.as_ref() == u.as_str()
                        && (ext.mod_path.as_ref() == mp.as_str()
                            || ext
                                .mod_path
                                .strip_prefix(mp.as_str())
                                .is_some_and(|rest| rest.starts_with("::")))
                }) {
                    dirty_set.insert(fi);
                    continue;
                }
                if let Some(old_meta) = prev_state.files.get(rel) {
                    if !def_changed_files.is_empty()
                        && old_meta
                            .outgoing_to_files
                            .iter()
                            .any(|tf| def_changed_files.contains(tf.as_ref()))
                    {
                        dirty_set.insert(fi);
                        continue;
                    }
                    if has_bloom_bits
                        && affected_hashes
                            .iter()
                            .any(|h| old_meta.ref_bloom.contains_hash(*h))
                    {
                        dirty_set.insert(fi);
                    }
                } else if has_bloom_bits
                    && affected_hashes
                        .iter()
                        .any(|h| ext.ref_bloom.contains_hash(*h))
                {
                    dirty_set.insert(fi);
                }
            }
        }

        if dirty_set.len() > MAX_INCREMENTAL_DIRTY_FILES {
            return Ok(None);
        }
        let mut dirty_vec: Vec<usize> = dirty_set.into_iter().collect();
        dirty_vec.sort_unstable();
        (dirty_vec, removed)
    };

    hydrate_dirty_rust_files(
        &canon_root,
        &extracted_files,
        &mut file_exports,
        transient_bodies.as_mut().unwrap(),
        &dirty_indices,
    );
    let empty_exact = HashSet::new();
    let per_dirty_edges = resolve_rust_files_subset(
        &canon_root,
        &extracted_files,
        transient_bodies.as_deref(),
        Some(&dirty_indices),
        cargo_pkgs,
        &empty_exact,
    );

    let mut dirty_files = Vec::with_capacity(dirty_indices.len());
    let mut delta_edges = Vec::new();
    let mut delta_exports = Vec::new();
    let mut new_meta_updates: Vec<(String, PrevRustFileLinkMeta)> =
        Vec::with_capacity(dirty_indices.len());

    for (fi, f_edges) in per_dirty_edges {
        let (ref rel, ref ext) = extracted_files[fi];
        dirty_files.push(rel.clone());
        delta_exports.extend(file_exports[fi].take().unwrap_or_default());
        let meta = build_prev_file_link_meta(ext, &f_edges);
        new_meta_updates.push((rel.clone(), meta));
        delta_edges.extend(f_edges);
    }

    {
        let mut guard = tracker.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(prev_state) = guard.iter_mut().find(|st| {
            st.root == canon_root
                && st.worktree_id == worktree_id
                && st.config_hash == expected_cfg
                && st.tree_stamp == prev_tree_stamp
        }) {
            for rf in &removed_files {
                prev_state.files.remove(rf);
            }
            for (rel, meta) in new_meta_updates {
                prev_state.files.insert(rel, meta);
            }
            prev_state.tree_stamp = new_tree_stamp.to_string();
        }
    }

    Ok(Some(SemanticDeltaUpdate {
        worktree_id: worktree_id.to_string(),
        lang: "rust".to_string(),
        config_hash: expected_cfg.to_string(),
        prev_tree_stamp: prev_tree_stamp.to_string(),
        tree_stamp: new_tree_stamp.to_string(),
        dirty_files,
        removed_files,
        edges: delta_edges,
        exports: delta_exports,
    }))
}

static RUST_FULL_INDEX_RUNS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Number of full Rust worktree index builds executed by this process (test observability).
#[doc(hidden)]
pub fn rust_full_index_run_count() -> u64 {
    RUST_FULL_INDEX_RUNS.load(std::sync::atomic::Ordering::Relaxed)
}

pub fn index_rust_worktree_with_ra_bin(
    root: &Path,
    worktree_id: &str,
    ra_bin_override: Option<&str>,
) -> Result<SemanticIndexSnapshot> {
    RUST_FULL_INDEX_RUNS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    run_on_semantic_pool(|| {
        index_rust_worktree_with_ra_bin_inner(
            root,
            worktree_id,
            ra_bin_override,
            rust_workspace_tracker(),
        )
    })
}

fn index_rust_worktree_with_ra_bin_inner(
    root: &Path,
    worktree_id: &str,
    ra_bin_override: Option<&str>,
    tracker: &RustWorkspaceTracker,
) -> Result<SemanticIndexSnapshot> {
    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let (walked, config_hash, tree_stamp, hashes) =
        get_or_compute_rust_stamps(&canon_root, RustStampLookupMode::FullIndex);
    let prepared = prepare_rust_workspace(&canon_root, &config_hash, &walked);
    let cargo_pkgs = &prepared.packages;

    let rs_entries: Vec<&crate::search::WalkedFileEntry> = walked
        .iter()
        .filter(|e| e.rel_path.ends_with(".rs"))
        .collect();

    let (extracted_files, file_exports, transient_bodies) = extract_all_rust_files_cached(
        &canon_root,
        &rs_entries,
        &prepared,
        &hashes,
        true,
        true,
        None,
    );
    let exports = file_exports.into_iter().flatten().flatten().collect();

    // Tier 1 & Tier 2: Capture exact SCIP / rust-analyzer edges if available (auto-RA bounded to <=1,500 .rs files
    // unless OLEM_FORCE_RA_SCIP=1, avoiding 45s multi-GB stalls on 50k+ file monorepos), then supplement any
    // unindexed test/integration targets (`tests/*.rs`, `#[cfg(test)]`) via Tier 3 Tree-sitter inference!
    let mut exact_seed_edges: Vec<SemanticEdge> = Vec::new();
    let scip_path = std::env::var("OLEM_SCIP_PATH")
        .ok()
        .map(PathBuf::from)
        .unwrap_or_else(|| canon_root.join("index.scip"));
    if scip_path.is_file()
        && let Ok(bytes) = fs::read(&scip_path)
    {
        let idx = decode_scip_index(&bytes);
        if let Some(edges) = extract_edges_from_scip(&canon_root, &idx, "rust", EdgeSource::Scip)
            && !edges.is_empty()
        {
            exact_seed_edges = edges;
        }
    }

    let ra_bin = configured_rust_analyzer(ra_bin_override, rs_entries.len());
    let ra_key = ra_bin
        .as_ref()
        .map(|bin| rust_analyzer_key(&canon_root, bin));
    let mut ra_retry_after = tracker
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .find(|st| {
            st.root == canon_root
                && st.worktree_id == worktree_id
                && st.config_hash == config_hash
                && rust_syntax_delta_ready(st, &ra_key, Instant::now())
        })
        .and_then(|st| st.ra_retry_after);
    if exact_seed_edges.is_empty()
        && let Some(bin) = ra_bin.as_deref()
        && ra_retry_after.is_none()
        && probe_runnable_rust_analyzer(&canon_root, bin)
    {
        if let Some(edges) = try_run_rust_analyzer_scip(&canon_root, bin)
            && !edges.is_empty()
        {
            exact_seed_edges = edges;
        } else {
            ra_retry_after = Some(Instant::now() + Duration::from_secs(60));
        }
    }
    let exact_covered_from_files: HashSet<String> = exact_seed_edges
        .iter()
        .map(|e| e.from_file.clone())
        .collect();

    let per_file_resolved = resolve_rust_files_subset(
        &canon_root,
        &extracted_files,
        transient_bodies.as_deref(),
        None,
        cargo_pkgs,
        &exact_covered_from_files,
    );
    drop(transient_bodies);

    if exact_seed_edges.is_empty() {
        let mut tracker_files: HashMap<String, PrevRustFileLinkMeta> =
            HashMap::with_capacity(extracted_files.len());
        for &(fi, ref f_edges) in &per_file_resolved {
            let (ref rel, ref ext) = extracted_files[fi];
            tracker_files.insert(rel.clone(), build_prev_file_link_meta(ext, f_edges));
        }
        let mut guard = tracker.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|st| st.worktree_id != worktree_id);
        while guard.len() >= 8 {
            guard.remove(0);
        }
        guard.push(RustWorkspacePrevState {
            root: canon_root.clone(),
            worktree_id: worktree_id.to_string(),
            config_hash: config_hash.clone(),
            tree_stamp: tree_stamp.clone(),
            preparation_key: prepared.pkg_layout_key.clone(),
            ra_key,
            ra_retry_after,
            files: tracker_files,
        });
    } else {
        tracker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|st| st.worktree_id != worktree_id);
    }

    let total_inferred: usize = per_file_resolved.iter().map(|(_, v)| v.len()).sum();
    let mut edges = Vec::with_capacity(exact_seed_edges.len() + total_inferred);
    if !exact_seed_edges.is_empty() {
        let mut seen_exact = HashSet::with_capacity(exact_seed_edges.len());
        for seed in exact_seed_edges {
            let key = (
                seed.from_file.clone(),
                seed.from_symbol.clone(),
                seed.from_line,
                seed.to_file.clone(),
                seed.to_symbol.clone(),
                seed.kind,
            );
            if seen_exact.insert(key) {
                edges.push(seed);
            }
        }
    }
    for (_, f_edges) in per_file_resolved {
        edges.extend(f_edges);
    }
    drop(extracted_files);
    if rs_entries.len() > STRIP_CACHED_CALLS_FILE_THRESHOLD {
        olem_proto::release_process_freed_memory();
    }

    Ok(SemanticIndexSnapshot {
        worktree_id: worktree_id.to_string(),
        lang: "rust".to_string(),
        config_hash,
        tree_stamp,
        edges,
        exports,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scip_wire::{
        SCIP_ROLE_DEFINITION, ScipDocument, ScipIndex, ScipOccurrence, ScipRelationship,
        ScipSymbolInfo, encode_scip_index,
    };
    use tempfile::tempdir;

    pub(super) fn rust_parse_counts() -> &'static Mutex<HashMap<[u8; 32], usize>> {
        static COUNTS: OnceLock<Mutex<HashMap<[u8; 32], usize>>> = OnceLock::new();
        COUNTS.get_or_init(|| Mutex::new(HashMap::new()))
    }

    #[cfg(unix)]
    #[test]
    fn runnable_ra_without_index_allows_delta_until_cooldown_or_tool_change() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        fs::write(root.join("lib.rs"), "pub fn ra_fallback_one() {}\n").unwrap();
        let bin = root.join("mock-ra");
        fs::write(
            &bin,
            "#!/bin/sh\nif [ \"$1\" = --version ]; then exit 0; fi\nprintf x >> attempts\nexit 0\n",
        )
        .unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        let bin = bin.to_str().unwrap();
        let tracker = RustWorkspaceTracker::default();
        let first =
            index_rust_worktree_with_ra_bin_inner(&root, "ra-fallback", Some(bin), &tracker)
                .unwrap();
        assert_eq!(fs::read(root.join("attempts")).unwrap().as_slice(), b"x");
        fs::write(
            root.join("lib.rs"),
            "pub fn ra_fallback_two() { ra_fallback_helper(); }\nfn ra_fallback_helper() {}\n",
        )
        .unwrap();
        let (cfg, tree) = compute_rust_stamps(&root);
        let delta = try_index_rust_worktree_delta_inner(
            &root,
            "ra-fallback",
            &cfg,
            &first.tree_stamp,
            &tree,
            Some(bin),
            &tracker,
        )
        .unwrap()
        .expect("runnable is not the same as successfully indexed");
        assert!(!delta.edges.is_empty());
        assert!(
            delta
                .edges
                .iter()
                .all(|e| e.source == EdgeSource::SyntaxInferred)
        );
        assert_eq!(fs::read(root.join("attempts")).unwrap().as_slice(), b"x");
        let again =
            index_rust_worktree_with_ra_bin_inner(&root, "ra-fallback", Some(bin), &tracker)
                .unwrap();
        assert_eq!(fs::read(root.join("attempts")).unwrap().as_slice(), b"x");
        {
            let mut guard = tracker.lock().unwrap();
            let state = &mut guard[0];
            assert!(rust_syntax_delta_ready(
                state,
                &state.ra_key,
                Instant::now()
            ));
            assert!(!rust_syntax_delta_ready(
                state,
                &Some("another-tool".to_string()),
                Instant::now()
            ));
            state.ra_retry_after = Some(Instant::now());
        }
        assert!(
            try_index_rust_worktree_delta_inner(
                &root,
                "ra-fallback",
                &cfg,
                &again.tree_stamp,
                &tree,
                Some(bin),
                &tracker
            )
            .unwrap()
            .is_none()
        );
        let old_key = rust_analyzer_key(&root, bin);
        fs::write(bin, "#!/bin/sh\nexit 1\n").unwrap();
        assert_ne!(old_key, rust_analyzer_key(&root, bin));
        assert!(!probe_runnable_rust_analyzer(&root, bin));
    }

    #[cfg(unix)]
    #[test]
    fn rust_analyzer_probe_is_bounded() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let bin = dir.path().join("slow-ra");
        fs::write(&bin, "#!/bin/sh\nexec sleep 30\n").unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        let start = Instant::now();
        assert!(!run_rust_analyzer_probe(
            dir.path(),
            bin.to_str().unwrap(),
            Duration::from_millis(50)
        ));
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn unrunnable_ra_keeps_syntax_delta_without_cooldown() {
        let dir = tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        fs::write(root.join("lib.rs"), "pub fn ra_absent_one() {}\n").unwrap();
        let bin = root.join("absent-ra");
        let tracker = RustWorkspaceTracker::default();
        index_rust_worktree_with_ra_bin_inner(&root, "ra-absent", bin.to_str(), &tracker).unwrap();
        let guard = tracker.lock().unwrap();
        assert!(guard[0].ra_retry_after.is_none());
        assert!(rust_syntax_delta_ready(
            &guard[0],
            &guard[0].ra_key,
            Instant::now() + Duration::from_secs(3600)
        ));
    }

    #[test]
    fn cached_private_rust_file_is_not_reparsed_for_exports() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let source =
            "fn private_only_917() { private_helper_917(); }\nfn private_helper_917() {}\n";
        fs::write(root.join("lib.rs"), source).unwrap();
        let walked = vec![crate::search::WalkedFileEntry {
            abs_path: root.join("lib.rs"),
            rel_path: "lib.rs".to_string(),
            grammar: GrammarId::Rust,
        }];
        let prepared = prepare_rust_workspace(root, "private-only", &walked);
        let entries: Vec<_> = walked.iter().collect();
        let hash = *blake3::hash(source.as_bytes()).as_bytes();
        let hashes = HashMap::from([("lib.rs".to_string(), hash)]);
        extract_all_rust_files_cached(root, &entries, &prepared, &hashes, true, true, None);
        let parsed = rust_parse_counts().lock().unwrap()[&hash];
        let (files, exports, _) =
            extract_all_rust_files_cached(root, &entries, &prepared, &hashes, true, true, None);
        assert_eq!(files.len(), 1);
        assert!(exports[0].as_ref().is_some_and(Vec::is_empty));
        assert_eq!(rust_parse_counts().lock().unwrap()[&hash], parsed);
    }

    #[test]
    fn rust_preparation_reuses_config_but_invalidates_membership() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname='prepared'\nversion='0.1.0'\n",
        )
        .unwrap();
        let mut walked = vec![crate::search::WalkedFileEntry {
            abs_path: root.join("Cargo.toml"),
            rel_path: "Cargo.toml".to_string(),
            grammar: GrammarId::Rust,
        }];
        let first = prepare_rust_workspace(root, "config-a", &walked);
        assert!(Arc::ptr_eq(
            &first,
            &prepare_rust_workspace(root, "config-a", &walked)
        ));
        walked.push(crate::search::WalkedFileEntry {
            abs_path: root.join("src/lib.rs"),
            rel_path: "src/lib.rs".to_string(),
            grammar: GrammarId::Rust,
        });
        let second = prepare_rust_workspace(root, "config-a", &walked);
        assert!(!Arc::ptr_eq(&first, &second));
        assert!(second.packages[0].has_src_lib);
        assert!(!Arc::ptr_eq(
            &second,
            &prepare_rust_workspace(root, "config-b", &walked)
        ));
    }

    #[test]
    fn stripped_rust_dirty_body_and_exports_are_parsed_once() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let source = "pub fn transient_once_731() { transient_helper_731(); }\nfn transient_helper_731() {}\n";
        fs::write(root.join("lib.rs"), source).unwrap();
        let mut walked = vec![crate::search::WalkedFileEntry {
            abs_path: root.join("lib.rs"),
            rel_path: "lib.rs".to_string(),
            grammar: GrammarId::Rust,
        }];
        for i in 0..STRIP_CACHED_CALLS_FILE_THRESHOLD {
            walked.push(crate::search::WalkedFileEntry {
                abs_path: root.join(format!("absent{i}.rs")),
                rel_path: format!("absent{i}.rs"),
                grammar: GrammarId::Rust,
            });
        }
        let prepared = prepare_rust_workspace(root, "stripped", &walked);
        let entries: Vec<_> = walked.iter().collect();
        let hash = *blake3::hash(source.as_bytes()).as_bytes();
        let hashes = HashMap::from([("lib.rs".to_string(), hash)]);
        let dirty = HashSet::from(["lib.rs".to_string()]);
        let before = *rust_parse_counts().lock().unwrap().get(&hash).unwrap_or(&0);
        let (files, exports, bodies) = extract_all_rust_files_cached(
            root,
            &entries,
            &prepared,
            &hashes,
            false,
            true,
            Some(&dirty),
        );
        assert_eq!(files.len(), 1);
        assert!(files[0].1.calls_stripped && files[0].1.calls.is_empty());
        assert!(bodies.as_ref().unwrap()[0].is_some());
        assert!(
            exports[0]
                .as_ref()
                .unwrap()
                .iter()
                .any(|e| e.symbol == "transient_once_731")
        );
        let edges = resolve_rust_files_subset(
            root,
            &files,
            bodies.as_deref(),
            Some(&[0]),
            &prepared.packages,
            &HashSet::new(),
        );
        assert!(
            edges[0]
                .1
                .iter()
                .any(|e| e.to_symbol == "transient_helper_731")
        );
        assert_eq!(rust_parse_counts().lock().unwrap()[&hash] - before, 1);
        let (cached_files, mut cached_exports, mut cached_bodies) = extract_all_rust_files_cached(
            root,
            &entries,
            &prepared,
            &hashes,
            false,
            true,
            Some(&HashSet::new()),
        );
        assert!(cached_exports[0].is_none());
        assert!(cached_bodies.as_ref().unwrap()[0].is_none());
        assert_eq!(rust_parse_counts().lock().unwrap()[&hash] - before, 1);
        hydrate_dirty_rust_files(
            root,
            &cached_files,
            &mut cached_exports,
            cached_bodies.as_mut().unwrap(),
            &[0],
        );
        let relinked = resolve_rust_files_subset(
            root,
            &cached_files,
            cached_bodies.as_deref(),
            Some(&[0]),
            &prepared.packages,
            &HashSet::new(),
        );
        assert_eq!(relinked[0].1.len(), edges[0].1.len());
        assert!(
            cached_exports[0]
                .as_ref()
                .unwrap()
                .iter()
                .any(|e| e.symbol == "transient_once_731")
        );
        assert_eq!(rust_parse_counts().lock().unwrap()[&hash] - before, 2);
    }

    #[test]
    fn rust_syntax_fallback_tracks_calls_trait_impls_and_signature_changes() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            root.join("src/traits.rs"),
            "pub trait Pricer {\n    fn price(&self, qty: i64) -> i64;\n}\n\npub fn compute_tax(subtotal: i64) -> i64 {\n    subtotal / 10\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/service.rs"),
            "use crate::traits::{Pricer, compute_tax};\n\npub struct FlatPricer;\nimpl Pricer for FlatPricer {\n    fn price(&self, qty: i64) -> i64 {\n        qty * 100\n    }\n}\n\npub fn checkout(qty: i64) -> i64 {\n    let p = FlatPricer;\n    let sub = p.price(qty);\n    sub + compute_tax(sub)\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/lib.rs"),
            "pub mod traits;\npub mod service;\n",
        )
        .unwrap();

        let snap1 = index_rust_worktree_with_ra_bin(root, "wt-1", Some("/nonexistent-ra")).unwrap();
        assert!(snap1.edges.iter().any(|e| {
            e.from_file == "src/service.rs"
                && e.to_file == "src/traits.rs"
                && e.to_symbol == "compute_tax"
                && e.kind == EdgeKind::Calls
                && e.source == EdgeSource::SyntaxInferred
        }));
        assert!(snap1.edges.iter().any(|e| {
            e.from_file == "src/service.rs"
                && e.from_symbol == "FlatPricer"
                && e.to_file == "src/traits.rs"
                && e.to_symbol == "Pricer"
                && e.kind == EdgeKind::ImplementsTrait
        }));

        // Modify exported signature of `compute_tax` and verify signature diff detects it
        fs::write(
            root.join("src/traits.rs"),
            "pub trait Pricer {\n    fn price(&self, qty: i64) -> i64;\n}\n\npub fn compute_tax(subtotal: i64, exempt: bool) -> i64 {\n    if exempt { 0 } else { subtotal / 10 }\n}\n",
        )
        .unwrap();
        let snap2 = index_rust_worktree_with_ra_bin(root, "wt-1", Some("/nonexistent-ra")).unwrap();
        assert_ne!(snap1.tree_stamp, snap2.tree_stamp);
        let diffs = diff_exported_signatures(&snap1.exports, &snap2.exports);
        assert!(
            diffs
                .iter()
                .any(|d| d.contains("compute_tax") && d.contains("exempt: bool")),
            "expected exported signature change for compute_tax, got: {diffs:?}"
        );
    }

    #[test]
    fn rust_ingests_existing_scip_index_as_exact_edges() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"scip_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            root.join("src/core.rs"),
            "pub trait Engine { fn run(&self); }\npub fn helper() -> i32 { 7 }\n",
        )
        .unwrap();
        fs::write(
            root.join("src/app.rs"),
            "pub struct MyEng;\nimpl crate::core::Engine for MyEng { fn run(&self) {} }\npub fn entry() -> i32 { crate::core::helper() }\n",
        )
        .unwrap();

        let scip = ScipIndex {
            documents: vec![
                ScipDocument {
                    relative_path: "src/core.rs".into(),
                    language: "rust".into(),
                    occurrences: vec![
                        ScipOccurrence {
                            range: vec![0, 10, 16],
                            symbol: "rust-analyzer cargo scip_demo 0.1.0 core/Engine#".into(),
                            symbol_roles: SCIP_ROLE_DEFINITION,
                        },
                        ScipOccurrence {
                            range: vec![1, 7, 13],
                            symbol: "rust-analyzer cargo scip_demo 0.1.0 core/helper().".into(),
                            symbol_roles: SCIP_ROLE_DEFINITION,
                        },
                    ],
                    symbols: vec![],
                },
                ScipDocument {
                    relative_path: "src/app.rs".into(),
                    language: "rust".into(),
                    occurrences: vec![
                        ScipOccurrence {
                            range: vec![0, 11, 16],
                            symbol: "rust-analyzer cargo scip_demo 0.1.0 app/MyEng#".into(),
                            symbol_roles: SCIP_ROLE_DEFINITION,
                        },
                        ScipOccurrence {
                            range: vec![2, 37, 43],
                            symbol: "rust-analyzer cargo scip_demo 0.1.0 core/helper().".into(),
                            symbol_roles: 0,
                        },
                    ],
                    symbols: vec![ScipSymbolInfo {
                        symbol: "rust-analyzer cargo scip_demo 0.1.0 app/MyEng#".into(),
                        relationships: vec![ScipRelationship {
                            symbol: "rust-analyzer cargo scip_demo 0.1.0 core/Engine#".into(),
                            is_reference: false,
                            is_implementation: true,
                            is_type_definition: false,
                        }],
                    }],
                },
            ],
        };
        fs::write(root.join("index.scip"), encode_scip_index(&scip)).unwrap();

        let snap = index_rust_worktree(root, "wt-scip").unwrap();
        assert!(snap.edges.iter().any(|e| {
            e.from_file == "src/app.rs"
                && e.from_symbol == "entry"
                && e.to_file == "src/core.rs"
                && e.to_symbol == "helper"
                && e.kind == EdgeKind::Calls
                && e.source == EdgeSource::Scip
                && e.source.is_exact()
        }));
        assert!(snap.edges.iter().any(|e| {
            e.from_symbol == "MyEng"
                && e.to_symbol == "Engine"
                && e.kind == EdgeKind::ImplementsTrait
                && e.source == EdgeSource::Scip
        }));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rust_mock_rust_analyzer_emits_exact_edges_and_branch_switch_isolates_store() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().unwrap();
        let root = dir.path().join("repo");
        fs::create_dir_all(root.join("src")).unwrap();

        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&root)
            .status()
            .unwrap();
        Command::new("git")
            .args(["config", "user.name", "T"])
            .current_dir(&root)
            .status()
            .unwrap();
        Command::new("git")
            .args(["config", "user.email", "t@t"])
            .current_dir(&root)
            .status()
            .unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"ra_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            root.join("src/core.rs"),
            "pub fn branch_a_fn() -> i32 { 1 }\n",
        )
        .unwrap();
        fs::write(
            root.join("src/app.rs"),
            "use crate::core::branch_a_fn;\npub fn entry() -> i32 { branch_a_fn() }\n",
        )
        .unwrap();
        fs::write(root.join("src/lib.rs"), "pub mod core;\npub mod app;\n").unwrap();
        Command::new("git")
            .args(["add", "."])
            .current_dir(&root)
            .status()
            .unwrap();
        Command::new("git")
            .args(["commit", "-q", "-m", "branch a"])
            .current_dir(&root)
            .status()
            .unwrap();

        let scip = ScipIndex {
            documents: vec![
                ScipDocument {
                    relative_path: "src/core.rs".into(),
                    language: "rust".into(),
                    occurrences: vec![ScipOccurrence {
                        range: vec![0, 7, 18],
                        symbol: "rust-analyzer cargo ra_demo 0.1.0 core/branch_a_fn().".into(),
                        symbol_roles: SCIP_ROLE_DEFINITION,
                    }],
                    symbols: vec![],
                },
                ScipDocument {
                    relative_path: "src/app.rs".into(),
                    language: "rust".into(),
                    occurrences: vec![ScipOccurrence {
                        range: vec![1, 24, 35],
                        symbol: "rust-analyzer cargo ra_demo 0.1.0 core/branch_a_fn().".into(),
                        symbol_roles: 0,
                    }],
                    symbols: vec![],
                },
            ],
        };
        let fixture_scip = dir.path().join("fixture.scip");
        fs::write(&fixture_scip, encode_scip_index(&scip)).unwrap();
        let mock_ra = dir.path().join("mock-rust-analyzer");
        fs::write(
            &mock_ra,
            format!(
                "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'rust-analyzer mock 1.0'; exit 0; fi\nif [ \"$1\" = \"scip\" ]; then cp '{}' \"$4\"; exit 0; fi\nexit 1\n",
                fixture_scip.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&mock_ra, fs::Permissions::from_mode(0o755)).unwrap();

        let snap_ra =
            index_rust_worktree_with_ra_bin(&root, "wt-main", Some(mock_ra.to_str().unwrap()))
                .unwrap();
        assert!(
            snap_ra.edges.iter().any(|e| {
                e.from_file == "src/app.rs"
                    && e.to_file == "src/core.rs"
                    && e.to_symbol == "branch_a_fn"
                    && e.source == EdgeSource::RustAnalyzer
                    && e.source.is_exact()
            }),
            "expected EdgeSource::RustAnalyzer edge, got {:?}",
            snap_ra.edges
        );

        let store = olem_store::StoreHandle::open(dir.path().join("olem.db")).unwrap();
        store.save_semantic_index(snap_ra.clone()).await.unwrap();

        Command::new("git")
            .args(["checkout", "-q", "-b", "feat-b"])
            .current_dir(&root)
            .status()
            .unwrap();
        fs::write(
            root.join("src/core.rs"),
            "pub fn branch_b_fn() -> i32 { 2 }\n",
        )
        .unwrap();
        fs::write(
            root.join("src/app.rs"),
            "use crate::core::branch_b_fn;\npub fn entry() -> i32 { branch_b_fn() }\n",
        )
        .unwrap();
        Command::new("git")
            .args(["add", "."])
            .current_dir(&root)
            .status()
            .unwrap();
        Command::new("git")
            .args(["commit", "-q", "-m", "branch b"])
            .current_dir(&root)
            .status()
            .unwrap();

        let (cfg_b, tree_b) = compute_rust_stamps(&root);
        assert_ne!(snap_ra.tree_stamp, tree_b);
        let cached_b = store
            .load_semantic_index("wt-main", "rust", &cfg_b, &tree_b)
            .await
            .unwrap();
        assert!(
            cached_b.is_none(),
            "branch switch MUST NOT return old branch semantic snapshot!"
        );

        let snap_b =
            index_rust_worktree_with_ra_bin(&root, "wt-main", Some("/nonexistent-ra")).unwrap();
        store.save_semantic_index(snap_b.clone()).await.unwrap();
        let reloaded_b = store
            .load_semantic_index("wt-main", "rust", &snap_b.config_hash, &snap_b.tree_stamp)
            .await
            .unwrap()
            .unwrap();
        assert!(
            reloaded_b
                .edges
                .iter()
                .any(|e| e.to_symbol == "branch_b_fn")
        );
        assert!(
            !reloaded_b
                .edges
                .iter()
                .any(|e| e.to_symbol == "branch_a_fn")
        );
        store.shutdown().await;
    }

    #[test]
    fn workspace_crates_isolate_crate_prefix_and_resolve_cross_crate_names() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("crates/a/src")).unwrap();
        fs::create_dir_all(root.join("crates/b/src")).unwrap();

        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/a\", \"crates/b\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/a/Cargo.toml"),
            "[package]\nname = \"aa_pkg\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/b/Cargo.toml"),
            "[package]\nname = \"bb_pkg\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/a/src/lib.rs"),
            "pub fn amount() -> u8 { 1 }\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/b/src/lib.rs"),
            "pub fn amount() -> u8 { 2 }\npub fn total() -> u8 { crate::amount() }\npub fn cross() -> u8 { aa_pkg::amount() }\n",
        )
        .unwrap();

        let snap =
            index_rust_worktree_with_ra_bin(root, "wt-ws-iso", Some("/nonexistent-ra")).unwrap();

        let total_calls: Vec<&SemanticEdge> = snap
            .edges
            .iter()
            .filter(|e| e.from_file == "crates/b/src/lib.rs" && e.from_symbol == "total")
            .collect();
        assert!(
            total_calls
                .iter()
                .any(|e| e.to_file == "crates/b/src/lib.rs" && e.to_symbol == "amount"),
            "crate::amount() in crates/b must resolve to crates/b/src/lib.rs: {total_calls:?}"
        );
        assert!(
            !total_calls
                .iter()
                .any(|e| e.to_file == "crates/a/src/lib.rs"),
            "crate::amount() in crates/b must NEVER point to crates/a/src/lib.rs: {total_calls:?}"
        );

        let cross_calls: Vec<&SemanticEdge> = snap
            .edges
            .iter()
            .filter(|e| e.from_file == "crates/b/src/lib.rs" && e.from_symbol == "cross")
            .collect();
        assert!(
            cross_calls
                .iter()
                .any(|e| e.to_file == "crates/a/src/lib.rs" && e.to_symbol == "amount"),
            "explicit aa_pkg::amount() in crates/b must resolve to crates/a/src/lib.rs: {cross_calls:?}"
        );
    }

    #[test]
    fn cargo_dep_aliases_and_workspace_inheritance_resolve_per_package_without_collision() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        for sub in [
            "crates/provider/src",
            "crates/aliased/src",
            "crates/ws_inherited/src",
            "crates/ws_renamed/src",
            "crates/control/src",
            "crates/unrelated/src",
        ] {
            fs::create_dir_all(root.join(sub)).unwrap();
        }

        fs::write(
            root.join("Cargo.toml"),
            concat!(
                "[workspace]\n",
                "members = [\"crates/provider\", \"crates/aliased\", \"crates/ws_inherited\", \"crates/ws_renamed\", \"crates/control\", \"crates/unrelated\"]\n",
                "resolver = \"2\"\n\n",
                "[workspace.dependencies]\n",
                "ws_shared = { package = \"real_pkg\", path = \"crates/provider\" }\n",
                "real_pkg = { path = \"crates/provider\" }\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("crates/provider/Cargo.toml"),
            "[package]\nname = \"real_pkg\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/provider/src/lib.rs"),
            "pub fn amount() -> u8 { 3 }\n",
        )
        .unwrap();

        fs::write(
            root.join("crates/aliased/Cargo.toml"),
            "[package]\nname = \"aliased_client\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nlocal_alias = { package = \"real_pkg\", path = \"../provider\" }\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/aliased/src/lib.rs"),
            "pub fn aliased_total() -> u8 { local_alias::amount() }\n",
        )
        .unwrap();

        fs::write(
            root.join("crates/ws_inherited/Cargo.toml"),
            "[package]\nname = \"ws_inherited_client\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nws_shared = { workspace = true }\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/ws_inherited/src/lib.rs"),
            "pub fn ws_total() -> u8 { ws_shared::amount() }\n",
        )
        .unwrap();

        fs::write(
            root.join("crates/ws_renamed/Cargo.toml"),
            "[package]\nname = \"ws_renamed_client\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\ncustom_ws = { workspace = true, package = \"real_pkg\" }\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/ws_renamed/src/lib.rs"),
            "pub fn ws_renamed_total() -> u8 { custom_ws::amount() }\n",
        )
        .unwrap();

        fs::write(
            root.join("crates/control/Cargo.toml"),
            "[package]\nname = \"control_client\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nreal_pkg = { path = \"../provider\" }\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/control/src/lib.rs"),
            "pub fn direct_total() -> u8 { real_pkg::amount() }\n",
        )
        .unwrap();

        fs::write(
            root.join("crates/unrelated/Cargo.toml"),
            "[package]\nname = \"local_alias\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/unrelated/src/lib.rs"),
            "pub fn amount() -> u8 { 99 }\n",
        )
        .unwrap();

        let snap =
            index_rust_worktree_with_ra_bin(root, "wt-alias-col", Some("/nonexistent-ra")).unwrap();

        for (from_file, from_sym) in [
            ("crates/aliased/src/lib.rs", "aliased_total"),
            ("crates/ws_inherited/src/lib.rs", "ws_total"),
            ("crates/ws_renamed/src/lib.rs", "ws_renamed_total"),
            ("crates/control/src/lib.rs", "direct_total"),
        ] {
            assert!(
                snap.edges.iter().any(|e| {
                    e.kind == EdgeKind::Calls
                        && e.from_file == from_file
                        && e.from_symbol == from_sym
                        && e.to_file == "crates/provider/src/lib.rs"
                        && e.to_symbol == "amount"
                }),
                "expected {from_file}::{from_sym} -> crates/provider/src/lib.rs::amount, got: {:?}",
                snap.edges
            );
        }

        let bad_edges: Vec<&SemanticEdge> = snap
            .edges
            .iter()
            .filter(|e| e.to_file == "crates/unrelated/src/lib.rs")
            .collect();
        assert!(
            bad_edges.is_empty(),
            "unrelated package sharing alias name must receive zero edges, got: {bad_edges:?}"
        );
    }

    #[test]
    fn extern_crate_aliases_resolve_across_root_and_submodules_without_collision() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        for sub in [
            "crates/provider/src",
            "crates/legacy/src",
            "crates/control/src",
            "crates/ext_only/src",
            "crates/unrelated/src",
        ] {
            fs::create_dir_all(root.join(sub)).unwrap();
        }

        fs::write(
            root.join("Cargo.toml"),
            concat!(
                "[workspace]\n",
                "members = [\"crates/provider\", \"crates/legacy\", \"crates/control\", \"crates/ext_only\", \"crates/unrelated\"]\n",
                "resolver = \"3\"\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("crates/provider/Cargo.toml"),
            "[package]\nname = \"provider\"\nversion = \"0.1.0\"\nedition = \"2015\"\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/provider/src/lib.rs"),
            "pub fn amount() -> u8 { 7 }\n",
        )
        .unwrap();

        fs::write(
            root.join("crates/legacy/Cargo.toml"),
            "[package]\nname = \"legacy_client\"\nversion = \"0.1.0\"\nedition = \"2015\"\n[dependencies]\nprovider = { path = \"../provider\" }\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/legacy/src/lib.rs"),
            concat!(
                "extern crate provider as local_alias;\n",
                "pub mod sub;\n",
                "pub fn legacy_total() -> u8 { local_alias::amount() }\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("crates/legacy/src/sub.rs"),
            concat!(
                "pub fn sub_root_path() -> u8 { crate::local_alias::amount() }\n",
                "pub fn sub_bare_alias() -> u8 { local_alias::amount() }\n",
            ),
        )
        .unwrap();

        fs::write(
            root.join("crates/control/Cargo.toml"),
            "[package]\nname = \"control_client\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nprovider = { path = \"../provider\" }\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/control/src/lib.rs"),
            "use provider as local_alias;\npub fn direct_total() -> u8 { local_alias::amount() }\n",
        )
        .unwrap();

        // Package aliasing an external (non-workspace) crate as `local_alias` must NEVER mislink to `crates/unrelated`!
        fs::write(
            root.join("crates/ext_only/Cargo.toml"),
            "[package]\nname = \"ext_only_client\"\nversion = \"0.1.0\"\nedition = \"2015\"\n[dependencies]\nsome_external_crate = \"1.0\"\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/ext_only/src/lib.rs"),
            "extern crate some_external_crate as local_alias;\npub fn ext_call() -> u8 { local_alias::amount() }\n",
        )
        .unwrap();

        fs::write(
            root.join("crates/unrelated/Cargo.toml"),
            "[package]\nname = \"local_alias\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/unrelated/src/lib.rs"),
            "pub fn amount() -> u8 { 99 }\n",
        )
        .unwrap();

        let snap =
            index_rust_worktree_with_ra_bin(root, "wt-ext-crate", Some("/nonexistent-ra")).unwrap();

        for (from_file, from_sym) in [
            ("crates/legacy/src/lib.rs", "legacy_total"),
            ("crates/legacy/src/sub.rs", "sub_root_path"),
            ("crates/legacy/src/sub.rs", "sub_bare_alias"),
            ("crates/control/src/lib.rs", "direct_total"),
        ] {
            assert!(
                snap.edges.iter().any(|e| {
                    e.kind == EdgeKind::Calls
                        && e.from_file == from_file
                        && e.from_symbol == from_sym
                        && e.to_file == "crates/provider/src/lib.rs"
                        && e.to_symbol == "amount"
                }),
                "expected {from_file}::{from_sym} -> crates/provider/src/lib.rs::amount, got: {:?}",
                snap.edges
            );
        }

        let bad_edges: Vec<&SemanticEdge> = snap
            .edges
            .iter()
            .filter(|e| e.to_file == "crates/unrelated/src/lib.rs")
            .collect();
        assert!(
            bad_edges.is_empty(),
            "unrelated package sharing extern crate alias name must receive zero edges, got: {bad_edges:?}"
        );
    }

    #[test]
    fn inline_modules_and_functions_isolate_same_name_aliases_without_collision() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        for sub in [
            "crates/alpha/src",
            "crates/beta/src",
            "crates/local/src",
            "crates/client/src",
        ] {
            fs::create_dir_all(root.join(sub)).unwrap();
        }

        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/alpha\", \"crates/beta\", \"crates/local\", \"crates/client\"]\nresolver = \"3\"\n",
        )
        .unwrap();
        for (pkg, val) in [("alpha", 7), ("beta", 11), ("local", 99)] {
            fs::write(
                root.join(format!("crates/{pkg}/Cargo.toml")),
                format!("[package]\nname = \"{pkg}\"\nversion = \"0.1.0\"\nedition = \"2015\"\n"),
            )
            .unwrap();
            fs::write(
                root.join(format!("crates/{pkg}/src/lib.rs")),
                format!("pub fn amount() -> u8 {{ {val} }}\n"),
            )
            .unwrap();
        }
        fs::write(
            root.join("crates/client/Cargo.toml"),
            concat!(
                "[package]\nname = \"alias_scope_check\"\nversion = \"0.1.0\"\nedition = \"2015\"\n",
                "[dependencies]\nalpha = { path = \"../alpha\" }\nbeta = { path = \"../beta\" }\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("crates/client/src/lib.rs"),
            concat!(
                "mod left {\n",
                "    extern crate alpha as local;\n",
                "    pub fn first() -> u8 { local::amount() }\n",
                "}\n",
                "mod right {\n",
                "    extern crate beta as local;\n",
                "    pub fn second() -> u8 { local::amount() }\n",
                "}\n",
                "mod use_left {\n",
                "    use alpha as local;\n",
                "    pub fn third() -> u8 { local::amount() }\n",
                "}\n",
                "mod use_right {\n",
                "    use beta as local;\n",
                "    pub fn fourth() -> u8 { local::amount() }\n",
                "}\n",
                "pub fn fn_scoped_a() -> u8 {\n",
                "    use alpha as local;\n",
                "    local::amount()\n",
                "}\n",
                "pub fn fn_scoped_b() -> u8 {\n",
                "    use beta as local;\n",
                "    local::amount()\n",
                "}\n",
            ),
        )
        .unwrap();

        let snap =
            index_rust_worktree_with_ra_bin(root, "wt-inline-mod-alias", Some("/nonexistent-ra"))
                .unwrap();

        let calls_from = |sym: &str| -> Vec<&str> {
            snap.edges
                .iter()
                .filter(|e| {
                    e.kind == EdgeKind::Calls
                        && e.from_file == "crates/client/src/lib.rs"
                        && e.from_symbol == sym
                })
                .map(|e| e.to_file.as_str())
                .collect()
        };

        for sym in ["first", "third", "fn_scoped_a"] {
            assert_eq!(
                calls_from(sym),
                vec!["crates/alpha/src/lib.rs"],
                "{sym} must resolve exclusively to alpha"
            );
        }
        for sym in ["second", "fourth", "fn_scoped_b"] {
            assert_eq!(
                calls_from(sym),
                vec!["crates/beta/src/lib.rs"],
                "{sym} must resolve exclusively to beta"
            );
        }
        assert!(
            !snap
                .edges
                .iter()
                .any(|e| e.to_file == "crates/local/src/lib.rs"),
            "colliding unrelated `local` package must receive zero edges: {:?}",
            snap.edges
        );
    }

    #[test]
    fn cargo_custom_lib_and_bin_paths_resolve_cross_crate_and_submodule_calls() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("crates/standard/src")).unwrap();
        fs::create_dir_all(root.join("crates/custom/library")).unwrap();
        fs::create_dir_all(root.join("crates/client/src")).unwrap();
        fs::create_dir_all(root.join("crates/client/cmd")).unwrap();

        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/standard\", \"crates/custom\", \"crates/client\"]\nresolver = \"3\"\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/standard/Cargo.toml"),
            "[package]\nname = \"standard_provider\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/standard/src/lib.rs"),
            "pub fn amount() -> u8 { 7 }\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/custom/Cargo.toml"),
            "[package]\nname = \"custom_provider\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[lib]\npath = \"library/entry.rs\"\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/custom/library/entry.rs"),
            "pub mod sub;\npub fn amount() -> u8 { sub::helper() }\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/custom/library/sub.rs"),
            "pub fn helper() -> u8 { 11 }\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/client/Cargo.toml"),
            concat!(
                "[package]\nname = \"layout_client\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
                "[[bin]]\nname = \"runner\"\npath = \"cmd/main.rs\"\n",
                "[dependencies]\n",
                "standard_provider = { path = \"../standard\" }\n",
                "custom_provider = { path = \"../custom\" }\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("crates/client/src/lib.rs"),
            concat!(
                "pub fn standard_amount() -> u8 { standard_provider::amount() }\n",
                "pub fn custom_amount() -> u8 { custom_provider::amount() }\n",
                "pub fn custom_sub() -> u8 { custom_provider::sub::helper() }\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("crates/client/cmd/main.rs"),
            concat!(
                "mod args;\n",
                "fn main() { let _ = (args::flag(), custom_provider::amount()); }\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("crates/client/cmd/args.rs"),
            "pub fn flag() -> bool { true }\n",
        )
        .unwrap();

        let snap =
            index_rust_worktree_with_ra_bin(root, "wt-custom-layout", Some("/nonexistent-ra"))
                .unwrap();

        let has_call = |from_file: &str, from_sym: &str, to_file: &str, to_sym: &str| {
            snap.edges.iter().any(|e| {
                e.kind == EdgeKind::Calls
                    && e.from_file == from_file
                    && e.from_symbol == from_sym
                    && e.to_file == to_file
                    && e.to_symbol == to_sym
            })
        };

        assert!(
            has_call(
                "crates/client/src/lib.rs",
                "standard_amount",
                "crates/standard/src/lib.rs",
                "amount"
            ),
            "edges: {:?}",
            snap.edges
        );
        assert!(
            has_call(
                "crates/client/src/lib.rs",
                "custom_amount",
                "crates/custom/library/entry.rs",
                "amount"
            ),
            "custom [lib].path caller missing: {:?}",
            snap.edges
        );
        assert!(
            has_call(
                "crates/client/src/lib.rs",
                "custom_sub",
                "crates/custom/library/sub.rs",
                "helper"
            ),
            "custom [lib].path submodule caller missing: {:?}",
            snap.edges
        );
        assert!(
            has_call(
                "crates/custom/library/entry.rs",
                "amount",
                "crates/custom/library/sub.rs",
                "helper"
            ),
            "intra-crate custom [lib].path submodule call missing: {:?}",
            snap.edges
        );
        assert!(
            has_call(
                "crates/client/cmd/main.rs",
                "main",
                "crates/custom/library/entry.rs",
                "amount"
            ),
            "custom [[bin]].path cross-crate call missing: {:?}",
            snap.edges
        );
        assert!(
            has_call(
                "crates/client/cmd/main.rs",
                "main",
                "crates/client/cmd/args.rs",
                "flag"
            ),
            "custom [[bin]].path sibling submodule call missing: {:?}",
            snap.edges
        );
    }

    #[test]
    fn ref_bloom_contains_inserted_hashes_with_low_false_positive_rate_and_bounded_size() {
        fn splitmix(state: &mut u64) -> u64 {
            *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = *state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        let mut st = 42u64;
        let inserted: Vec<u64> = (0..1_000).map(|_| splitmix(&mut st)).collect();
        let bloom = RefBloom::from_hashes(inserted.clone());
        assert!(inserted.iter().all(|h| bloom.contains_hash(*h)));
        let fp = (0..20_000)
            .filter(|_| bloom.contains_hash(splitmix(&mut st)))
            .count();
        assert!(fp < 400, "false positive rate too high: {fp}/20000");

        assert_eq!(RefBloom::from_hashes(vec![]).bit_len(), 512);
        assert_eq!(RefBloom::from_hashes(vec![1, 2, 3]).bit_len(), 512);
        assert_eq!(RefBloom::from_hashes(vec![7; 5_000]).bit_len(), 512);
        let many: Vec<u64> = (0..1_000_000u64)
            .map(|i| i.wrapping_mul(0x9E37_79B9))
            .collect();
        assert_eq!(RefBloom::from_hashes(many).bit_len(), 65_536);
        let mid: Vec<u64> = (0..100u64)
            .map(|i| i.wrapping_mul(0x9E37_79B9_7F4A_7C15))
            .collect();
        assert_eq!(RefBloom::from_hashes(mid).bit_len(), 2_048);
    }

    #[test]
    fn delta_marks_only_files_referencing_added_or_removed_definition_names() {
        let dir = tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"delta_fix\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        let mut lib = String::new();
        for name in ["big", "a", "user"] {
            lib.push_str(&format!("pub mod {name};\n"));
        }
        for i in 0..30 {
            lib.push_str(&format!("pub mod filler_{i:02};\n"));
            fs::write(
                root.join(format!("src/filler_{i:02}.rs")),
                format!("pub fn filler_fn_{i:02}() -> i32 {{ {i} }}\n"),
            )
            .unwrap();
        }
        fs::write(root.join("src/lib.rs"), lib).unwrap();
        let mut big = String::from("pub fn big_caller() {\n");
        for i in 0..650 {
            big.push_str(&format!("    distinct_callee_{i:04}();\n"));
        }
        big.push_str("}\n");
        fs::write(root.join("src/big.rs"), big).unwrap();
        fs::write(root.join("src/a.rs"), "pub fn alpha() {}\n").unwrap();
        fs::write(
            root.join("src/user.rs"),
            "pub fn use_it() {\n    brand_new_helper();\n}\n",
        )
        .unwrap();

        // Parallel full builds can evict entries from the shared two-worktree tracker.
        let tracker = RustWorkspaceTracker::default();
        let worktree_id = "wt-delta-prec";
        let ra_override = Some("/nonexistent-ra");
        let snap = run_on_semantic_pool(|| {
            index_rust_worktree_with_ra_bin_inner(&root, worktree_id, ra_override, &tracker)
        })
        .unwrap();
        let (cfg, tree0) = compute_rust_stamps(&root);
        let index_delta = |prev: &str, new: &str| {
            run_on_semantic_pool(|| {
                try_index_rust_worktree_delta_inner(
                    &root,
                    worktree_id,
                    &cfg,
                    prev,
                    new,
                    ra_override,
                    &tracker,
                )
            })
            .unwrap()
        };
        assert_eq!(snap.tree_stamp, tree0);
        assert!(
            !snap
                .edges
                .iter()
                .any(|e| e.from_file == "src/user.rs" && e.to_symbol == "brand_new_helper")
        );

        fs::write(
            root.join("src/a.rs"),
            "pub fn alpha() {}\npub fn brand_new_helper() {}\n",
        )
        .unwrap();
        let (_, tree1) = compute_rust_stamps(&root);
        assert_ne!(tree0, tree1);
        let delta = index_delta(&tree0, &tree1).expect("delta path must be taken");
        assert!(delta.dirty_files.iter().any(|f| f == "src/a.rs"));
        assert!(delta.dirty_files.iter().any(|f| f == "src/user.rs"));
        assert!(
            !delta.dirty_files.iter().any(|f| f == "src/big.rs"),
            "dirty: {:?}",
            delta.dirty_files
        );
        assert!(
            delta.dirty_files.len() <= 3,
            "dirty: {:?}",
            delta.dirty_files
        );
        assert!(
            delta
                .edges
                .iter()
                .any(|e| e.from_file == "src/user.rs" && e.to_symbol == "brand_new_helper"),
            "edges: {:?}",
            delta.edges
        );

        fs::write(root.join("src/a.rs"), "pub fn alpha() {}\n").unwrap();
        let (_, tree2) = compute_rust_stamps(&root);
        assert_eq!(tree0, tree2);
        let delta2 = index_delta(&tree1, &tree2).expect("second delta path must be taken");
        assert!(delta2.dirty_files.iter().any(|f| f == "src/user.rs"));
        assert!(!delta2.dirty_files.iter().any(|f| f == "src/big.rs"));
        assert!(
            !delta2
                .edges
                .iter()
                .any(|e| e.from_file == "src/user.rs" && e.to_symbol == "brand_new_helper"),
            "edge must be gone: {:?}",
            delta2.edges
        );
    }

    #[test]
    fn busy_semantic_pool_does_not_starve_global_rayon_pool() {
        use std::sync::atomic::{AtomicBool, Ordering as AtOrd};
        let started = Arc::new(AtomicBool::new(false));
        let started_bg = Arc::clone(&started);
        let bg = std::thread::spawn(move || {
            run_on_semantic_pool(|| {
                started_bg.store(true, AtOrd::Release);
                let workers = semantic_pool().current_num_threads();
                (0..workers * 40).into_par_iter().for_each(|_| {
                    std::thread::sleep(std::time::Duration::from_millis(25));
                });
            })
        });
        while !started.load(AtOrd::Acquire) {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
        let t0 = std::time::Instant::now();
        let sum: u64 = (0..10_000u64).into_par_iter().map(|x| x % 7).sum();
        let elapsed = t0.elapsed();
        assert!(sum > 0);
        assert!(
            elapsed < std::time::Duration::from_millis(300),
            "global-pool job starved by semantic build: {elapsed:?}"
        );
        bg.join().unwrap();
    }

    #[test]
    fn semantic_indexing_is_dispatched_to_dedicated_pool() {
        let names: Vec<String> = run_on_semantic_pool(|| {
            (0..64usize)
                .into_par_iter()
                .map(|_| std::thread::current().name().unwrap_or("").to_string())
                .collect()
        });
        assert!(
            names.iter().all(|n| n.starts_with("olem-semantic-")),
            "{names:?}"
        );

        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"pool_fix\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/lib.rs"), "pub fn one() -> i32 { 1 }\n").unwrap();
        let before = crate::semantic_pool_install_count();
        index_rust_worktree_with_ra_bin(root, "wt-pool", Some("/nonexistent-ra")).unwrap();
        assert!(crate::semantic_pool_install_count() > before);
    }

    #[test]
    fn self_calls_resolve_to_same_owner_methods_in_same_and_split_impl_files() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"self_calls\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            root.join("src/lib.rs"),
            "pub mod other;\npub struct S { items: Vec<i32> }\npub struct T;\nimpl S {\n    fn a(&self) { self.b(); Self::c(); self.items.push(1); self.d(); }\n    fn b(&self) {}\n    fn c() {}\n    fn push(&self, _x: i32) {}\n}\nimpl T {\n    fn b(&self) {}\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/other.rs"),
            "use crate::S;\nimpl S {\n    pub fn d(&self) {}\n}\n",
        )
        .unwrap();
        let snap = index_rust_worktree_with_ra_bin(root, "wt-self-calls", Some("/nonexistent-ra"))
            .unwrap();
        let from_a: Vec<&SemanticEdge> = snap
            .edges
            .iter()
            .filter(|e| e.from_symbol == "S::a" && e.kind == EdgeKind::Calls)
            .collect();
        let has = |to_file: &str, to_sym: &str| {
            from_a
                .iter()
                .any(|e| e.to_file == to_file && e.to_symbol == to_sym)
        };
        assert!(has("src/lib.rs", "S::b"), "{from_a:?}");
        assert!(has("src/lib.rs", "S::c"), "{from_a:?}");
        assert!(!has("src/lib.rs", "T::b"), "{from_a:?}");
        assert!(!has("src/lib.rs", "S::push"), "{from_a:?}");
        assert!(has("src/other.rs", "S::d"), "{from_a:?}");
    }

    #[test]
    fn delta_succeeds_when_adding_and_deleting_rust_module_files() {
        let dir = tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"delta_add_del\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            root.join("src/lib.rs"),
            "pub mod caller;\npub mod untouched;\n",
        )
        .unwrap();
        fs::write(
            root.join("src/caller.rs"),
            "pub fn invoke() -> i32 { added_mod_helper() }\n",
        )
        .unwrap();
        fs::write(
            root.join("src/untouched.rs"),
            "pub fn steady() -> i32 { 7 }\n",
        )
        .unwrap();

        let tracker = RustWorkspaceTracker::default();
        let ra_override = Some("/nonexistent-ra");
        let worktree_id = "wt-delta-add-del";
        let snap = run_on_semantic_pool(|| {
            index_rust_worktree_with_ra_bin_inner(&root, worktree_id, ra_override, &tracker)
        })
        .unwrap();
        let (cfg0, tree0) = compute_rust_stamps(&root);
        assert_eq!(snap.config_hash, cfg0);
        assert_eq!(snap.tree_stamp, tree0);

        // 1. Add a brand-new `.rs` module file without changing Cargo.toml or target roots
        fs::write(
            root.join("src/new_mod.rs"),
            "pub fn added_mod_helper() -> i32 { 42 }\n",
        )
        .unwrap();
        let (cfg1, tree1) = compute_rust_stamps(&root);
        assert_eq!(cfg0, cfg1);
        assert_ne!(tree0, tree1);

        let delta_add = run_on_semantic_pool(|| {
            try_index_rust_worktree_delta_inner(
                &root,
                worktree_id,
                &cfg1,
                &tree0,
                &tree1,
                ra_override,
                &tracker,
            )
        })
        .unwrap()
        .expect("adding a new .rs module file must take incremental delta path");
        assert!(
            delta_add.dirty_files.iter().any(|f| f == "src/new_mod.rs"),
            "dirty_files: {:?}",
            delta_add.dirty_files
        );
        assert!(
            delta_add.dirty_files.iter().any(|f| f == "src/caller.rs"),
            "dirty_files: {:?}",
            delta_add.dirty_files
        );
        assert!(
            !delta_add.dirty_files.iter().any(|f| f == "src/untouched.rs"),
            "dirty_files: {:?}",
            delta_add.dirty_files
        );
        assert!(delta_add.removed_files.is_empty());
        assert!(
            delta_add
                .exports
                .iter()
                .any(|e| e.file == "src/new_mod.rs" && e.symbol == "added_mod_helper"),
            "exports: {:?}",
            delta_add.exports
        );
        assert!(
            delta_add.edges.iter().any(|e| {
                e.from_file == "src/caller.rs"
                    && e.to_file == "src/new_mod.rs"
                    && e.to_symbol == "added_mod_helper"
            }),
            "edges: {:?}",
            delta_add.edges
        );

        // 2. Delete the module file and confirm incremental delta succeeds
        fs::remove_file(root.join("src/new_mod.rs")).unwrap();
        let (cfg2, tree2) = compute_rust_stamps(&root);
        assert_eq!(cfg0, cfg2);
        assert_eq!(tree0, tree2);

        let delta_del = run_on_semantic_pool(|| {
            try_index_rust_worktree_delta_inner(
                &root,
                worktree_id,
                &cfg2,
                &tree1,
                &tree2,
                ra_override,
                &tracker,
            )
        })
        .unwrap()
        .expect("deleting an existing .rs module file must take incremental delta path");
        assert_eq!(delta_del.removed_files, vec!["src/new_mod.rs".to_string()]);
        assert!(
            delta_del.dirty_files.iter().any(|f| f == "src/caller.rs"),
            "dirty_files: {:?}",
            delta_del.dirty_files
        );
        assert!(
            !delta_del.dirty_files.iter().any(|f| f == "src/untouched.rs"),
            "dirty_files: {:?}",
            delta_del.dirty_files
        );
        assert!(
            !delta_del
                .edges
                .iter()
                .any(|e| e.to_file == "src/new_mod.rs"),
            "edges: {:?}",
            delta_del.edges
        );

        // 3. Adding `src/main.rs` alters `has_src_main` in `pkg_layout_key` -> must fall back safely
        fs::write(root.join("src/main.rs"), "fn main() {}\n").unwrap();
        let (cfg3, tree3) = compute_rust_stamps(&root);
        let delta_layout = run_on_semantic_pool(|| {
            try_index_rust_worktree_delta_inner(
                &root,
                worktree_id,
                &cfg3,
                &tree2,
                &tree3,
                ra_override,
                &tracker,
            )
        })
        .unwrap();
        assert!(
            delta_layout.is_none(),
            "adding target root src/main.rs must change pkg_layout_key and fall back to full index"
        );
    }

    #[test]
    fn rust_workspace_tracker_retains_eight_worktrees() {
        let tracker = RustWorkspaceTracker::default();
        let ra_override = Some("/nonexistent-ra");
        let dirs: Vec<_> = (0..9).map(|_| tempdir().unwrap()).collect();
        for (i, d) in dirs.iter().enumerate() {
            let root = fs::canonicalize(d.path()).unwrap();
            fs::create_dir_all(root.join("src")).unwrap();
            fs::write(
                root.join("Cargo.toml"),
                format!("[package]\nname = \"cap_{i}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
            )
            .unwrap();
            fs::write(root.join("src/lib.rs"), format!("pub fn f_{i}() {{}}\n")).unwrap();
            run_on_semantic_pool(|| {
                index_rust_worktree_with_ra_bin_inner(
                    &root,
                    &format!("wt-cap-{i}"),
                    ra_override,
                    &tracker,
                )
            })
            .unwrap();
            if i < 8 {
                assert_eq!(tracker.lock().unwrap().len(), i + 1);
            }
        }
        let guard = tracker.lock().unwrap();
        assert_eq!(guard.len(), 8);
        assert!(!guard.iter().any(|st| st.worktree_id == "wt-cap-0"));
        for i in 1..9 {
            assert!(guard.iter().any(|st| st.worktree_id == format!("wt-cap-{i}")));
        }
    }

    #[test]
    fn rust_stamp_memo_reuses_hashes_and_invalidates_on_epoch_bump() {
        let dir = tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"memo_rs\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        let mut lib = String::new();
        for i in 0..260 {
            lib.push_str(&format!("pub mod m_{i:03};\n"));
            fs::write(
                root.join(format!("src/m_{i:03}.rs")),
                format!("pub fn f_{i:03}() -> i32 {{ {i} }}\n"),
            )
            .unwrap();
        }
        fs::write(root.join("src/lib.rs"), lib).unwrap();

        let (_, cfg0, tree0, mut prev_hashes) =
            get_or_compute_rust_stamps(&root, RustStampLookupMode::ComputeStamps);
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            let mut reused_on_zero_events = false;
            for _ in 0..10 {
                let (_, cfg1, tree1, next_hashes) =
                    get_or_compute_rust_stamps(&root, RustStampLookupMode::ComputeStamps);
                assert_eq!((cfg0.as_str(), tree0.as_str()), (cfg1.as_str(), tree1.as_str()));
                if Arc::ptr_eq(&prev_hashes, &next_hashes) {
                    reused_on_zero_events = true;
                    break;
                }
                prev_hashes = next_hashes;
                std::thread::sleep(Duration::from_millis(15));
            }
            assert!(
                reused_on_zero_events,
                "expected fswatch zero-event stamp memo Arc reuse on unchanged 260-file repo"
            );
        }

        // Full index immediately after compute_rust_stamps must reuse memoized hashes
        let (_, _, _, stamp_hashes) =
            get_or_compute_rust_stamps(&root, RustStampLookupMode::ComputeStamps);
        let (_, cfg_full, tree_full, full_hashes) =
            get_or_compute_rust_stamps(&root, RustStampLookupMode::FullIndex);
        assert_eq!((cfg0.as_str(), tree0.as_str()), (cfg_full.as_str(), tree_full.as_str()));
        if !Arc::ptr_eq(&stamp_hashes, &full_hashes) {
            // Retry once if a concurrent test thread bumped global walk epoch between the two calls
            let (_, _, _, s2) =
                get_or_compute_rust_stamps(&root, RustStampLookupMode::ComputeStamps);
            let (_, _, _, f2) = get_or_compute_rust_stamps(&root, RustStampLookupMode::FullIndex);
            assert!(
                Arc::ptr_eq(&s2, &f2),
                "expected FullIndex right after ComputeStamps to reuse memoized hashes Arc"
            );
        }

        let tracker = RustWorkspaceTracker::default();
        let snap = run_on_semantic_pool(|| {
            index_rust_worktree_with_ra_bin_inner(
                &root,
                "wt-memo-rs",
                Some("/nonexistent-ra"),
                &tracker,
            )
        })
        .unwrap();
        assert_eq!(snap.tree_stamp, tree0);

        // Edit file + invalidate walk epoch -> immediate 0ms invalidation & delta memo reuse
        fs::write(root.join("src/m_000.rs"), "pub fn f_000() -> i32 { 999 }\n").unwrap();
        crate::search::invalidate_walk_cache_for_root(&root);
        let (_, cfg2, tree2, hashes2) =
            get_or_compute_rust_stamps(&root, RustStampLookupMode::ComputeStamps);
        assert_eq!(cfg0, cfg2);
        assert_ne!(tree0, tree2);
        assert!(!Arc::ptr_eq(&prev_hashes, &hashes2));

        let (_, _, _, delta_hashes) = get_or_compute_rust_stamps(
            &root,
            RustStampLookupMode::DeltaExpected {
                expected_cfg: &cfg2,
                expected_tree: &tree2,
            },
        );
        if !Arc::ptr_eq(&hashes2, &delta_hashes) {
            let (_, _, _, s2) =
                get_or_compute_rust_stamps(&root, RustStampLookupMode::ComputeStamps);
            let (_, _, _, d2) = get_or_compute_rust_stamps(
                &root,
                RustStampLookupMode::DeltaExpected {
                    expected_cfg: &cfg2,
                    expected_tree: &tree2,
                },
            );
            assert!(
                Arc::ptr_eq(&s2, &d2),
                "expected DeltaExpected right after ComputeStamps to reuse memoized hashes Arc"
            );
        }

        let delta = run_on_semantic_pool(|| {
            try_index_rust_worktree_delta_inner(
                &root,
                "wt-memo-rs",
                &cfg2,
                &tree0,
                &tree2,
                Some("/nonexistent-ra"),
                &tracker,
            )
        })
        .unwrap()
        .expect("delta should succeed after edit");
        assert!(delta.dirty_files.iter().any(|f| f == "src/m_000.rs"));
    }
}
