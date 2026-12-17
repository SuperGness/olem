use anyhow::Result;
use olem_proto::RwLock;
use olem_proto::{
    DecodedFile, EdgeKind, EdgeSource, ExportedSymbolSig, GrammarId, SemanticDeltaUpdate,
    SemanticEdge, SemanticIndexSnapshot, symbol_tail_name,
};
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use tree_sitter::Node;

use crate::grammars::parse_tree;
use crate::scip_wire::extract_edges_from_scip;
use crate::search::{cached_file_blake3, collect_walk_files_cached, load_cached_search_text};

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

#[derive(Debug, Clone)]
struct CompactRustDef {
    sub_mod: Option<Box<str>>,
    name: Box<str>,
    qualified: Option<Box<str>>,
    line: u32,
    kind: RustItemKind,
    is_pub: bool,
}

impl CompactRustDef {
    #[inline]
    fn qualified_str(&self) -> &str {
        self.qualified.as_deref().unwrap_or(&self.name)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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
    receiver_type: Option<String>,
}

type RustTraitImpl = (String, String, String, usize, Vec<(String, usize)>);

fn normalize_sig(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Bump whenever Rust semantic resolution rules change so stale SQLite snapshots invalidate.
pub const RUST_SEMANTIC_ANALYZER_VERSION: &str = "rust-sem-v14";

static SEMANTIC_POOL_INSTALLS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Executes semantic indexing directly on the shared global Rayon pool (avoiding duplicate
/// N-core thread-pool oversubscription alongside `search.rs` and `WalkParallel`).
pub(crate) fn run_on_semantic_pool<R: Send>(f: impl FnOnce() -> R + Send) -> R {
    SEMANTIC_POOL_INSTALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    f()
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

type RustWalkAndStamps = (
    Arc<Vec<crate::search::WalkedFileEntry>>,
    String,
    String,
    Arc<HashMap<String, [u8; 32]>>,
);

fn compute_rust_walk_and_stamps(canon_root: &Path) -> RustWalkAndStamps {
    let walked = collect_walk_files_cached(canon_root).unwrap_or_default();
    let (config_hash, tree_stamp, hashes) = rust_stamps_from_walk(canon_root, &walked);
    (walked, config_hash, tree_stamp, Arc::new(hashes))
}

fn compute_rust_stamps_inner(root: &Path) -> (String, String) {
    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let (_, cfg, tree, _) = compute_rust_walk_and_stamps(&canon_root);
    (cfg, tree)
}

pub(crate) fn rust_stamps_from_walk(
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

    let io_bucket = olem_proto::current_disk_io_bucket();
    let rs_hashes: Vec<(&str, Option<[u8; 32]>)> = rs_files
        .par_iter()
        .map(|&(rel, path)| {
            let _io_guard = olem_proto::attach_disk_io_bucket(io_bucket.clone());
            (rel, cached_file_blake3(path))
        })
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

#[derive(Default, Clone)]
struct MiniDepEntry {
    package: Option<String>,
    path: Option<String>,
    workspace: bool,
}

#[derive(Default)]
struct MiniTargetEntry {
    tag: &'static str,
    name: Option<String>,
    path: Option<String>,
}

#[derive(Default)]
struct MiniCargoManifest {
    has_package: bool,
    package_name: Option<String>,
    autolib: bool,
    autobins: bool,
    autotests: bool,
    autoexamples: bool,
    autobenches: bool,
    has_lib_section: bool,
    lib_name: Option<String>,
    lib_path: Option<String>,
    explicit_targets: Vec<MiniTargetEntry>,
    has_workspace_deps: bool,
    workspace_deps: HashMap<String, MiniDepEntry>,
    has_normal_deps_table: bool,
    normal_deps: HashMap<String, MiniDepEntry>,
    has_dev_deps_table: bool,
    dev_deps: HashMap<String, MiniDepEntry>,
}

fn scan_toml_unquoted(s: &str, mut f: impl FnMut(usize, char, i32) -> bool) -> i32 {
    let (mut in_s, mut in_d, mut esc, mut depth) = (false, false, false, 0i32);
    for (idx, ch) in s.char_indices() {
        if esc {
            esc = false;
            continue;
        }
        match ch {
            '\\' if in_d => esc = true,
            '"' if !in_s => in_d = !in_d,
            '\'' if !in_d => in_s = !in_s,
            _ if in_s || in_d => {}
            '{' | '[' => {
                if !f(idx, ch, depth) {
                    return depth;
                }
                depth += 1;
            }
            '}' | ']' => {
                depth -= 1;
                if !f(idx, ch, depth) {
                    return depth;
                }
            }
            _ => {
                if !f(idx, ch, depth) {
                    return depth;
                }
            }
        }
    }
    depth
}

fn strip_toml_comment(line: &str) -> &str {
    let mut end = line.len();
    scan_toml_unquoted(line, |idx, ch, _| {
        if ch == '#' {
            end = idx;
            return false;
        }
        true
    });
    &line[..end]
}

fn unquote_toml_str(raw: &str) -> Option<String> {
    let s = raw.trim();
    if let Some(inner) = s.strip_prefix('"').and_then(|r| r.strip_suffix('"')) {
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('\\') => out.push('\\'),
                    Some('"') => out.push('"'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => break,
                }
            } else {
                out.push(c);
            }
        }
        return Some(out);
    }
    s.strip_prefix('\'')
        .and_then(|r| r.strip_suffix('\''))
        .map(str::to_string)
}

fn split_toml_top_level(s: &str, delim: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    scan_toml_unquoted(s, |idx, ch, depth| {
        if ch == delim && depth == 0 {
            parts.push(&s[start..idx]);
            start = idx + ch.len_utf8();
        }
        true
    });
    parts.push(&s[start..]);
    parts
}

fn split_kv_line(line: &str) -> Option<(&str, &str)> {
    let mut pos = None;
    scan_toml_unquoted(line, |idx, ch, _| {
        if ch == '=' {
            pos = Some(idx);
            return false;
        }
        true
    });
    pos.map(|idx| (line[..idx].trim(), line[idx + 1..].trim()))
}

fn clean_toml_key(k: &str) -> String {
    unquote_toml_str(k).unwrap_or_else(|| k.trim().to_string())
}

fn apply_dep_field(entry: &mut MiniDepEntry, field: &str, val: &str) {
    match field {
        "package" => entry.package = unquote_toml_str(val),
        "path" => entry.path = unquote_toml_str(val),
        "workspace" => entry.workspace = val.trim() == "true",
        _ => {}
    }
}

fn parse_dep_value(raw: &str) -> MiniDepEntry {
    let mut entry = MiniDepEntry::default();
    if let Some(inner) = raw
        .trim()
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
    {
        for pair in split_toml_top_level(inner, ',') {
            if let Some((k, pv)) = split_kv_line(pair) {
                apply_dep_field(&mut entry, &clean_toml_key(k), pv);
            }
        }
    }
    entry
}

fn parse_mini_cargo_manifest(raw: &str) -> MiniCargoManifest {
    let mut m = MiniCargoManifest {
        autolib: true,
        autobins: true,
        autotests: true,
        autoexamples: true,
        autobenches: true,
        ..MiniCargoManifest::default()
    };

    #[derive(Clone, Copy)]
    enum DepKind {
        Ws,
        Normal,
        Dev,
    }
    enum Sec {
        None,
        Package,
        Lib,
        TargetArr(usize),
        Deps(DepKind, Option<String>),
    }

    let mut sec = Sec::None;
    let lines: Vec<&str> = raw.lines().collect();
    let mut idx = 0usize;
    while idx < lines.len() {
        let mut line = strip_toml_comment(lines[idx]).trim().to_string();
        idx += 1;
        if line.is_empty() {
            continue;
        }
        if !line.starts_with('[') {
            while scan_toml_unquoted(&line, |_, _, _| true) > 0 && idx < lines.len() {
                let next_part = strip_toml_comment(lines[idx]).trim();
                idx += 1;
                if !next_part.is_empty() {
                    line.push(' ');
                    line.push_str(next_part);
                }
            }
        }
        if let Some(arr_hdr) = line.strip_prefix("[[").and_then(|s| s.strip_suffix("]]")) {
            let tag: Option<&'static str> = match arr_hdr.trim() {
                "bin" => Some("bin"),
                "test" => Some("test"),
                "example" => Some("example"),
                "bench" => Some("bench"),
                _ => None,
            };
            sec = match tag {
                Some(tag) => {
                    let pos = m.explicit_targets.len();
                    m.explicit_targets.push(MiniTargetEntry {
                        tag,
                        name: None,
                        path: None,
                    });
                    Sec::TargetArr(pos)
                }
                None => Sec::None,
            };
            continue;
        }
        if let Some(hdr) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let parts: Vec<String> = split_toml_top_level(hdr.trim(), '.')
                .into_iter()
                .map(clean_toml_key)
                .filter(|s| !s.is_empty())
                .collect();
            let refs: Vec<&str> = parts.iter().map(String::as_str).collect();
            sec = match refs.as_slice() {
                ["package"] => {
                    m.has_package = true;
                    Sec::Package
                }
                ["lib"] => {
                    m.has_lib_section = true;
                    Sec::Lib
                }
                ["workspace", "dependencies"] => {
                    m.has_workspace_deps = true;
                    Sec::Deps(DepKind::Ws, None)
                }
                ["workspace", "dependencies", dep] => {
                    m.has_workspace_deps = true;
                    m.workspace_deps.entry((*dep).to_string()).or_default();
                    Sec::Deps(DepKind::Ws, Some((*dep).to_string()))
                }
                ["dependencies"]
                | ["build-dependencies"]
                | ["target", _, "dependencies"]
                | ["target", _, "build-dependencies"] => {
                    m.has_normal_deps_table = true;
                    Sec::Deps(DepKind::Normal, None)
                }
                ["dependencies", dep]
                | ["build-dependencies", dep]
                | ["target", _, "dependencies", dep]
                | ["target", _, "build-dependencies", dep] => {
                    m.has_normal_deps_table = true;
                    m.normal_deps.entry((*dep).to_string()).or_default();
                    Sec::Deps(DepKind::Normal, Some((*dep).to_string()))
                }
                ["dev-dependencies"] | ["target", _, "dev-dependencies"] => {
                    m.has_dev_deps_table = true;
                    Sec::Deps(DepKind::Dev, None)
                }
                ["dev-dependencies", dep] | ["target", _, "dev-dependencies", dep] => {
                    m.has_dev_deps_table = true;
                    m.dev_deps.entry((*dep).to_string()).or_default();
                    Sec::Deps(DepKind::Dev, Some((*dep).to_string()))
                }
                _ => Sec::None,
            };
            continue;
        }

        let Some((raw_k, raw_v)) = split_kv_line(&line) else {
            continue;
        };
        let key_parts: Vec<String> = split_toml_top_level(raw_k, '.')
            .into_iter()
            .map(clean_toml_key)
            .filter(|s| !s.is_empty())
            .collect();
        if key_parts.is_empty() {
            continue;
        }

        match &sec {
            Sec::Package => match key_parts[0].as_str() {
                "name" if key_parts.len() == 1 => m.package_name = unquote_toml_str(raw_v),
                "autolib" => m.autolib = raw_v.trim() != "false",
                "autobins" => m.autobins = raw_v.trim() != "false",
                "autotests" => m.autotests = raw_v.trim() != "false",
                "autoexamples" => m.autoexamples = raw_v.trim() != "false",
                "autobenches" => m.autobenches = raw_v.trim() != "false",
                _ => {}
            },
            Sec::Lib => match key_parts[0].as_str() {
                "name" => m.lib_name = unquote_toml_str(raw_v),
                "path" => m.lib_path = unquote_toml_str(raw_v),
                _ => {}
            },
            Sec::TargetArr(pos) => {
                if let Some(t) = m.explicit_targets.get_mut(*pos) {
                    match key_parts[0].as_str() {
                        "name" => t.name = unquote_toml_str(raw_v),
                        "path" => t.path = unquote_toml_str(raw_v),
                        _ => {}
                    }
                }
            }
            Sec::Deps(kind, sub_dep) => {
                let map = match kind {
                    DepKind::Ws => &mut m.workspace_deps,
                    DepKind::Normal => &mut m.normal_deps,
                    DepKind::Dev => &mut m.dev_deps,
                };
                if let Some(dep) = sub_dep {
                    apply_dep_field(map.entry(dep.clone()).or_default(), &key_parts[0], raw_v);
                } else if key_parts.len() == 1 {
                    map.insert(key_parts[0].clone(), parse_dep_value(raw_v));
                } else {
                    apply_dep_field(
                        map.entry(key_parts[0].clone()).or_default(),
                        &key_parts[1],
                        raw_v,
                    );
                }
            }
            Sec::None => {}
        }
    }
    m
}

fn parse_raw_dep_spec(manifest_dir: &str, dep: &MiniDepEntry) -> RawDepSpec {
    let (resolved_pkg_dir, has_outside_path) = match dep.path.as_deref() {
        Some(p) => match normalize_cargo_rel_path(manifest_dir, p) {
            Some(norm) => (Some(norm), false),
            None => (None, true),
        },
        None => (None, false),
    };
    RawDepSpec {
        explicit_package: dep.package.clone(),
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
        has_normal_deps_table: bool,
        normal_deps: HashMap<String, MiniDepEntry>,
        has_dev_deps_table: bool,
        dev_deps: HashMap<String, MiniDepEntry>,
    }

    let mut ws_deps_list: Vec<(String, HashMap<String, RawDepSpec>)> = Vec::new();
    let mut parsed_pkgs: Vec<ParsedPkgManifest> = Vec::new();

    // Pass 1: parse all Cargo.toml manifests with zero external TOML crate overhead.
    for entry in walked {
        if entry.abs_path.file_name().and_then(|s| s.to_str()) != Some("Cargo.toml") {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&entry.abs_path) else {
            continue;
        };
        let manifest = parse_mini_cargo_manifest(&raw);
        let manifest_dir = cargo_manifest_dir(&entry.rel_path);

        if manifest.has_workspace_deps {
            let mut ws_map = HashMap::new();
            for (dep_key, dep_val) in &manifest.workspace_deps {
                ws_map.insert(dep_key.clone(), parse_raw_dep_spec(&manifest_dir, dep_val));
            }
            ws_deps_list.push((manifest_dir.clone(), ws_map));
        }

        let Some(pkg_name) = manifest.package_name.as_deref() else {
            continue;
        };
        let crate_ident = manifest
            .lib_name
            .as_deref()
            .unwrap_or(pkg_name)
            .replace('-', "_");
        let lib_cand = if let Some(explicit_p) = manifest.lib_path.as_deref() {
            normalize_cargo_rel_path(&manifest_dir, explicit_p)
        } else if manifest.has_lib_section || manifest.autolib {
            normalize_cargo_rel_path(&manifest_dir, "src/lib.rs")
        } else {
            None
        };
        let lib_root_rel = lib_cand.filter(|p| rs_paths.contains(p.as_str()));
        let lib_root_dir = lib_root_rel.as_deref().map(parent_rel_dir);

        let mut explicit_targets = Vec::new();
        for item in &manifest.explicit_targets {
            let t_name_opt = item.name.as_deref();
            let cand_rel = if let Some(rp) = item.path.as_deref() {
                normalize_cargo_rel_path(&manifest_dir, rp)
            } else if item.tag == "bin" && t_name_opt == Some(pkg_name) {
                normalize_cargo_rel_path(&manifest_dir, "src/main.rs")
            } else {
                None
            };
            if let Some(valid_rel) = cand_rel.filter(|p| rs_paths.contains(p.as_str())) {
                let t_name = t_name_opt
                    .map(str::to_string)
                    .unwrap_or_else(|| file_stem_str(&valid_rel));
                explicit_targets.push(RustCargoTarget {
                    unit_id: format!("{manifest_dir}#{}:{t_name}", item.tag),
                    root_dir: parent_rel_dir(&valid_rel),
                    root_file: valid_rel,
                });
            }
        }

        let has_default_main = manifest.autobins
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
            autobins: manifest.autobins,
            autotests: manifest.autotests,
            autoexamples: manifest.autoexamples,
            autobenches: manifest.autobenches,
            has_normal_deps_table: manifest.has_normal_deps_table,
            normal_deps: manifest.normal_deps,
            has_dev_deps_table: manifest.has_dev_deps_table,
            dev_deps: manifest.dev_deps,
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
                             dep_val: &MiniDepEntry,
                             ws_deps: Option<&HashMap<String, RawDepSpec>>|
     -> (String, Option<String>, CargoDepTarget) {
        let extern_ident = dep_key.replace('-', "_");
        let ws_spec = if dep_val.workspace {
            ws_deps.and_then(|m| {
                dep_val
                    .package
                    .as_deref()
                    .and_then(|lp| m.get(lp))
                    .or_else(|| m.get(dep_key))
            })
        } else {
            None
        };
        let effective_explicit_pkg = ws_spec
            .and_then(|s| s.explicit_package.clone())
            .or_else(|| dep_val.package.clone());
        let (resolved_dir_opt, has_outside_path) = if let Some(p) = dep_val.path.as_deref() {
            match normalize_cargo_rel_path(pkg_dir, p) {
                Some(norm) => (Some(norm), false),
                None => (None, true),
            }
        } else if let Some(ws) = ws_spec {
            (ws.resolved_pkg_dir.clone(), ws.has_outside_path)
        } else {
            (None, false)
        };
        let is_renamed =
            dep_val.package.is_some() || ws_spec.is_some_and(|s| s.explicit_package.is_some());

        let target_idx_opt = if has_outside_path {
            None
        } else if let Some(ref dir) = resolved_dir_opt {
            pkg_idx_by_dir.get(dir.as_str()).copied().filter(|&idx| {
                let tp = &parsed_pkgs[idx];
                tp.has_src_lib
                    && effective_explicit_pkg
                        .as_deref()
                        .is_none_or(|ep| ep == tp.package_name)
            })
        } else {
            let lookup_name = effective_explicit_pkg.as_deref().unwrap_or(dep_key);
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

        let has_any_dep_table = p.has_normal_deps_table || p.has_dev_deps_table;
        let mut normal_deps: HashMap<String, CargoDepTarget> = HashMap::new();
        let mut dev_deps: HashMap<String, CargoDepTarget> = HashMap::new();

        for (dep_key, dep_val) in &p.normal_deps {
            let (ident, extra_ident, target) =
                resolve_dep_entry(&p.pkg_dir, dep_key, dep_val, ws_deps);
            if let Some(extra) = extra_ident {
                normal_deps.insert(extra, target.clone());
            }
            normal_deps.insert(ident, target);
        }
        for (dep_key, dep_val) in &p.dev_deps {
            let (ident, extra_ident, target) =
                resolve_dep_entry(&p.pkg_dir, dep_key, dep_val, ws_deps);
            if let Some(extra) = extra_ident {
                dev_deps.insert(extra, target.clone());
            }
            dev_deps.insert(ident, target);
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

struct PreparedRustWorkspace {
    pkg_layout_key: String,
    packages: Vec<RustCargoPkg>,
    units: HashMap<String, (String, String, String)>,
}

fn compute_rust_pkg_layout_key(config_hash: &str, packages: &[RustCargoPkg]) -> String {
    fn feed(h: &mut blake3::Hasher, s: &str) {
        h.update(&(s.len() as u64).to_le_bytes());
        h.update(s.as_bytes());
    }
    let mut h = blake3::Hasher::new();
    feed(&mut h, config_hash);
    h.update(&(packages.len() as u64).to_le_bytes());
    for p in packages {
        feed(&mut h, &p.pkg_dir);
        feed(&mut h, &p.crate_ident);
        h.update(&[
            p.has_src_lib as u8,
            p.has_src_main as u8,
            p.autobins as u8,
            p.autotests as u8,
            p.autoexamples as u8,
            p.autobenches as u8,
            p.lib_root_rel.is_some() as u8,
        ]);
        if let Some(rel) = &p.lib_root_rel {
            feed(&mut h, rel);
        }
        h.update(&(p.explicit_targets.len() as u64).to_le_bytes());
        for t in &p.explicit_targets {
            feed(&mut h, &t.unit_id);
            feed(&mut h, &t.root_file);
            feed(&mut h, &t.root_dir);
        }
    }
    h.finalize().to_hex().to_string()
}

fn prepare_rust_workspace(
    config_hash: &str,
    walked: &[crate::search::WalkedFileEntry],
) -> PreparedRustWorkspace {
    let packages = collect_rust_cargo_pkgs_from_walk(walked);
    let pkg_layout_key = compute_rust_pkg_layout_key(config_hash, &packages);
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
    PreparedRustWorkspace {
        pkg_layout_key,
        packages,
        units,
    }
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
    for (dir_prefix, tag, enabled) in [
        ("src/bin/", "bin", autobins),
        ("tests/", "test", autotests),
        ("examples/", "example", autoexamples),
        ("benches/", "bench", autobenches),
    ] {
        if enabled && let Some(rest) = sub.strip_prefix(dir_prefix) {
            if let Some((top, tail)) = rest.split_once('/') {
                let no_ext = tail.strip_suffix(".rs").unwrap_or(tail);
                let trimmed = no_ext.strip_suffix("/mod").unwrap_or(no_ext);
                let mpath = if trimmed == "main" || trimmed == "mod" || trimmed.is_empty() {
                    "crate".to_string()
                } else {
                    format!("crate::{}", trimmed.replace('/', "::"))
                };
                return (pkg_dir.to_string(), format!("{pkg_dir}#{tag}:{top}"), mpath);
            }
            let tname = rest.strip_suffix(".rs").unwrap_or(rest);
            return (
                pkg_dir.to_string(),
                format!("{pkg_dir}#{tag}:{tname}"),
                "crate".to_string(),
            );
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
    let cut = slice
        .find(['{', ';'])
        .unwrap_or(slice.len())
        .min(slice.len());
    let mut bounded = &slice[..cut];
    if bounded.len() > 256 {
        let mut end = 256;
        while end > 0 && !bounded.is_char_boundary(end) {
            end -= 1;
        }
        bounded = &bounded[..end];
    }
    normalize_sig(bounded)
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
    let mut defs = Vec::new();
    let mut imports = Vec::new();
    let mut trait_impls: Vec<RustTraitImpl> = Vec::new();
    let mut calls: Vec<RustCallSite> = Vec::new();
    let mut exports: Vec<ExportedSymbolSig> = Vec::new();

    let Some(tree) = parse_tree(GrammarId::Rust, source) else {
        return (defs, imports, trait_impls, calls, exports);
    };

    #[derive(Clone, Copy)]
    enum OwnerExportCtx<'a> {
        Free,
        TraitDef { name: &'a str, is_pub: bool },
        InherentImpl { owner: &'a str },
        TraitImpl { owner: &'a str, trait_sig: &'a str },
    }

    impl<'a> OwnerExportCtx<'a> {
        fn owner_type(self) -> Option<&'a str> {
            match self {
                Self::Free => None,
                Self::TraitDef { name, .. } => Some(name),
                Self::InherentImpl { owner } | Self::TraitImpl { owner, .. } => Some(owner),
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_defs(
        node: Node<'_>,
        rel_for_exports: Option<&str>,
        file_mod_path: &str,
        module_path: &str,
        source: &str,
        owner_ctx: OwnerExportCtx<'_>,
        defs: &mut Vec<CompactRustDef>,
        imports: &mut Vec<RustImport>,
        trait_impls: &mut Vec<RustTraitImpl>,
        exports: &mut Vec<ExportedSymbolSig>,
    ) {
        let kind = node.kind();
        let owner_type = owner_ctx.owner_type();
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
                    // Private inherent methods inside `impl Struct` are NOT public exports!
                    let (is_pub, export_sym) = match owner_ctx {
                        OwnerExportCtx::Free => {
                            (has_pub_visibility(node, source), name.to_string())
                        }
                        OwnerExportCtx::TraitDef { name: tr, is_pub } => {
                            (is_pub, format!("{tr}::{name}"))
                        }
                        OwnerExportCtx::InherentImpl { owner } => {
                            (has_pub_visibility(node, source), format!("{owner}::{name}"))
                        }
                        OwnerExportCtx::TraitImpl { owner, trait_sig } => {
                            let clean_trait = normalize_sig(trait_sig);
                            (true, format!("<{owner} as {clean_trait}>::{name}"))
                        }
                    };
                    let line_no = node.start_position().row + 1;
                    if is_pub && let Some(rel) = rel_for_exports {
                        let sig = signature_header(node, source);
                        let sig_hash = short_sig_hash_hex(&sig);
                        exports.push(ExportedSymbolSig {
                            file: rel.to_string(),
                            symbol: export_sym,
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
                                OwnerExportCtx::TraitDef {
                                    name: &name,
                                    is_pub,
                                },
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
                        let impl_ctx = if ty_clean.is_empty() {
                            OwnerExportCtx::Free
                        } else if let Some(ref tr) = trait_raw {
                            OwnerExportCtx::TraitImpl {
                                owner: ty_clean.as_str(),
                                trait_sig: tr.as_str(),
                            }
                        } else {
                            OwnerExportCtx::InherentImpl {
                                owner: ty_clean.as_str(),
                            }
                        };
                        walk_defs(
                            child,
                            rel_for_exports,
                            file_mod_path,
                            module_path,
                            source,
                            impl_ctx,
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
                                OwnerExportCtx::Free,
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
                owner_ctx,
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
        OwnerExportCtx::Free,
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

fn clean_rust_type_expr(raw: &str, owner: Option<&str>) -> Option<String> {
    let mut s = raw.trim();
    loop {
        let prev = s;
        s = s.trim();
        if let Some(rest) = s.strip_prefix('&') {
            s = rest.trim_start();
            if s.starts_with('\'')
                && let Some(idx) = s.find(char::is_whitespace)
            {
                s = s[idx..].trim_start();
            }
        }
        if let Some(rest) = s.strip_prefix("mut ") {
            s = rest.trim_start();
        }
        if let Some(rest) = s.strip_prefix("dyn ") {
            s = rest.trim_start();
        }
        if let Some(rest) = s.strip_prefix("impl ") {
            s = rest.trim_start();
        }
        if s.starts_with('(') && s.ends_with(')') && !s[1..s.len() - 1].contains(',') {
            s = s[1..s.len() - 1].trim();
        }
        let mut unwrapped_wrapper = false;
        for wrap in [
            "Box<",
            "Arc<",
            "Rc<",
            "Pin<",
            "Ref<",
            "RefMut<",
            "MutexGuard<",
            "RwLockReadGuard<",
            "RwLockWriteGuard<",
            "std::sync::Arc<",
            "std::boxed::Box<",
            "std::rc::Rc<",
        ] {
            if let Some(inner) = s.strip_prefix(wrap).and_then(|r| r.strip_suffix('>')) {
                s = inner.trim();
                unwrapped_wrapper = true;
                break;
            }
        }
        if !unwrapped_wrapper && s == prev {
            break;
        }
    }
    let no_generics = s.split('<').next().unwrap_or(s).replace(' ', "");
    let clean = no_generics.trim_end_matches("::");
    if clean.is_empty()
        || clean.contains(['(', ')', '[', ']', ';', ',', '+', '!', '='])
        || matches!(
            clean,
            "_" | "str"
                | "bool"
                | "char"
                | "usize"
                | "isize"
                | "u8"
                | "u16"
                | "u32"
                | "u64"
                | "u128"
                | "i8"
                | "i16"
                | "i32"
                | "i64"
                | "i128"
                | "f32"
                | "f64"
        )
    {
        return None;
    }
    if clean == "Self" {
        return owner.map(str::to_string);
    }
    if let Some(rest) = clean.strip_prefix("Self::")
        && let Some(o) = owner
    {
        return Some(format!("{o}::{rest}"));
    }
    Some(clean.to_string())
}

fn extract_pattern_ident<'a>(pat: Node<'_>, source: &'a str) -> Option<&'a str> {
    match pat.kind() {
        "identifier" => {
            let s = source[pat.start_byte()..pat.end_byte()].trim();
            (!s.is_empty() && s != "_" && s != "self").then_some(s)
        }
        "mut_pattern" | "reference_pattern" => {
            let mut c = pat.walk();
            for ch in pat.named_children(&mut c) {
                if let Some(id) = extract_pattern_ident(ch, source) {
                    return Some(id);
                }
            }
            None
        }
        _ => None,
    }
}

fn collect_struct_field_types(
    node: Node<'_>,
    cur_mod: &str,
    source: &str,
    out: &mut HashMap<(String, String), HashMap<String, String>>,
) {
    match node.kind() {
        "mod_item" => {
            if let Some(name_node) = node.child_by_field_name("name")
                && let Some(body) = node.child_by_field_name("body")
            {
                let mname = source[name_node.start_byte()..name_node.end_byte()].trim();
                let sub_mod = format!("{cur_mod}::{mname}");
                let mut c = body.walk();
                for ch in body.named_children(&mut c) {
                    collect_struct_field_types(ch, &sub_mod, source, out);
                }
            }
            return;
        }
        "struct_item" => {
            if let Some(name_node) = node.child_by_field_name("name")
                && let Some(body) = node.child_by_field_name("body")
                && body.kind() == "field_declaration_list"
            {
                let sname = source[name_node.start_byte()..name_node.end_byte()]
                    .trim()
                    .to_string();
                let mut fields = HashMap::new();
                let mut c = body.walk();
                for ch in body.named_children(&mut c) {
                    if ch.kind() == "field_declaration"
                        && let Some(fn_node) = ch.child_by_field_name("name")
                        && let Some(ty_node) = ch.child_by_field_name("type")
                    {
                        let fname = source[fn_node.start_byte()..fn_node.end_byte()]
                            .trim()
                            .to_string();
                        let raw_ty = &source[ty_node.start_byte()..ty_node.end_byte()];
                        if let Some(clean_ty) = clean_rust_type_expr(raw_ty, Some(&sname)) {
                            fields.insert(fname, clean_ty);
                        }
                    }
                }
                if !fields.is_empty() {
                    out.insert((cur_mod.to_string(), sname), fields);
                }
            }
            return;
        }
        "function_item" | "impl_item" | "trait_item" => return,
        _ => {}
    }
    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        collect_struct_field_types(ch, cur_mod, source, out);
    }
}

fn infer_rust_expr_type(
    expr: Node<'_>,
    source: &str,
    cur_mod: &str,
    owner: Option<&str>,
    local_types: &HashMap<String, String>,
    struct_fields: &HashMap<(String, String), HashMap<String, String>>,
    depth: usize,
) -> Option<String> {
    if depth > 6 {
        return None;
    }
    match expr.kind() {
        "identifier" => {
            let ident = source[expr.start_byte()..expr.end_byte()].trim();
            if ident == "self" {
                return owner.map(str::to_string);
            }
            if let Some(ty) = local_types.get(ident) {
                return Some(ty.clone());
            }
            if ident == "Self" {
                return owner.map(str::to_string);
            }
            if ident.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
                return Some(ident.to_string());
            }
            None
        }
        "scoped_identifier" => {
            let raw = source[expr.start_byte()..expr.end_byte()]
                .trim()
                .replace(' ', "");
            let tail = raw.rsplit("::").next().unwrap_or(&raw);
            if tail == "Self" || tail.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
                return clean_rust_type_expr(&raw, owner);
            }
            None
        }
        "struct_expression" => expr
            .child_by_field_name("name")
            .and_then(|n| clean_rust_type_expr(&source[n.start_byte()..n.end_byte()], owner)),
        "field_expression" => {
            let val = expr.child_by_field_name("value")?;
            let fld = expr.child_by_field_name("field")?;
            let fname = source[fld.start_byte()..fld.end_byte()].trim();
            let val_ty = infer_rust_expr_type(
                val,
                source,
                cur_mod,
                owner,
                local_types,
                struct_fields,
                depth + 1,
            )?;
            let ty_tail = val_ty.rsplit("::").next().unwrap_or(&val_ty);
            struct_fields
                .get(&(cur_mod.to_string(), ty_tail.to_string()))
                .and_then(|m| m.get(fname).cloned())
        }
        "call_expression" => {
            let func = expr.child_by_field_name("function")?;
            if func.kind() == "field_expression" {
                let inner_val = func.child_by_field_name("value")?;
                let fld = func.child_by_field_name("field")?;
                let mname = source[fld.start_byte()..fld.end_byte()].trim();
                if matches!(
                    mname,
                    "clone"
                        | "as_ref"
                        | "as_mut"
                        | "borrow"
                        | "borrow_mut"
                        | "deref"
                        | "unwrap"
                        | "expect"
                        | "lock"
                        | "read"
                        | "write"
                ) {
                    return infer_rust_expr_type(
                        inner_val,
                        source,
                        cur_mod,
                        owner,
                        local_types,
                        struct_fields,
                        depth + 1,
                    );
                }
                return None;
            }
            let raw_fn = source[func.start_byte()..func.end_byte()]
                .trim()
                .replace(' ', "");
            let clean_fn = raw_fn.split("::<").next().unwrap_or(&raw_fn);
            if let Some((prefix, method)) = clean_fn.rsplit_once("::") {
                let prefix_tail = prefix.rsplit("::").next().unwrap_or(prefix);
                if matches!(prefix_tail, "Box" | "Arc" | "Rc")
                    && method == "new"
                    && let Some(args) = expr.child_by_field_name("arguments")
                {
                    let mut c = args.walk();
                    if let Some(first_arg) = args.named_children(&mut c).next() {
                        return infer_rust_expr_type(
                            first_arg,
                            source,
                            cur_mod,
                            owner,
                            local_types,
                            struct_fields,
                            depth + 1,
                        );
                    }
                }
                if (prefix_tail == "Self"
                    || prefix_tail
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_ascii_uppercase()))
                    && !matches!(
                        prefix_tail,
                        "Option" | "Result" | "Vec" | "String" | "HashMap" | "BTreeMap"
                    )
                {
                    return clean_rust_type_expr(prefix, owner);
                }
            } else if clean_fn
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_uppercase())
            {
                // Tuple struct constructor `A(...)`
                return clean_rust_type_expr(clean_fn, owner);
            }
            None
        }
        "parenthesized_expression"
        | "reference_expression"
        | "unary_expression"
        | "try_expression"
        | "await_expression" => {
            let mut c = expr.walk();
            for ch in expr.named_children(&mut c) {
                if ch.kind() != "mutable_specifier"
                    && let Some(ty) = infer_rust_expr_type(
                        ch,
                        source,
                        cur_mod,
                        owner,
                        local_types,
                        struct_fields,
                        depth + 1,
                    )
                {
                    return Some(ty);
                }
            }
            None
        }
        _ => None,
    }
}

fn collect_rust_calls_from_root(
    root: Node<'_>,
    file_root_mod: &str,
    source: &str,
    calls: &mut Vec<RustCallSite>,
) {
    let mut struct_fields: HashMap<(String, String), HashMap<String, String>> = HashMap::new();
    collect_struct_field_types(root, file_root_mod, source, &mut struct_fields);

    #[allow(clippy::too_many_arguments)]
    fn walk(
        node: Node<'_>,
        source: &str,
        cur_mod: &str,
        owner: Option<&str>,
        cur_fn: Option<&str>,
        local_types: &mut HashMap<String, String>,
        struct_fields: &HashMap<(String, String), HashMap<String, String>>,
        calls: &mut Vec<RustCallSite>,
    ) {
        match node.kind() {
            "mod_item" => {
                if let Some(name_node) = node.child_by_field_name("name") {
                    let mname = source[name_node.start_byte()..name_node.end_byte()].trim();
                    let sub_mod = format!("{cur_mod}::{mname}");
                    if let Some(body) = node.child_by_field_name("body") {
                        let mut sub_locals = HashMap::new();
                        let mut c = body.walk();
                        for ch in body.named_children(&mut c) {
                            walk(
                                ch,
                                source,
                                &sub_mod,
                                None,
                                None,
                                &mut sub_locals,
                                struct_fields,
                                calls,
                            );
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
                    walk(
                        ch,
                        source,
                        cur_mod,
                        ty.as_deref(),
                        cur_fn,
                        local_types,
                        struct_fields,
                        calls,
                    );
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
                let mut fn_locals = HashMap::new();
                if let Some(params) = node.child_by_field_name("parameters") {
                    let mut pc = params.walk();
                    for p in params.named_children(&mut pc) {
                        if p.kind() == "parameter"
                            && let Some(pat) = p.child_by_field_name("pattern")
                            && let Some(ty_n) = p.child_by_field_name("type")
                            && let Some(ident) = extract_pattern_ident(pat, source)
                            && let Some(clean_ty) = clean_rust_type_expr(
                                &source[ty_n.start_byte()..ty_n.end_byte()],
                                owner,
                            )
                        {
                            fn_locals.insert(ident.to_string(), clean_ty);
                        }
                    }
                }
                if let Some(body) = node.child_by_field_name("body") {
                    walk(
                        body,
                        source,
                        cur_mod,
                        owner,
                        Some(&full),
                        &mut fn_locals,
                        struct_fields,
                        calls,
                    );
                }
                return;
            }
            "let_declaration" => {
                let pat_ident = node
                    .child_by_field_name("pattern")
                    .and_then(|p| extract_pattern_ident(p, source))
                    .map(str::to_string);
                let explicit_ty = node
                    .child_by_field_name("type")
                    .and_then(|t| clean_rust_type_expr(&source[t.start_byte()..t.end_byte()], owner));
                let inferred_ty = if explicit_ty.is_none() {
                    node.child_by_field_name("value").and_then(|val| {
                        infer_rust_expr_type(
                            val,
                            source,
                            cur_mod,
                            owner,
                            local_types,
                            struct_fields,
                            0,
                        )
                    })
                } else {
                    None
                };
                // Walk initializer expressions BEFORE updating `local_types` so shadowing
                // `let a = a.into_other();` sees the prior `a` during RHS evaluation!
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    walk(
                        ch,
                        source,
                        cur_mod,
                        owner,
                        cur_fn,
                        local_types,
                        struct_fields,
                        calls,
                    );
                }
                if let Some(id) = pat_ident
                    && let Some(ty) = explicit_ty.or(inferred_ty)
                {
                    local_types.insert(id, ty);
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
                            let val_node = func_node.child_by_field_name("value");
                            let on_self = val_node
                                .is_some_and(|v| &source[v.start_byte()..v.end_byte()] == "self");
                            let receiver_type = if on_self {
                                None
                            } else {
                                val_node.and_then(|v| {
                                    infer_rust_expr_type(
                                        v,
                                        source,
                                        cur_mod,
                                        owner,
                                        local_types,
                                        struct_fields,
                                        0,
                                    )
                                })
                            };
                            calls.push(RustCallSite {
                                caller_fn: caller,
                                call_mod: cur_mod.to_string(),
                                call_byte,
                                line,
                                callee: mname,
                                is_method: true,
                                on_self,
                                receiver_type,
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
                            receiver_type: None,
                        });
                    }
                }
            }
            _ => {}
        }

        let mut c = node.walk();
        for ch in node.named_children(&mut c) {
            walk(
                ch,
                source,
                cur_mod,
                owner,
                cur_fn,
                local_types,
                struct_fields,
                calls,
            );
        }
    }

    let mut root_locals = HashMap::new();
    walk(
        root,
        source,
        file_root_mod,
        None,
        None,
        &mut root_locals,
        &struct_fields,
        calls,
    );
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
    diff_exported_signatures_matching(prev, curr, |_, _| true)
}

pub(crate) fn diff_exported_signatures_matching(
    prev: &[ExportedSymbolSig],
    curr: &[&ExportedSymbolSig],
    include: impl Fn(&str, &str) -> bool,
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
            && include(file, sym)
        {
            changes.push(format!(
                "changed {file}:{sym} `{}` -> `{}`",
                old.signature, cur.signature
            ));
        }
    }
    for ((file, sym), old) in &prev_map {
        if !curr_map.contains_key(&(file, sym)) && include(file, sym) {
            changes.push(format!("removed {file}:{sym} `{}`", old.signature));
        }
    }
    changes.sort();
    changes
}

/// Builds the cross-file Rust semantic index for a worktree:
/// 1. External `index.scip` / `OLEM_SCIP_PATH` for files not modified since it was generated (`EdgeSource::Scip`)
/// 2. Traceable Tree-sitter cross-file inference for every other file (`EdgeSource::SyntaxInferred`)
pub fn index_rust_worktree(root: &Path, worktree_id: &str) -> Result<SemanticIndexSnapshot> {
    index_rust_worktree_with_ra_bin(root, worktree_id, None)
}

const RUST_FILE_SEMANTIC_CACHE_CAP: usize = 131_072;
const MAX_RUST_FILE_CACHE_BYTES: usize = 128 * 1024 * 1024;
const MAX_INCREMENTAL_DIRTY_FILES: usize = 1_024;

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
    fn from_hashes(mut hashes: Vec<u64>) -> Self {
        hashes.sort_unstable();
        hashes.dedup();
        let m = hashes
            .len()
            .saturating_mul(16)
            .max(REF_BLOOM_MIN_BITS)
            .next_power_of_two()
            .min(REF_BLOOM_MAX_BITS);
        let mut bloom = Self {
            bits: vec![0u64; m / 64].into_boxed_slice(),
        };
        for h in hashes {
            for s in bloom.positions(h) {
                bloom.bits[s >> 6] |= 1u64 << (s & 63);
            }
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
    fn contains_hash(&self, h: u64) -> bool {
        self.positions(h)
            .into_iter()
            .all(|s| self.bits[s >> 6] & (1u64 << (s & 63)) != 0)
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
    let (mut def_h, mut reexp_h, mut priv_h) = (
        std::collections::hash_map::DefaultHasher::new(),
        std::collections::hash_map::DefaultHasher::new(),
        std::collections::hash_map::DefaultHasher::new(),
    );
    for d in defs {
        (&d.sub_mod, &d.name, &d.qualified, d.kind, d.line, d.is_pub).hash(&mut def_h);
    }
    let mut ref_hashes = Vec::new();
    for imp in imports {
        push_ident_hash(&mut ref_hashes, symbol_tail_name(&imp.target_path));
        if imp.fn_span.is_none() {
            let h = if imp.is_pub || imp.is_extern_crate {
                &mut reexp_h
            } else {
                &mut priv_h
            };
            (
                &imp.scope_mod,
                &imp.alias,
                &imp.target_path,
                imp.is_glob,
                imp.is_extern_crate,
            )
                .hash(h);
        }
    }
    for (_, _, tr_raw, _, methods) in trait_impls {
        push_ident_hash(&mut ref_hashes, symbol_tail_name(tr_raw));
        for (mname, _) in methods {
            push_ident_hash(&mut ref_hashes, mname);
        }
    }
    for c in calls {
        push_ident_hash(&mut ref_hashes, symbol_tail_name(&c.callee));
        if let Some(ref rt) = c.receiver_type {
            push_ident_hash(&mut ref_hashes, symbol_tail_name(rt));
        }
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
    defs: Box<[CompactRustDef]>,
    imports: Vec<RustImport>,
    trait_impls: Vec<RustTraitImpl>,
    calls: Vec<RustCallSite>,
    exports: Box<[ExportedSymbolSig]>,
    defs_fingerprint: u64,
    reexport_fingerprint: u64,
    priv_mod_import_fingerprint: u64,
    ref_bloom: RefBloom,
    approx_bytes: usize,
    access_tick: std::sync::atomic::AtomicU64,
}

impl CachedRustFileExtracted {
    #[inline]
    fn def_mod_path_str<'a>(&'a self, d: &'a CompactRustDef) -> &'a str {
        d.sub_mod.as_deref().unwrap_or(&self.mod_path)
    }

    fn compute_def_sym_shapes(&self) -> Box<[(u64, u64)]> {
        let mut out: Vec<(u64, u64)> = self
            .defs
            .iter()
            .map(|d| {
                let mut sh = std::collections::hash_map::DefaultHasher::new();
                (
                    self.def_mod_path_str(d),
                    d.name.as_ref(),
                    d.qualified.as_deref(),
                    d.kind,
                    d.is_pub,
                )
                    .hash(&mut sh);
                (hash_ident_u64(&d.name), sh.finish())
            })
            .collect();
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
    (unit_id, 0xffu8, mod_path).hash(&mut h);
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
    files: HashMap<String, PrevRustFileLinkMeta>,
}

type RustWorkspaceTracker = Mutex<Vec<RustWorkspacePrevState>>;

fn rust_workspace_tracker() -> &'static RustWorkspaceTracker {
    static TRACKER: OnceLock<RustWorkspaceTracker> = OnceLock::new();
    TRACKER.get_or_init(RustWorkspaceTracker::default)
}

fn add_symmetric_diff_def_shapes_to_hashes(
    hashes: &mut Vec<u64>,
    old_shapes: &[(u64, u64)],
    new_shapes: &[(u64, u64)],
) {
    let (mut i, mut j) = (0, 0);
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
    hashes.extend(
        old_shapes[i..]
            .iter()
            .chain(&new_shapes[j..])
            .map(|&(h, _)| h),
    );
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

fn extract_all_rust_files_cached(
    canon_root: &Path,
    rs_entries: &[&crate::search::WalkedFileEntry],
    prepared: &PreparedRustWorkspace,
    hashes: &HashMap<String, [u8; 32]>,
) -> Vec<(String, Arc<CachedRustFileExtracted>)> {
    let extracted_raw: Vec<(String, Arc<CachedRustFileExtracted>, bool)> = rs_entries
        .par_iter()
        .filter_map(|e| {
            let file_hash = *hashes.get(&e.rel_path)?;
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
                if let Some(hit) = guard
                    .get(canon_root)
                    .and_then(|m| m.get(e.rel_path.as_str()))
                    && hit.blake3_hash == file_hash
                    && hit.pkg_dir.as_ref() == pkg_dir.as_str()
                    && hit.unit_id.as_ref() == unit_id.as_str()
                    && hit.mod_path.as_ref() == mod_path.as_str()
                {
                    hit.access_tick
                        .store(next_rust_sem_tick(), std::sync::atomic::Ordering::Relaxed);
                    return Some((e.rel_path.clone(), Arc::clone(hit), false));
                }
            }
            let text = load_cached_search_text(&e.abs_path).or_else(|| {
                fs::read(&e.abs_path)
                    .ok()
                    .map(|b| Arc::from(DecodedFile::decode_text(&b)))
            })?;
            let (defs, imports, trait_impls, calls, exps) =
                extract_rust_file_ast(Some(e.rel_path.as_str()), mod_path, &text);
            let (defs_fp, reexp_fp, priv_fp, ref_bloom) =
                compute_rust_file_fingerprints(&defs, &imports, &trait_impls, &calls);
            let defs_box = defs.into_boxed_slice();
            let exps_box = exps.into_boxed_slice();
            let approx_bytes = std::mem::size_of::<CachedRustFileExtracted>()
                + 64
                + pkg_dir.len()
                + unit_id.len()
                + mod_path.len()
                + defs_box.len() * (std::mem::size_of::<CompactRustDef>() + 32)
                + imports.len() * (std::mem::size_of::<RustImport>() + 64)
                + trait_impls.len() * 160
                + calls.len() * (std::mem::size_of::<RustCallSite>() + 96)
                + exps_box.len() * 160
                + ref_bloom.approx_bytes();
            let fresh = Arc::new(CachedRustFileExtracted {
                blake3_hash: file_hash,
                pkg_dir: pkg_dir.clone().into_boxed_str(),
                unit_id: unit_id.clone().into_boxed_str(),
                mod_path: mod_path.clone().into_boxed_str(),
                defs: defs_box,
                imports,
                trait_impls,
                calls,
                exports: exps_box,
                defs_fingerprint: defs_fp,
                reexport_fingerprint: reexp_fp,
                priv_mod_import_fingerprint: priv_fp,
                ref_bloom,
                approx_bytes,
                access_tick: std::sync::atomic::AtomicU64::new(next_rust_sem_tick()),
            });
            Some((e.rel_path.clone(), fresh, true))
        })
        .collect();

    if extracted_raw.iter().any(|(_, _, is_new)| *is_new) {
        let mut guard = rust_file_semantic_cache().write();
        {
            let root_map = guard.entry(canon_root.to_path_buf()).or_default();
            for (rel, arc, is_new) in &extracted_raw {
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
            let (mut cur_len, mut cur_bytes) = (total_len, total_bytes);
            for (rk, fk, _, b) in ticks {
                if cur_len <= RUST_FILE_SEMANTIC_CACHE_CAP * 4 / 5
                    && cur_bytes <= MAX_RUST_FILE_CACHE_BYTES * 4 / 5
                {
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
    extracted_raw
        .into_iter()
        .map(|(rel, arc, _)| (rel, arc))
        .collect()
}

fn resolve_rust_files_subset(
    extracted_files: &[(String, Arc<CachedRustFileExtracted>)],
    subset_indices: Option<&[usize]>,
    cargo_pkgs: &[RustCargoPkg],
    exact_covered_from_files: &HashSet<String>,
) -> Vec<(usize, Vec<SemanticEdge>)> {
    let pkg_by_dir: HashMap<&str, &RustCargoPkg> =
        cargo_pkgs.iter().map(|p| (p.pkg_dir.as_str(), p)).collect();
    let mut crate_ident_to_lib_units: HashMap<String, Vec<String>> = HashMap::new();
    for pkg in cargo_pkgs.iter().filter(|p| p.has_src_lib) {
        crate_ident_to_lib_units
            .entry(pkg.crate_ident.clone())
            .or_default()
            .push(format!("{}#lib", pkg.pkg_dir));
    }

    let mut unit_reexports: HashMap<(&str, String), String> = HashMap::new();
    let mut unit_private_mod_imports: HashMap<(&str, String), String> = HashMap::new();
    let mut unit_glob_reexports: HashMap<(&str, &str), Vec<String>> = HashMap::new();
    let mut unit_root_extern_crates: HashMap<(&str, &str), &str> = HashMap::new();

    for (_, ext) in extracted_files {
        for imp in &ext.imports {
            if imp.fn_span.is_none() && imp.is_extern_crate && imp.scope_mod == "crate" {
                unit_root_extern_crates.insert(
                    (&ext.unit_id, imp.alias.as_str()),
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
            let is_ext = pkg_by_dir.get(pkg_dir).map_or_else(
                || crate_ident_to_lib_units.contains_key(head),
                |pkg| {
                    pkg.normal_deps.contains_key(head)
                        || pkg.dev_deps.contains_key(head)
                        || (head == pkg.crate_ident && pkg.has_src_lib)
                        || (!pkg.has_any_dep_table && crate_ident_to_lib_units.contains_key(head))
                },
            );
            if is_ext {
                target_path.to_string()
            } else {
                format!("{scope_mod}::{target_path}")
            }
        };

    for (_, ext) in extracted_files {
        let (unit_id, pkg_dir): (&str, &str) = (&ext.unit_id, &ext.pkg_dir);
        for imp in ext.imports.iter().filter(|i| i.fn_span.is_none()) {
            let norm_target =
                normalize_import_target_in_pkg(pkg_dir, unit_id, &imp.scope_mod, &imp.target_path);
            if imp.is_glob {
                if imp.is_pub {
                    unit_glob_reexports
                        .entry((unit_id, imp.scope_mod.as_str()))
                        .or_default()
                        .push(norm_target);
                }
            } else {
                let key = (unit_id, format!("{}::{}", imp.scope_mod, imp.alias));
                if imp.is_pub || imp.is_extern_crate {
                    unit_reexports.insert(key, norm_target);
                } else {
                    unit_private_mod_imports.insert(key, norm_target);
                }
            }
        }
    }

    let needed_tails_opt: Option<HashSet<&str>> = subset_indices
        .filter(|idxs| idxs.len() <= MAX_INCREMENTAL_DIRTY_FILES)
        .map(|idxs| {
            fn add<'a>(tails: &mut HashSet<&'a str>, s: &'a str) {
                let t = symbol_tail_name(s);
                if !t.is_empty() {
                    tails.insert(t);
                }
            }
            let mut tails = HashSet::new();
            for &fi in idxs {
                let ext = &extracted_files[fi].1;
                for imp in &ext.imports {
                    add(&mut tails, &imp.target_path);
                }
                for (_, _, tr, _, methods) in &ext.trait_impls {
                    add(&mut tails, tr);
                    for (m, _) in methods {
                        tails.insert(m.as_str());
                    }
                }
                for c in &ext.calls {
                    add(&mut tails, &c.callee);
                    if let Some(ref rt) = c.receiver_type {
                        add(&mut tails, rt);
                    }
                }
            }
            for target in unit_reexports
                .values()
                .chain(unit_private_mod_imports.values())
            {
                add(&mut tails, target);
            }
            tails
        });

    #[inline]
    fn unit_mod_item_hash(unit: &str, mod_p: &str, item: &str) -> u64 {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        (unit, 0xffu8, mod_p, 0xffu8, item).hash(&mut h);
        h.finish()
    }

    let mut by_unit_mod_item: HashMap<u64, Vec<DefRef>> = HashMap::new();
    let mut by_qualified: HashMap<&str, Vec<DefRef>> = HashMap::new();
    let mut by_name: HashMap<&str, Vec<DefRef>> = HashMap::new();

    for (fi, (_, ext)) in extracted_files.iter().enumerate() {
        let unit_s: &str = &ext.unit_id;
        for (di, d) in ext.defs.iter().enumerate() {
            let d_name = d.name.as_ref();
            if needed_tails_opt
                .as_ref()
                .is_some_and(|t| d.kind != RustItemKind::Trait && !t.contains(d_name))
            {
                continue;
            }
            let dr = DefRef {
                file_idx: fi as u32,
                def_idx: di as u32,
            };
            let mpath = ext.def_mod_path_str(d);
            by_unit_mod_item
                .entry(unit_mod_item_hash(unit_s, mpath, d_name))
                .or_default()
                .push(dr);
            if let Some(q) = d.qualified.as_deref() {
                by_unit_mod_item
                    .entry(unit_mod_item_hash(unit_s, mpath, q))
                    .or_default()
                    .push(dr);
                by_qualified.entry(q).or_default().push(dr);
            }
            by_name.entry(d_name).or_default().push(dr);
        }
    }

    fn lookup_pkg_dep<'a>(pkg: &'a RustCargoPkg, head: &str) -> Option<&'a CargoDepTarget> {
        pkg.normal_deps.get(head).or_else(|| pkg.dev_deps.get(head))
    }

    enum ExactLookup {
        Unique(DefRef),
        Ambiguous,
        NotFound,
    }

    let lookup_exact_triple = |cur_unit: &str, mod_p: &str, item: &str| -> ExactLookup {
        let Some(cands) = by_unit_mod_item.get(&unit_mod_item_hash(cur_unit, mod_p, item)) else {
            return ExactLookup::NotFound;
        };
        let mut first: Option<DefRef> = None;
        for &dr in cands {
            let ext = &extracted_files[dr.file_idx as usize].1;
            let d = &ext.defs[dr.def_idx as usize];
            if ext.unit_id.as_ref() == cur_unit
                && ext.def_mod_path_str(d) == mod_p
                && (d.name.as_ref() == item || d.qualified.as_deref() == Some(item))
            {
                match first {
                    None => first = Some(dr),
                    Some(prev) if prev.file_idx == dr.file_idx => {}
                    Some(_) => return ExactLookup::Ambiguous,
                }
            }
        }
        first.map_or(ExactLookup::NotFound, ExactLookup::Unique)
    };

    let is_extern_crate_head = |caller_pkg_dir: &str, caller_unit: &str, head: &str| -> bool {
        let clean_head = head.trim_start_matches("::");
        unit_root_extern_crates.contains_key(&(caller_unit, clean_head))
            || pkg_by_dir.get(caller_pkg_dir).map_or_else(
                || crate_ident_to_lib_units.contains_key(clean_head),
                |pkg| {
                    lookup_pkg_dep(pkg, clean_head).is_some()
                        || (clean_head == pkg.crate_ident && pkg.has_src_lib)
                        || (!pkg.has_any_dep_table
                            && crate_ident_to_lib_units.contains_key(clean_head))
                },
            )
    };

    let resolve_target_in_unit =
        |start_pkg_dir: &str, start_unit: &str, raw: &str| -> Option<DefRef> {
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
                    let root_mapped = (!forced_extern)
                        .then(|| {
                            unit_root_extern_crates
                                .get(&(cur_unit.as_str(), head))
                                .copied()
                        })
                        .flatten();
                    if root_mapped == Some("crate") {
                        cur = format!("crate::{tail}");
                    } else {
                        let eff = root_mapped.unwrap_or(head);
                        let pkg_opt = pkg_by_dir.get(cur_pkg_dir.as_str());
                        if let Some(pkg) = pkg_opt
                            && let Some(dep_target) = lookup_pkg_dep(pkg, eff)
                        {
                            match dep_target {
                                CargoDepTarget::WorkspaceLib { pkg_dir, lib_unit } => {
                                    cur_pkg_dir = pkg_dir.clone();
                                    cur_unit = lib_unit.clone();
                                    cur = format!("crate::{tail}");
                                }
                                CargoDepTarget::ExternalOrAmbiguous => return None,
                            }
                        } else if let Some(pkg) = pkg_opt
                            && eff == pkg.crate_ident
                            && pkg.has_src_lib
                        {
                            cur_unit = format!("{}#lib", pkg.pkg_dir);
                            cur = format!("crate::{tail}");
                        } else if pkg_opt.is_none_or(|p| !p.has_any_dep_table)
                            && let Some(lib_units) = crate_ident_to_lib_units.get(eff)
                        {
                            if lib_units.len() != 1 {
                                return None;
                            }
                            cur_unit = lib_units[0].clone();
                            cur_pkg_dir = cur_unit.strip_suffix("#lib").unwrap_or("").to_string();
                            cur = format!("crate::{tail}");
                        }
                    }
                }
                if let Some((mp, t1)) = cur.rsplit_once("::") {
                    match lookup_exact_triple(&cur_unit, mp, t1) {
                        ExactLookup::Unique(dr) => return Some(dr),
                        ExactLookup::Ambiguous => return None,
                        ExactLookup::NotFound => {
                            if let Some((mp2, _)) = mp.rsplit_once("::")
                                && let ExactLookup::Unique(dr) =
                                    lookup_exact_triple(&cur_unit, mp2, &cur[mp2.len() + 2..])
                            {
                                return Some(dr);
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
                    && let Some(globs) = unit_glob_reexports.get(&(cur_unit.as_str(), mod_prefix))
                    && globs.len() == 1
                {
                    cur = format!("{}::{sym_tail}", globs[0]);
                } else if cur.starts_with("crate::") {
                    let mut probe = cur.as_str();
                    let mut rewrote = false;
                    while let Some((prefix, _)) = probe.rsplit_once("::") {
                        if prefix == "crate" {
                            break;
                        }
                        if let Some(reexp) =
                            unit_reexports.get(&(cur_unit.as_str(), prefix.to_string()))
                        {
                            cur = format!("{reexp}::{}", &cur[prefix.len() + 2..]);
                            rewrote = true;
                            break;
                        }
                        probe = prefix;
                    }
                    if !rewrote {
                        break;
                    }
                } else {
                    break;
                }
            }
            None
        };

    let pick_unique_scoped = |ids: &[DefRef],
                              caller_unit: &str,
                              caller_pkg: &str,
                              only_traits: bool|
     -> Option<DefRef> {
        let filtered: Vec<DefRef> = ids
            .iter()
            .copied()
            .filter(|&dr| {
                !only_traits
                    || extracted_files[dr.file_idx as usize].1.defs[dr.def_idx as usize].kind
                        == RustItemKind::Trait
            })
            .collect();
        for pred in [
            (&|dr: DefRef| extracted_files[dr.file_idx as usize].1.unit_id.as_ref() == caller_unit)
                as &dyn Fn(DefRef) -> bool,
            &|dr: DefRef| extracted_files[dr.file_idx as usize].1.pkg_dir.as_ref() == caller_pkg,
            &|_| true,
        ] {
            let m: Vec<DefRef> = filtered.iter().copied().filter(|&dr| pred(dr)).collect();
            if m.len() == 1 {
                return Some(m[0]);
            }
            if !m.is_empty() && !only_traits {
                return None;
            }
        }
        None
    };

    let empty_aliases: HashMap<&str, String> = HashMap::new();
    let empty_externs: HashSet<&str> = HashSet::new();
    let empty_globs: Vec<String> = Vec::new();

    // Map each `impl Trait for Type { fn method }` DefRef to its canonical `Trait::method` DefRef
    // so callers importing both a trait and one or more implementing types (`use m::{Trait, Impl};`)
    // resolve method calls unambiguously to the trait method family.
    let mut impl_method_to_trait_method: HashMap<DefRef, DefRef> = HashMap::new();
    for (fi, (_, ext)) in extracted_files.iter().enumerate() {
        if ext.trait_impls.is_empty() {
            continue;
        }
        let (pkg_dir, unit): (&str, &str) = (&ext.pkg_dir, &ext.unit_id);
        let mut fi_aliases: HashMap<&str, HashMap<&str, String>> = HashMap::new();
        for imp in &ext.imports {
            if imp.fn_span.is_none() && !imp.is_glob {
                let norm =
                    normalize_import_target_in_pkg(pkg_dir, unit, &imp.scope_mod, &imp.target_path);
                fi_aliases
                    .entry(imp.scope_mod.as_str())
                    .or_default()
                    .insert(imp.alias.as_str(), norm);
            }
        }
        for (impl_mod, ty_name, tr_raw, _impl_line, methods) in &ext.trait_impls {
            let amap = fi_aliases.get(impl_mod.as_str()).unwrap_or(&empty_aliases);
            let tr_resolved = amap
                .get(tr_raw.as_str())
                .cloned()
                .or_else(|| {
                    tr_raw
                        .split_once("::")
                        .and_then(|(h, t)| amap.get(h).map(|mh| format!("{mh}::{t}")))
                })
                .unwrap_or_else(|| resolve_relative_rust_path(impl_mod, tr_raw));
            let tr_def = resolve_target_in_unit(pkg_dir, unit, &tr_resolved).or_else(|| {
                let short = tr_raw.rsplit("::").next().unwrap_or(tr_raw);
                pick_unique_scoped(by_name.get(short)?, unit, pkg_dir, true)
            });
            let Some(tr_dr) = tr_def else { continue };
            let tr = &extracted_files[tr_dr.file_idx as usize].1.defs[tr_dr.def_idx as usize];
            let tr_name = tr.name.as_ref();
            for (mname, mline) in methods {
                let trait_method_q = format!("{tr_name}::{mname}");
                let Some(tm_ids) = by_qualified.get(trait_method_q.as_str()) else {
                    continue;
                };
                let same_tr: Vec<DefRef> = tm_ids
                    .iter()
                    .copied()
                    .filter(|dr| dr.file_idx == tr_dr.file_idx)
                    .collect();
                if same_tr.len() != 1 {
                    continue;
                }
                let tm_dr = same_tr[0];
                let impl_q = format!("{ty_name}::{mname}");
                if let Some((def_idx, _)) = ext.defs.iter().enumerate().find(|(_, d)| {
                    d.kind == RustItemKind::Fn
                        && d.line as usize == *mline
                        && d.qualified_str() == impl_q
                }) {
                    impl_method_to_trait_method.insert(
                        DefRef {
                            file_idx: fi as u32,
                            def_idx: def_idx as u32,
                        },
                        tm_dr,
                    );
                }
            }
        }
    }

    let resolve_one_file = |file_idx: usize| -> (usize, Vec<SemanticEdge>) {
        let (ref rel, ref extracted) = extracted_files[file_idx];
        if exact_covered_from_files.contains(rel) {
            return (file_idx, Vec::new());
        }
        let mut local_edges = Vec::new();
        let mut local_seen = HashSet::new();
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

        let (caller_pkg_dir, caller_unit): (&str, &str) = (&extracted.pkg_dir, &extracted.unit_id);
        let mut mod_aliases: HashMap<&str, HashMap<&str, String>> = HashMap::new();
        let mut mod_extern_heads: HashMap<&str, HashSet<&str>> = HashMap::new();
        let mut mod_globs: HashMap<&str, Vec<String>> = HashMap::new();
        let mut fn_local_imps: Vec<&RustImport> = Vec::new();

        for imp in &extracted.imports {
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
                    to_symbol: def.qualified_str().to_string(),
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

        for (impl_mod, ty_name, tr_raw, impl_line, methods) in &extracted.trait_impls {
            let alias_map = mod_aliases.get(impl_mod.as_str()).unwrap_or(&empty_aliases);
            let tr_resolved = alias_map
                .get(tr_raw.as_str())
                .cloned()
                .or_else(|| {
                    tr_raw
                        .split_once("::")
                        .and_then(|(h, t)| alias_map.get(h).map(|mh| format!("{mh}::{t}")))
                })
                .unwrap_or_else(|| resolve_relative_rust_path(impl_mod, tr_raw));
            let tr_def =
                resolve_target_in_unit(caller_pkg_dir, caller_unit, &tr_resolved).or_else(|| {
                    let short = tr_raw.rsplit("::").next().unwrap_or(tr_raw);
                    pick_unique_scoped(by_name.get(short)?, caller_unit, caller_pkg_dir, true)
                });
            if let Some(tr_dr) = tr_def {
                let (ref tr_file, ref tr_ext) = extracted_files[tr_dr.file_idx as usize];
                let tr = &tr_ext.defs[tr_dr.def_idx as usize];
                let tr_name = tr.name.as_ref();
                push_local(SemanticEdge {
                    from_file: rel.clone(),
                    from_symbol: ty_name.clone(),
                    from_line: *impl_line,
                    to_file: tr_file.clone(),
                    to_symbol: tr.qualified_str().to_string(),
                    to_line: tr.line as usize,
                    kind: EdgeKind::ImplementsTrait,
                    source: EdgeSource::SyntaxInferred,
                    detail: format!("rust_impl:{tr_name} for {ty_name}"),
                });
                for (mname, mline) in methods {
                    let trait_method_q = format!("{tr_name}::{mname}");
                    if let Some(tm_ids) = by_qualified.get(trait_method_q.as_str()) {
                        let same_tr: Vec<DefRef> = tm_ids
                            .iter()
                            .copied()
                            .filter(|dr| dr.file_idx == tr_dr.file_idx)
                            .collect();
                        if same_tr.len() == 1 {
                            let tm = &extracted_files[same_tr[0].file_idx as usize].1.defs
                                [same_tr[0].def_idx as usize];
                            push_local(SemanticEdge {
                                from_file: rel.clone(),
                                from_symbol: format!("{ty_name}::{mname}"),
                                from_line: *mline,
                                to_file: tr_file.clone(),
                                to_symbol: tm.qualified_str().to_string(),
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

        for call in &extracted.calls {
            let (caller_fn, call_mod, call_byte, call_line, callee, is_method) = (
                call.caller_fn.as_str(),
                call.call_mod.as_str(),
                call.call_byte,
                call.line,
                call.callee.as_str(),
                call.is_method,
            );
            let base_aliases = mod_aliases.get(call_mod).unwrap_or(&empty_aliases);
            let base_externs = mod_extern_heads.get(call_mod).unwrap_or(&empty_externs);
            let base_globs = mod_globs.get(call_mod).unwrap_or(&empty_globs);

            let (mut owned_aliases, mut owned_externs, mut owned_globs) = (None, None, None);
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
                    let (mut al, mut ex, mut gl) = (
                        base_aliases.clone(),
                        base_externs.clone(),
                        base_globs.clone(),
                    );
                    for (_, imp) in active {
                        let norm = normalize_import_target_in_pkg(
                            caller_pkg_dir,
                            caller_unit,
                            &imp.scope_mod,
                            &imp.target_path,
                        );
                        if imp.is_glob {
                            gl.push(norm);
                        } else {
                            al.insert(imp.alias.as_str(), norm);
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

            let self_qualified = caller_fn
                .rsplit_once("::")
                .and_then(|(o, _)| match is_method {
                    true if call.on_self => Some(format!("{o}::{callee}")),
                    false => callee
                        .strip_prefix("Self::")
                        .map(|rest| format!("{o}::{rest}")),
                    _ => None,
                });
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

            let mut dynamic_drs: Vec<(DefRef, String)> = Vec::new();
            let mut extra_trait_dr: Option<(DefRef, String)> = None;

            if is_method && target_dr.is_none() {
                if let Some(ids) = by_name.get(callee) {
                    let cands: Vec<DefRef> = ids
                        .iter()
                        .copied()
                        .filter(|&dr| {
                            let d =
                                &extracted_files[dr.file_idx as usize].1.defs[dr.def_idx as usize];
                            d.kind == RustItemKind::Fn
                                && d.qualified.is_some()
                                && !(dr.file_idx as usize == file_idx
                                    && d.qualified_str() == caller_fn)
                        })
                        .collect();

                    if let Some(ref raw_rt) = call.receiver_type {
                        let owner_dr = alias_map
                            .get(raw_rt.as_str())
                            .and_then(|mapped| {
                                resolve_target_in_unit(caller_pkg_dir, caller_unit, mapped)
                            })
                            .or_else(|| {
                                if let Some((head, tail)) = raw_rt.split_once("::") {
                                    if let Some(mapped_head) = alias_map.get(head) {
                                        resolve_target_in_unit(
                                            caller_pkg_dir,
                                            caller_unit,
                                            &format!("{mapped_head}::{tail}"),
                                        )
                                    } else {
                                        let rel_full = resolve_relative_rust_path(call_mod, raw_rt);
                                        resolve_target_in_unit(
                                            caller_pkg_dir,
                                            caller_unit,
                                            &rel_full,
                                        )
                                        .or_else(|| {
                                            resolve_target_in_unit(
                                                caller_pkg_dir,
                                                caller_unit,
                                                &format!("{call_mod}::{raw_rt}"),
                                            )
                                        })
                                    }
                                } else {
                                    resolve_target_in_unit(
                                        caller_pkg_dir,
                                        caller_unit,
                                        &format!("{call_mod}::{raw_rt}"),
                                    )
                                    .or_else(|| {
                                        glob_mods.iter().find_map(|gm| {
                                            resolve_target_in_unit(
                                                caller_pkg_dir,
                                                caller_unit,
                                                &format!("{gm}::{raw_rt}"),
                                            )
                                        })
                                    })
                                    .or_else(|| {
                                        let local_types: Vec<DefRef> = by_name
                                            .get(raw_rt.as_str())?
                                            .iter()
                                            .copied()
                                            .filter(|&dr| {
                                                dr.file_idx as usize == file_idx
                                                    && matches!(
                                                        extracted_files[dr.file_idx as usize]
                                                            .1
                                                            .defs[dr.def_idx as usize]
                                                            .kind,
                                                        RustItemKind::Struct
                                                            | RustItemKind::Enum
                                                            | RustItemKind::Trait
                                                            | RustItemKind::Type
                                                    )
                                            })
                                            .collect();
                                        (local_types.len() == 1).then(|| local_types[0])
                                    })
                                }
                            });

                        if let Some(odr) = owner_dr {
                            let o_ext = &extracted_files[odr.file_idx as usize].1;
                            let o_def = &o_ext.defs[odr.def_idx as usize];
                            let owner_name = o_def.name.as_ref();
                            let want_qual = format!("{owner_name}::{callee}");
                            let typed_hits: Vec<DefRef> = cands
                                .iter()
                                .copied()
                                .filter(|&dr| {
                                    let ext = &extracted_files[dr.file_idx as usize].1;
                                    let d = &ext.defs[dr.def_idx as usize];
                                    d.qualified_str() == want_qual
                                        && ext.unit_id.as_ref() == o_ext.unit_id.as_ref()
                                })
                                .collect();
                            let picked = if typed_hits.len() == 1 {
                                Some(typed_hits[0])
                            } else {
                                let same_owner_file: Vec<DefRef> = typed_hits
                                    .iter()
                                    .copied()
                                    .filter(|dr| dr.file_idx == odr.file_idx)
                                    .collect();
                                (same_owner_file.len() == 1).then(|| same_owner_file[0])
                            };
                            if let Some(dr) = picked {
                                target_dr = Some(dr);
                                detail = format!("rust_typed_method:{owner_name}.{callee}");
                                if let Some(&tm_dr) = impl_method_to_trait_method.get(&dr)
                                    && tm_dr != dr
                                {
                                    extra_trait_dr = Some((
                                        tm_dr,
                                        format!("rust_trait_method_call:.{callee}"),
                                    ));
                                }
                            }
                        }
                    }

                    if target_dr.is_none() {
                        let in_scope_matches: Vec<DefRef> = cands
                            .iter()
                            .copied()
                            .filter(|&dr| {
                                let ext = &extracted_files[dr.file_idx as usize].1;
                                let d = &ext.defs[dr.def_idx as usize];
                                if dr.file_idx as usize == file_idx
                                    || (ext.unit_id.as_ref() == caller_unit
                                        && ext.def_mod_path_str(d) == call_mod)
                                {
                                    return true;
                                }
                                let owner = d.qualified_str().split("::").next().unwrap_or("");
                                if alias_map.get(owner).is_some_and(|mapped| {
                                    resolve_target_in_unit(caller_pkg_dir, caller_unit, mapped)
                                        .is_some_and(|odr| odr.file_idx == dr.file_idx)
                                }) {
                                    return true;
                                }
                                glob_mods.iter().any(|gm| {
                                    resolve_target_in_unit(
                                        caller_pkg_dir,
                                        caller_unit,
                                        &format!("{gm}::{owner}"),
                                    )
                                    .is_some_and(|odr| odr.file_idx == dr.file_idx)
                                })
                            })
                            .collect();

                        if in_scope_matches.len() == 1 {
                            target_dr = Some(in_scope_matches[0]);
                            detail = format!("rust_method_call:.{callee}");
                        } else if in_scope_matches.len() > 1 {
                            // In Rust, calling a trait method on a concrete type requires importing both the trait
                            // and the concrete type. Collapse candidates belonging strictly to one trait method family.
                            let mut canonical: Option<DefRef> = None;
                            let mut same_family = true;
                            for &dr in &in_scope_matches {
                                let root =
                                    impl_method_to_trait_method.get(&dr).copied().unwrap_or(dr);
                                match canonical {
                                    None => canonical = Some(root),
                                    Some(prev) if prev == root => {}
                                    Some(_) => {
                                        same_family = false;
                                        break;
                                    }
                                }
                            }
                            if same_family
                                && let Some(root_dr) = canonical
                                && in_scope_matches
                                    .iter()
                                    .any(|dr| impl_method_to_trait_method.get(dr) == Some(&root_dr))
                            {
                                target_dr = Some(root_dr);
                                detail = format!("rust_trait_method_call:.{callee}");
                            } else if in_scope_matches.len() <= 4 {
                                for &dr in &in_scope_matches {
                                    dynamic_drs
                                        .push((dr, format!("rust_ambiguous_method:.{callee}")));
                                }
                            }
                        } else {
                            let same_unit: Vec<DefRef> = cands
                                .iter()
                                .copied()
                                .filter(|&dr| {
                                    extracted_files[dr.file_idx as usize].1.unit_id.as_ref()
                                        == caller_unit
                                })
                                .collect();
                            if same_unit.len() == 1 {
                                target_dr = Some(same_unit[0]);
                                detail = format!("rust_unique_method:.{callee}");
                            } else if same_unit.len() > 1 && same_unit.len() <= 4 {
                                for &dr in &same_unit {
                                    dynamic_drs.push((
                                        dr,
                                        format!("rust_ambiguous_unit_method:.{callee}"),
                                    ));
                                }
                            } else if same_unit.is_empty()
                                && cands.len() == 1
                                && !glob_mods.is_empty()
                            {
                                target_dr = Some(cands[0]);
                                detail = format!("rust_unique_method:.{callee}");
                            }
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
                        let non_local_prefix = callee.starts_with("crate::")
                            || callee.starts_with("self::")
                            || callee.starts_with("super::")
                            || callee.starts_with("::")
                            || is_extern_crate_head(caller_pkg_dir, caller_unit, head)
                            || crate_ident_to_lib_units.contains_key(head);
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
                            if target_dr.is_none() && !non_local_prefix {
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
                                let seg =
                                    mh.trim_start_matches("::").split("::").next().unwrap_or("");
                                is_extern_crate_head(caller_pkg_dir, caller_unit, seg)
                                    || crate_ident_to_lib_units.contains_key(seg)
                            });
                        if target_dr.is_none()
                            && !aliased_to_extern
                            && !non_local_prefix
                            && let Some(ids) = by_qualified.get(callee)
                            && let Some(dr) =
                                pick_unique_scoped(ids, caller_unit, caller_pkg_dir, false)
                        {
                            target_dr = Some(dr);
                            detail = format!("rust_assoc_call:{callee}");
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
                                        && d.qualified.is_none()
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
                let to_qual = def.qualified_str();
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
                if let Some((tm_dr, tm_detail)) = extra_trait_dr {
                    let (ref tf, ref text) = extracted_files[tm_dr.file_idx as usize];
                    let tdef = &text.defs[tm_dr.def_idx as usize];
                    let tqual = tdef.qualified_str();
                    if !(tm_dr.file_idx as usize == file_idx && tqual == caller_fn) {
                        push_local(SemanticEdge {
                            from_file: rel.clone(),
                            from_symbol: caller_fn.to_string(),
                            from_line: call_line,
                            to_file: tf.clone(),
                            to_symbol: tqual.to_string(),
                            to_line: tdef.line as usize,
                            kind: EdgeKind::Calls,
                            source: EdgeSource::SyntaxInferred,
                            detail: tm_detail,
                        });
                    }
                }
            } else if !dynamic_drs.is_empty() {
                for (dr, dyn_detail) in dynamic_drs {
                    let (ref to_f, ref to_ext) = extracted_files[dr.file_idx as usize];
                    let def = &to_ext.defs[dr.def_idx as usize];
                    let to_qual = def.qualified_str();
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
                        source: EdgeSource::DynamicCandidate,
                        detail: dyn_detail,
                    });
                }
            }
        }
        (file_idx, local_edges)
    };

    match subset_indices {
        Some(idxs) => idxs.par_iter().copied().map(resolve_one_file).collect(),
        None => (0..extracted_files.len())
            .into_par_iter()
            .map(resolve_one_file)
            .collect(),
    }
}

/// Incrementally computes a per-file `SemanticDeltaUpdate` when `<= 1,024` `.rs` files were
/// modified/added/deleted since `prev_tree_stamp` under the same `config_hash`, re-resolving
/// ONLY the dirty files and any callers whose referenced symbol names were touched.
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
    tracker: &RustWorkspaceTracker,
) -> Result<Option<SemanticDeltaUpdate>> {
    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let (walked, config_hash, tree_stamp, hashes) = compute_rust_walk_and_stamps(&canon_root);
    if config_hash != expected_cfg || tree_stamp != new_tree_stamp {
        return Ok(None);
    }
    let rs_entries: Vec<&crate::search::WalkedFileEntry> = walked
        .iter()
        .filter(|e| e.rel_path.ends_with(".rs"))
        .collect();
    let prepared = prepare_rust_workspace(expected_cfg, &walked);
    let matches_prev = |st: &RustWorkspacePrevState| {
        st.root == canon_root
            && st.worktree_id == worktree_id
            && st.config_hash == expected_cfg
            && st.tree_stamp == prev_tree_stamp
    };
    {
        let guard = tracker.lock().unwrap_or_else(|e| e.into_inner());
        let Some(prev) = guard.iter().find(|st| matches_prev(st)) else {
            return Ok(None);
        };
        if prev.preparation_key != prepared.pkg_layout_key {
            return Ok(None);
        }
        let changed_count = hashes
            .iter()
            .filter(|(rel, hash)| prev.files.get(*rel).is_none_or(|f| f.blake3_hash != **hash))
            .count();
        if changed_count > MAX_INCREMENTAL_DIRTY_FILES {
            return Ok(None);
        }
    }
    let extracted_files =
        extract_all_rust_files_cached(&canon_root, &rs_entries, &prepared, &hashes);

    let (dirty_indices, removed_files) = {
        let guard = tracker.lock().unwrap_or_else(|e| e.into_inner());
        let Some(prev_state) = guard.iter().find(|st| matches_prev(st)) else {
            return Ok(None);
        };
        let current_set: HashSet<&str> = extracted_files.iter().map(|(r, _)| r.as_str()).collect();
        let (mut removed, mut affected_hashes, mut def_changed_files) =
            (Vec::new(), Vec::new(), HashSet::new());
        let empty_fp = std::collections::hash_map::DefaultHasher::new().finish();

        for (old_rel, old_meta) in &prev_state.files {
            if !current_set.contains(old_rel.as_str()) {
                if old_meta.reexport_fingerprint != empty_fp {
                    return Ok(None);
                }
                removed.push(old_rel.clone());
                def_changed_files.insert(old_rel.clone());
                affected_hashes.extend(old_meta.def_sym_shapes.iter().map(|&(h, _)| h));
            }
        }
        let (mut changed_or_added, mut priv_import_scopes) = (Vec::new(), Vec::new());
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
                    affected_hashes.extend(ext.compute_def_sym_shapes().iter().map(|&(h, _)| h));
                }
                Some(old_meta) => {
                    if old_meta.blake3_hash != ext.blake3_hash
                        || old_meta.unit_mod_fp != hash_unit_mod(&ext.unit_id, &ext.mod_path)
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
                            add_symmetric_diff_def_shapes_to_hashes(
                                &mut affected_hashes,
                                &old_meta.def_sym_shapes,
                                &ext.compute_def_sym_shapes(),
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

        let has_bloom = !affected_hashes.is_empty();
        let mut dirty_set: HashSet<usize> = changed_or_added.into_iter().collect();
        if has_bloom || !def_changed_files.is_empty() || !priv_import_scopes.is_empty() {
            for (fi, (rel, ext)) in extracted_files.iter().enumerate() {
                if dirty_set.contains(&fi) {
                    continue;
                }
                let priv_hit = priv_import_scopes.iter().any(|(u, mp)| {
                    ext.unit_id.as_ref() == u.as_str()
                        && (ext.mod_path.as_ref() == mp.as_str()
                            || ext
                                .mod_path
                                .strip_prefix(mp.as_str())
                                .is_some_and(|r| r.starts_with("::")))
                });
                let dep_hit = prev_state.files.get(rel).map_or_else(
                    || {
                        has_bloom
                            && affected_hashes
                                .iter()
                                .any(|h| ext.ref_bloom.contains_hash(*h))
                    },
                    |old| {
                        (!def_changed_files.is_empty()
                            && old
                                .outgoing_to_files
                                .iter()
                                .any(|tf| def_changed_files.contains(tf.as_ref())))
                            || (has_bloom
                                && affected_hashes
                                    .iter()
                                    .any(|h| old.ref_bloom.contains_hash(*h)))
                    },
                );
                if priv_hit || dep_hit {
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

    let per_dirty_edges = resolve_rust_files_subset(
        &extracted_files,
        Some(&dirty_indices),
        &prepared.packages,
        &HashSet::new(),
    );
    let mut dirty_files = Vec::with_capacity(dirty_indices.len());
    let mut delta_edges = Vec::new();
    let mut delta_exports = Vec::new();
    let mut new_meta_updates = Vec::with_capacity(dirty_indices.len());
    for (fi, f_edges) in per_dirty_edges {
        let (ref rel, ref ext) = extracted_files[fi];
        dirty_files.push(rel.clone());
        delta_exports.extend(ext.exports.iter().cloned());
        new_meta_updates.push((rel.clone(), build_prev_file_link_meta(ext, &f_edges)));
        delta_edges.extend(f_edges);
    }
    {
        let mut guard = tracker.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(prev_state) = guard.iter_mut().find(|st| matches_prev(st)) {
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
    _ra_bin_override: Option<&str>,
) -> Result<SemanticIndexSnapshot> {
    RUST_FULL_INDEX_RUNS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    run_on_semantic_pool(|| index_rust_worktree_inner(root, worktree_id, rust_workspace_tracker()))
}

fn index_rust_worktree_inner(
    root: &Path,
    worktree_id: &str,
    tracker: &RustWorkspaceTracker,
) -> Result<SemanticIndexSnapshot> {
    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let (walked, config_hash, tree_stamp, hashes) = compute_rust_walk_and_stamps(&canon_root);
    let prepared = prepare_rust_workspace(&config_hash, &walked);
    let rs_entries: Vec<&crate::search::WalkedFileEntry> = walked
        .iter()
        .filter(|e| e.rel_path.ends_with(".rs"))
        .collect();

    let extracted_files =
        extract_all_rust_files_cached(&canon_root, &rs_entries, &prepared, &hashes);
    let exports: Vec<ExportedSymbolSig> = extracted_files
        .iter()
        .flat_map(|(_, ext)| ext.exports.iter().cloned())
        .collect();

    let mut exact_seed_edges: Vec<SemanticEdge> = Vec::new();
    let scip_path = std::env::var("OLEM_SCIP_PATH")
        .ok()
        .map(PathBuf::from)
        .unwrap_or_else(|| canon_root.join("index.scip"));
    if scip_path.is_file()
        && let Some(idx) = crate::scip_wire::load_scip_index_memoized(&scip_path)
        && let Some(edges) = extract_edges_from_scip(
            &canon_root,
            &idx,
            "rust",
            EdgeSource::Scip,
            crate::scip_wire::scip_index_mtime(&scip_path),
        )
        && !edges.is_empty()
    {
        exact_seed_edges = edges;
    }

    let exact_covered_from_files: HashSet<String> = exact_seed_edges
        .iter()
        .map(|e| e.from_file.clone())
        .collect();
    let per_file_resolved = resolve_rust_files_subset(
        &extracted_files,
        None,
        &prepared.packages,
        &exact_covered_from_files,
    );

    if exact_seed_edges.is_empty() {
        let tracker_files: HashMap<String, PrevRustFileLinkMeta> = per_file_resolved
            .iter()
            .map(|(fi, f_edges)| {
                let (ref rel, ref ext) = extracted_files[*fi];
                (rel.clone(), build_prev_file_link_meta(ext, f_edges))
            })
            .collect();
        let mut guard = tracker.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|st| st.worktree_id != worktree_id);
        while guard.len() >= 8 {
            guard.remove(0);
        }
        guard.push(RustWorkspacePrevState {
            root: canon_root,
            worktree_id: worktree_id.to_string(),
            config_hash: config_hash.clone(),
            tree_stamp: tree_stamp.clone(),
            preparation_key: prepared.pkg_layout_key,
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
    use tempfile::tempdir;
    #[test]
    fn test_rust_private_inherent_method_not_exported_and_generic_trait_impl_disambiguated() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        let src_v1 = r#"pub struct Foo;
impl Foo {
    pub fn api(&self) {}
    fn secret_helper(&self) {}
}
impl From<u32> for Foo {
    fn from(_: u32) -> Self { Foo }
}
impl From<String> for Foo {
    fn from(_: String) -> Self { Foo }
}
"#;
        fs::write(root.join("src/lib.rs"), src_v1).unwrap();
        let snap1 = index_rust_worktree(root, "wt-rust-disambig").unwrap();
        assert!(
            snap1.exports.iter().any(|e| e.symbol == "Foo::api"),
            "pub inherent method must be exported: {:?}",
            snap1.exports
        );
        assert!(
            !snap1
                .exports
                .iter()
                .any(|e| e.symbol.contains("secret_helper")),
            "private inherent method MUST NOT leak into exports: {:?}",
            snap1.exports
        );

        // Reorder `From<String>` and `From<u32>` impl blocks -> ZERO signature diffs!
        let src_v2 = r#"pub struct Foo;
impl Foo {
    pub fn api(&self) {}
    fn secret_helper(&self) {}
}
impl From<String> for Foo {
    fn from(_: String) -> Self { Foo }
}
impl From<u32> for Foo {
    fn from(_: u32) -> Self { Foo }
}
"#;
        fs::write(root.join("src/lib.rs"), src_v2).unwrap();
        crate::search::invalidate_walk_cache_for_root(root);
        let snap2 = index_rust_worktree(root, "wt-rust-disambig").unwrap();
        let diffs = diff_exported_signatures(&snap1.exports, &snap2.exports);
        assert!(
            diffs.is_empty(),
            "reordering generic From<T> impls must produce 0 signature diffs, got: {diffs:?}"
        );
    }

    #[test]
    fn test_rust_trait_method_call_with_concrete_type_import_resolves_without_distractor_bleed() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"f3demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            root.join("src/lib.rs"),
            "pub mod pricing;\npub mod invoice;\npub mod checkout;\npub mod unrelated;\npub mod ambiguous;\n",
        )
        .unwrap();
        fs::write(
            root.join("src/pricing.rs"),
            r#"pub trait PricingEngine {
    fn calculate_fee(&self, amount: u64) -> u64;
}
pub struct StandardPricing;
impl PricingEngine for StandardPricing {
    fn calculate_fee(&self, amount: u64) -> u64 { amount / 10 }
}
pub struct VipPricing;
impl PricingEngine for VipPricing {
    fn calculate_fee(&self, amount: u64) -> u64 { amount / 20 }
}
"#,
        )
        .unwrap();
        fs::write(
            root.join("src/invoice.rs"),
            r#"use crate::pricing::{PricingEngine, StandardPricing};
pub fn compute_invoice(engine: &StandardPricing, amount: u64) -> u64 {
    amount + engine.calculate_fee(amount)
}
"#,
        )
        .unwrap();
        fs::write(
            root.join("src/checkout.rs"),
            r#"use crate::invoice::compute_invoice;
use crate::pricing::StandardPricing;
pub fn checkout_total(amount: u64) -> u64 {
    compute_invoice(&StandardPricing, amount)
}
"#,
        )
        .unwrap();
        fs::write(
            root.join("src/unrelated.rs"),
            r#"pub struct UnrelatedCache;
impl UnrelatedCache {
    pub fn calculate_fee(&self, x: u64) -> u64 { x + 1 }
}
pub fn unrelated_caller() -> u64 { UnrelatedCache.calculate_fee(5) }
"#,
        )
        .unwrap();
        fs::write(
            root.join("src/ambiguous.rs"),
            r#"use crate::pricing::PricingEngine;
use crate::unrelated::UnrelatedCache;
pub fn ambiguous_caller(c: &UnrelatedCache) -> u64 {
    let _ = std::marker::PhantomData::<&dyn PricingEngine>;
    c.calculate_fee(5)
}
"#,
        )
        .unwrap();
        fs::write(
            root.join("tests/billing_test.rs"),
            "use f3demo::checkout::checkout_total;\n#[test]\nfn test_checkout_total() { assert_eq!(checkout_total(100), 110); }\n",
        )
        .unwrap();

        let snap = index_rust_worktree(root, "wt-f3-trait-concrete").unwrap();
        let impact = crate::impact::analyze_impact(crate::impact::ImpactInput {
            worktree_root: root,
            snapshots: &[snap],
            prev_exports: &[],
            symbols: &["calculate_fee".to_string()],
            paths: &["src/pricing.rs".to_string()],
            line: None,
            var: None,
        })
        .unwrap();

        let all_callers: Vec<&str> = impact
            .exact_edges
            .iter()
            .chain(impact.inferred_edges.iter())
            .map(|e| e.from_symbol.as_str())
            .collect();
        assert!(
            all_callers.contains(&"compute_invoice"),
            "1-hop concrete trait caller compute_invoice must be found: {all_callers:?}"
        );
        assert!(
            all_callers.contains(&"checkout_total"),
            "2-hop caller checkout_total must be found: {all_callers:?}"
        );
        assert!(
            !all_callers.contains(&"unrelated_caller"),
            "unrelated same-name caller must not be attributed: {all_callers:?}"
        );
        assert!(
            !all_callers.contains(&"ambiguous_caller"),
            "genuinely ambiguous caller importing trait + unrelated struct must not be attributed: {all_callers:?}"
        );
        assert!(
            impact
                .affected_tests
                .iter()
                .any(|t| t.contains("billing_test.rs")),
            "affected test billing_test.rs must be discovered: {:?}",
            impact.affected_tests
        );
    }
}

#[cfg(test)]
mod scip_freshness_tests {
    use super::*;
    use crate::scip_wire::{
        SCIP_ROLE_DEFINITION, ScipDocument, ScipIndex, ScipOccurrence, encode_scip_index,
    };
    use std::time::{Duration, SystemTime};

    #[test]
    fn stale_rust_file_falls_back_to_syntax_inference() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            root.join("src/lib.rs"),
            "pub mod util;\npub mod a;\npub mod b;\n",
        )
        .unwrap();
        fs::write(root.join("src/util.rs"), "pub fn helper() {}\n").unwrap();
        let caller = |name: &str| format!("pub fn {name}() {{\n    crate::util::helper();\n}}\n");
        fs::write(root.join("src/a.rs"), caller("from_a")).unwrap();
        fs::write(root.join("src/b.rs"), caller("from_b")).unwrap();

        let sym = "rust-analyzer cargo demo 0.1.0 util/helper().";
        let occ = |line: i32, roles: i32| ScipOccurrence {
            range: vec![line, 0, 6],
            symbol: sym.into(),
            symbol_roles: roles,
        };
        let doc = |rel: &str, occurrences| ScipDocument {
            relative_path: rel.into(),
            language: "rust".into(),
            occurrences,
            symbols: vec![],
        };
        let index = ScipIndex {
            documents: vec![
                doc("src/util.rs", vec![occ(0, SCIP_ROLE_DEFINITION)]),
                doc("src/a.rs", vec![occ(1, 0)]),
                doc("src/b.rs", vec![occ(1, 0)]),
            ],
        };
        fs::write(root.join("index.scip"), encode_scip_index(&index)).unwrap();
        let t = SystemTime::now() - Duration::from_secs(3600);
        let set_mtime = |rel: &str, t: SystemTime| {
            fs::File::options()
                .write(true)
                .open(root.join(rel))
                .unwrap()
                .set_modified(t)
                .unwrap();
        };
        set_mtime("index.scip", t);
        for f in ["src/lib.rs", "src/util.rs", "src/a.rs"] {
            set_mtime(f, t - Duration::from_secs(60));
        }
        set_mtime("src/b.rs", t + Duration::from_secs(60));

        let snap = index_rust_worktree(root, "wt-rust-scip-fresh").unwrap();
        let from = |file: &str, source: EdgeSource| {
            snap.edges
                .iter()
                .any(|e| e.from_file == file && e.source == source)
        };
        assert!(from("src/a.rs", EdgeSource::Scip), "{:?}", snap.edges);
        assert!(!from("src/a.rs", EdgeSource::SyntaxInferred));
        assert!(
            from("src/b.rs", EdgeSource::SyntaxInferred),
            "{:?}",
            snap.edges
        );
        assert!(!from("src/b.rs", EdgeSource::Scip));
    }

    #[test]
    fn same_file_method_wrapper_connects_cross_module_2hop_callers_without_distractor_hijack() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"method_chain\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            root.join("src/lib.rs"),
            "pub mod a;\npub mod flow;\npub mod other;\npub mod distractor;\n",
        )
        .unwrap();
        fs::write(
            root.join("src/a.rs"),
            concat!(
                "pub struct A;\n",
                "impl A {\n",
                "    pub fn calc(&self) -> i32 { 42 }\n",
                "}\n",
                "pub fn wrap(a: &A) -> i32 {\n",
                "    a.calc()\n",
                "}\n",
                "pub fn unit_wrap() -> i32 {\n",
                "    A.calc()\n",
                "}\n",
                "pub struct Holder { inner: A }\n",
                "impl Holder {\n",
                "    pub fn via_field(&self) -> i32 {\n",
                "        self.inner.calc()\n",
                "    }\n",
                "}\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("src/flow.rs"),
            "pub fn mainflow() -> i32 {\n    let a = crate::a::A;\n    crate::a::wrap(&a)\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/other.rs"),
            "use crate::a::A;\npub fn other_call() -> i32 {\n    let a = A;\n    a.calc()\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/distractor.rs"),
            concat!(
                "pub struct B;\n",
                "impl B {\n",
                "    pub fn calc(&self) -> i32 { 7 }\n",
                "}\n",
                "pub fn distractor_wrap(b: &B) -> i32 {\n",
                "    b.calc()\n",
                "}\n",
            ),
        )
        .unwrap();

        let snap = index_rust_worktree(root, "wt-same-file-method-2hop").unwrap();
        let impact_a = crate::impact::analyze_impact(crate::impact::ImpactInput {
            worktree_root: root,
            snapshots: std::slice::from_ref(&snap),
            prev_exports: &[],
            symbols: &["A::calc".to_string()],
            paths: &["src/a.rs".to_string()],
            line: None,
            var: None,
        })
        .unwrap();

        let callers_a: Vec<&str> = impact_a
            .exact_edges
            .iter()
            .chain(impact_a.inferred_edges.iter())
            .map(|e| e.from_symbol.as_str())
            .collect();
        for expected in ["wrap", "unit_wrap", "Holder::via_field", "other_call", "mainflow"] {
            assert!(
                callers_a.contains(&expected),
                "expected caller '{expected}' for A::calc, got: {callers_a:?}"
            );
        }
        assert!(
            !callers_a.contains(&"distractor_wrap"),
            "distractor B::calc caller must not bleed into A::calc: {callers_a:?}"
        );
        assert!(
            impact_a.unresolved_lexical_hits.is_empty() && !impact_a.lexical_audit_incomplete,
            "all .calc() call sites were resolved, expected 0 unresolved lexical hits: {:?}",
            impact_a.unresolved_lexical_hits
        );

        // Verify reverse direction: same-file callers in src/a.rs must NOT hijack into B::calc!
        let impact_b = crate::impact::analyze_impact(crate::impact::ImpactInput {
            worktree_root: root,
            snapshots: &[snap],
            prev_exports: &[],
            symbols: &["B::calc".to_string()],
            paths: &["src/distractor.rs".to_string()],
            line: None,
            var: None,
        })
        .unwrap();
        let callers_b: Vec<&str> = impact_b
            .exact_edges
            .iter()
            .chain(impact_b.inferred_edges.iter())
            .map(|e| e.from_symbol.as_str())
            .collect();
        assert_eq!(callers_b, vec!["distractor_wrap"]);
    }
}
