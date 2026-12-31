use anyhow::{Context, Result};
use olem_proto::toml_fields;
use olem_proto::{
    EdgeKind, EdgeSource, ExportedSymbolSig, GrammarId, SemanticDeltaUpdate, SemanticEdge,
    SemanticIndexSnapshot, symbol_tail_name,
};
use rayon::prelude::*;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::hash::{Hash, Hasher};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use tree_sitter::Node;

pub(crate) mod test_targets;

use crate::candidate_calls::CandidateSources;
use crate::grammars::parse_tree;
use crate::scip_wire::ScipOverlay;
use crate::search::{WalkedFileEntry, collect_walk_files_cached};
use crate::semantic_common::{
    CompilerStamps, LocalBindings, ResolutionScope, SemanticParsedFileCache, analyzer_config,
    compiler_stamps, join_source_path, normalize_sig, recover_tree, report_invalid_stamp,
    semantic_root,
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
    takes_self: bool,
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

#[derive(Default)]
struct CargoLayout {
    by_dir: HashMap<String, RustCargoPkg>,
    roots: HashMap<String, (String, String)>,
    custom_dirs: HashMap<String, (String, String)>,
}

struct RustCargoPkg {
    pkg_dir: String,
    package_name: String,
    crate_ident: String,
    lib_dir: Option<String>,
    default_unit: String,
    auto: [bool; 4],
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
    explicit_types: bool,
    on_self: bool,
    receiver_type: Option<String>,
}

type RustTraitImpl = (String, String, String, usize, Vec<(String, usize)>);

/// Bump whenever Rust semantic resolution rules change so stale SQLite snapshots invalidate.
pub const RUST_SEMANTIC_ANALYZER_VERSION: &str = "rust-sem-v20";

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
    run_on_semantic_pool(|| {
        let canon_root = semantic_root(root)?;
        let walked = collect_walk_files_cached(&canon_root)?;
        rust_stamps_from_walk(&walked, &ScipOverlay::load(&canon_root, "rust")?, |_| None)
            .map(CompilerStamps::into_stamps)
    })
    .unwrap_or_else(report_invalid_stamp)
}

pub(crate) fn rust_stamps_from_walk<'src>(
    walked: &'src [WalkedFileEntry],
    scip: &ScipOverlay,
    reuse: impl Fn(&str) -> Option<[u8; 32]> + Sync,
) -> Result<CompilerStamps<'src>> {
    let mut cfg_files: Vec<(&str, &Path)> = Vec::new();
    let mut rs_files = Vec::new();
    for (i, entry) in walked.iter().enumerate() {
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
            rs_files.push(i);
        }
    }

    compiler_stamps(
        scip.digest("rust"),
        analyzer_config(RUST_SEMANTIC_ANALYZER_VERSION),
        cfg_files,
        walked,
        &rs_files,
        reuse,
    )
}

fn normalize_cargo_rel_path(root: &Path, base_dir: &str, rel: &str) -> Option<String> {
    let path = rel.replace('\\', "/");
    if Path::new(&path).is_absolute() {
        let absolute = fs::canonicalize(path).ok()?;
        return Some(
            absolute
                .strip_prefix(root)
                .ok()?
                .to_str()?
                .replace('\\', "/"),
        );
    }
    join_source_path(base_dir, &path)
}

#[derive(Default)]
struct CargoDependency {
    package: Option<String>,
    path: Option<String>,
    workspace: bool,
}

impl CargoDependency {
    fn set(&mut self, field: &str, value: &str) {
        match field {
            "package" => self.package = toml_fields::string(value),
            "path" => self.path = toml_fields::string(value),
            "workspace" => self.workspace = value == "true",
            _ => {}
        }
    }
}

type Dependencies = HashMap<String, CargoDependency>;

#[derive(Default)]
struct CargoTarget {
    tag: &'static str,
    name: Option<String>,
    path: Option<String>,
}

#[derive(Default)]
struct CargoManifest {
    package_name: Option<String>,
    edition: Option<String>,
    workspace_edition: Option<String>,
    is_workspace: bool,
    autolib: bool,
    auto: [Option<bool>; 4],
    lib: Option<CargoTarget>,
    targets: Vec<CargoTarget>,
    workspace: Option<Dependencies>,
    normal: Option<Dependencies>,
    dev: Option<Dependencies>,
}

const AUTO_TARGETS: [(&str, &str, &str); 4] = [
    ("bin", "autobins", "src/bin/"),
    ("test", "autotests", "tests/"),
    ("example", "autoexamples", "examples/"),
    ("bench", "autobenches", "benches/"),
];

impl CargoManifest {
    fn auto_targets(&self, workspace_edition: Option<&str>) -> [bool; 4] {
        // In edition 2015, explicit targets disable discovery for that kind by default.
        let edition = self.edition.as_deref().or(workspace_edition);
        std::array::from_fn(|i| {
            self.auto[i].unwrap_or_else(|| {
                edition.is_some_and(|e| e != "2015")
                    || !self.targets.iter().any(|t| t.tag == AUTO_TARGETS[i].0)
            })
        })
    }
}

fn cargo_key(key: &str) -> String {
    toml_fields::string(key).unwrap_or_else(|| key.to_owned())
}

fn parse_cargo_manifest(raw: &str) -> CargoManifest {
    enum Section<'a> {
        Other,
        Package,
        WorkspacePackage,
        Target(&'a mut CargoTarget),
        Dependencies(&'a mut Dependencies, Option<String>),
    }
    let mut manifest = CargoManifest {
        // An omitted edition defaults to 2015. Only an inherited edition needs the workspace.
        edition: Some("2015".into()),
        autolib: true,
        ..Default::default()
    };
    let mut section = Section::Other;
    for line in toml_fields::split(raw, b'\n') {
        if let Some(header) = line.strip_prefix("[[").and_then(|s| s.strip_suffix("]]")) {
            section = match AUTO_TARGETS
                .iter()
                .find(|(tag, _, _)| *tag == header.trim())
            {
                Some(&(tag, _, _)) => Section::Target(manifest.targets.push_mut(CargoTarget {
                    tag,
                    ..Default::default()
                })),
                None => Section::Other,
            };
            continue;
        }
        if let Some(header) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let parts: Vec<_> = toml_fields::split(header, b'.').map(cargo_key).collect();
            let parts: Vec<_> = parts.iter().map(String::as_str).collect();
            manifest.is_workspace |= parts.first() == Some(&"workspace");
            let names = match parts.as_slice() {
                ["target", _, rest @ ..] => rest,
                all => all,
            };
            let deps = match names {
                ["workspace", "dependencies", tail @ ..] => Some((&mut manifest.workspace, tail)),
                ["dependencies" | "build-dependencies", tail @ ..] => {
                    Some((&mut manifest.normal, tail))
                }
                ["dev-dependencies", tail @ ..] => Some((&mut manifest.dev, tail)),
                _ => None,
            };
            section = if let Some((table, tail)) = deps
                && tail.len() <= 1
            {
                let table = table.get_or_insert_default();
                let dep = tail.first().map(|name| name.to_string());
                if let Some(name) = &dep {
                    table.entry(name.clone()).or_default();
                }
                Section::Dependencies(table, dep)
            } else {
                match parts.as_slice() {
                    ["package"] => Section::Package,
                    ["workspace", "package"] => Section::WorkspacePackage,
                    ["lib"] => Section::Target(manifest.lib.get_or_insert_default()),
                    _ => Section::Other,
                }
            };
            continue;
        }

        let Some((key, value)) = toml_fields::pair(line) else {
            continue;
        };
        let mut keys = toml_fields::split(key, b'.').map(cargo_key);
        let Some(first) = keys.next() else { continue };
        match &mut section {
            Section::Package => match first.as_str() {
                "name" if keys.next().is_none() => {
                    manifest.package_name = toml_fields::string(value)
                }
                "edition" => manifest.edition = toml_fields::string(value),
                "autolib" => manifest.autolib = value != "false",
                key => {
                    if let Some(i) = AUTO_TARGETS.iter().position(|(_, field, _)| key == *field) {
                        manifest.auto[i] = Some(value != "false");
                    }
                }
            },
            Section::WorkspacePackage => {
                if first == "edition" {
                    manifest.workspace_edition = toml_fields::string(value);
                }
            }
            Section::Target(target) => match first.as_str() {
                "name" => target.name = toml_fields::string(value),
                "path" => target.path = toml_fields::string(value),
                _ => {}
            },
            Section::Dependencies(table, Some(dep)) => {
                table.entry(dep.clone()).or_default().set(&first, value)
            }
            Section::Dependencies(table, None) => {
                if let Some(field) = keys.next() {
                    table.entry(first).or_default().set(&field, value);
                } else {
                    let mut dep = CargoDependency::default();
                    if let Some(fields) = value.strip_prefix('{').and_then(|s| s.strip_suffix('}'))
                    {
                        for part in toml_fields::split(fields, b',') {
                            if let Some((key, value)) = toml_fields::pair(part) {
                                dep.set(&cargo_key(key), value);
                            }
                        }
                    }
                    table.insert(first, dep);
                }
            }
            Section::Other => {}
        }
    }
    manifest
}

fn parent_rel_dir(file: &str) -> &str {
    file.rsplit_once('/').map_or("", |(dir, _)| dir)
}

fn collect_rust_cargo_pkgs_from_walk(
    root: &Path,
    walked: &[crate::search::WalkedFileEntry],
    scope: ResolutionScope,
) -> Result<CargoLayout> {
    let mut manifests = Vec::new();
    let mut workspace = HashMap::new();
    let mut editions = HashMap::new();
    let mut files = HashSet::new();
    for entry in walked {
        let rel = entry.rel_path.as_str();
        if rel.ends_with(".rs") {
            files.insert(rel);
        } else if rel == "Cargo.toml" || rel.ends_with("/Cargo.toml") {
            let raw = fs::read_to_string(&entry.abs_path)
                .with_context(|| format!("stage=cargo_manifest path={:?}", entry.abs_path))?;
            let mut manifest = parse_cargo_manifest(&raw);
            let dir = parent_rel_dir(rel);
            if let Some(edition) = manifest.workspace_edition.take() {
                editions.insert(dir, edition);
            }
            if let Some(deps) = manifest.workspace.take() {
                workspace.insert(dir, deps);
            }
            if let Some(name) = manifest.package_name.take() {
                manifests.push((dir, name, manifest));
            }
        }
    }
    // Preserve target precedence across overlapping manifests. A library root
    // wins over explicit binaries, then the most specific package wins ties.
    manifests.sort_by_key(|(dir, _, _)| (std::cmp::Reverse(dir.len()), *dir));
    let mut layout = CargoLayout::default();
    let mut unique = HashMap::new();
    let target_file = |dir: &str, path: &str| {
        normalize_cargo_rel_path(root, dir, path).filter(|path| {
            files.contains(path.as_str())
                || (scope == ResolutionScope::Candidates && root.join(path).is_file())
        })
    };
    for (dir, name, manifest) in &manifests {
        let dir = *dir;
        unique
            .entry(name.as_str())
            .and_modify(|p| *p = None)
            .or_insert(Some(dir));
        let crate_ident = manifest
            .lib
            .as_ref()
            .and_then(|lib| lib.name.as_ref())
            .unwrap_or(name)
            .replace('-', "_");
        let lib = if manifest.lib.is_some() || manifest.autolib {
            let path = manifest
                .lib
                .as_ref()
                .and_then(|lib| lib.path.as_deref())
                .unwrap_or("src/lib.rs");
            target_file(dir, path)
        } else {
            None
        };
        let edition = Path::new(dir)
            .ancestors()
            .find_map(|dir| editions.get(dir.to_str()?).map(String::as_str));
        let auto = manifest.auto_targets(edition);
        let main = auto[0] && target_file(dir, "src/main.rs").is_some();
        let lib_dir = lib.as_deref().map(parent_rel_dir).map(str::to_owned);
        let default_unit = if lib.is_none() && main {
            format!("{dir}#bin:main")
        } else {
            format!("{dir}#lib")
        };
        if let Some(path) = lib {
            layout.add_target(dir, path, format!("{dir}#lib"));
        }
        layout.by_dir.insert(
            dir.to_owned(),
            RustCargoPkg {
                pkg_dir: dir.to_owned(),
                package_name: name.clone(),
                crate_ident,
                lib_dir,
                default_unit,
                auto,
                has_any_dep_table: manifest.normal.is_some() || manifest.dev.is_some(),
                normal_deps: HashMap::new(),
                dev_deps: HashMap::new(),
            },
        );
    }

    for (dir, name, manifest) in &manifests {
        let dir = *dir;
        let mut first_bin = None;
        for target in &manifest.targets {
            let path = target.path.as_deref().or_else(|| {
                (target.tag == "bin" && target.name.as_ref() == Some(name)).then_some("src/main.rs")
            });
            let Some(file) = path.and_then(|path| target_file(dir, path)) else {
                continue;
            };
            let filename = file.rsplit('/').next().unwrap();
            let stem = filename.strip_suffix(".rs").unwrap_or(filename);
            let unit = format!(
                "{dir}#{}:{}",
                target.tag,
                target.name.as_deref().unwrap_or(stem)
            );
            if target.tag == "bin" && first_bin.is_none() {
                first_bin = Some(unit.clone());
            }
            layout.add_target(dir, file, unit);
        }
        let enclosing = Path::new(dir)
            .ancestors()
            .filter_map(Path::to_str)
            .find_map(|dir| workspace.get(dir).map(|deps| (dir, deps)));
        let resolve = |entries: &Option<Dependencies>| {
            let mut targets = HashMap::new();
            for (key, dep) in entries.iter().flatten() {
                let inherited = enclosing
                    .filter(|_| dep.workspace)
                    .and_then(|(base, table)| {
                        dep.package
                            .as_ref()
                            .and_then(|p| table.get(p))
                            .or_else(|| table.get(key))
                            .map(|value| (base, value))
                    });
                let renamed = inherited
                    .and_then(|(_, d)| d.package.as_ref())
                    .or(dep.package.as_ref());
                let path = dep.path.as_ref().map(|path| (dir, path)).or_else(|| {
                    let (base, d) = inherited?;
                    Some((base, d.path.as_ref()?))
                });
                let package = if let Some((base, path)) = path {
                    normalize_cargo_rel_path(root, base, path)
                        .and_then(|path| layout.by_dir.get(&path))
                } else {
                    unique
                        .get(renamed.unwrap_or(key).as_str())
                        .copied()
                        .flatten()
                        .and_then(|dir| layout.by_dir.get(dir))
                };
                let ident = key.replace('-', "_");
                let target = if let Some(pkg) = package
                    && pkg.lib_dir.is_some()
                    && renamed.is_none_or(|name| name == &pkg.package_name)
                {
                    let target = CargoDepTarget::WorkspaceLib {
                        pkg_dir: pkg.pkg_dir.clone(),
                        lib_unit: format!("{}#lib", pkg.pkg_dir),
                    };
                    if renamed.is_none() && pkg.crate_ident != ident {
                        targets.insert(pkg.crate_ident.clone(), target.clone());
                    }
                    target
                } else {
                    CargoDepTarget::ExternalOrAmbiguous
                };
                targets.insert(ident, target);
            }
            targets
        };
        let normal = resolve(&manifest.normal);
        let dev = resolve(&manifest.dev);
        let pkg = layout.by_dir.get_mut(dir).unwrap();
        pkg.normal_deps = normal;
        pkg.dev_deps = dev;
        if let Some(bin) = first_bin
            && pkg.lib_dir.is_none()
        {
            pkg.default_unit = bin;
        }
    }
    Ok(layout)
}

struct PreparedRustWorkspace {
    root: PathBuf,
    scip: ScipOverlay,
    walked: Arc<Vec<WalkedFileEntry>>,
    config_hash: String,
    tree_stamp: String,
    hashes: HashMap<String, [u8; 32]>,
    pkg_layout_key: Arc<str>,
    packages: CargoLayout,
    watch_seq: Option<u64>,
}

fn compute_rust_pkg_layout_key(syntax_config: blake3::Hash, packages: &CargoLayout) -> String {
    // Manifest and target changes can alter module ownership. Updated SCIP
    // bindings change the graph but do not invalidate unchanged Rust syntax.
    let mut h = blake3::Hasher::new();
    h.update(syntax_config.as_bytes());
    let mut paths: Vec<_> = packages
        .roots
        .keys()
        .map(String::as_str)
        .chain(
            packages
                .by_dir
                .values()
                .map(|pkg| pkg.default_unit.as_str()),
        )
        .collect();
    paths.sort_unstable();
    for path in paths {
        h.update(&(path.len() as u64).to_le_bytes());
        h.update(path.as_bytes());
    }
    h.finalize().to_hex().to_string()
}

fn prepare_rust_workspace(
    root: PathBuf,
    delta: Option<(&RustWorkspacePrevState, &str)>,
) -> Result<PreparedRustWorkspace> {
    // Use only an already-running watcher: starting FSEventStream synchronously here can block
    // on fseventsd Mach RPC inside sandboxed short-lived workers, and a watcher started now would
    // not cover earlier walks. Cursor 0 is always outside oldest_cursor so it yields latest_seq.
    let watch_seq = crate::fswatch::query_watch_delta(&root, 0).sequence();
    let walked = collect_walk_files_cached(&root)?;
    let scip = ScipOverlay::load(&root, "rust")
        .with_context(|| format!("stage=scip_overlay root={}", root.display()))?;
    let stamps = if let Some((previous, expected_tree)) = delta
        && let Some(changed) = watched_rust_changes(&root, previous.watch_seq)
    {
        previous.stamps_after_changes(&walked, &scip, &changed, expected_tree)?
    } else {
        rust_stamps_from_walk(&walked, &scip, |_| None)?
    };
    let packages = collect_rust_cargo_pkgs_from_walk(&root, &walked, ResolutionScope::Worktree)?;
    let pkg_layout_key = compute_rust_pkg_layout_key(stamps.syntax_config, &packages).into();
    let hashes = stamps.file_hashes();
    let (config_hash, tree_stamp) = stamps.into_stamps();
    Ok(PreparedRustWorkspace {
        root,
        scip,
        walked,
        config_hash,
        tree_stamp,
        hashes,
        pkg_layout_key,
        packages,
        watch_seq,
    })
}

fn safe_watch_event_rel_path(root: &Path, path: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    if rel.as_os_str().is_empty()
        || rel
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
    {
        return None;
    }
    Some(rel.to_str()?.replace('\\', "/"))
}

fn watched_rust_changes(root: &Path, watch_seq: Option<u64>) -> Option<HashSet<String>> {
    let crate::fswatch::WatchDelta::Events { events, .. } =
        crate::fswatch::query_watch_delta(root, watch_seq?)
    else {
        return None;
    };
    let mut changed = HashSet::new();
    for event in events {
        if event.is_ignore_file || event.is_structural {
            return None;
        }
        let rel = safe_watch_event_rel_path(root, &event.abs_path)?;
        if rel.ends_with(".rs") {
            changed.insert(rel);
        }
    }
    (!changed.is_empty()).then_some(changed)
}

impl CargoLayout {
    fn add_target(&mut self, package: &str, file: String, unit: String) {
        let dir = parent_rel_dir(&file);
        let target = (package.to_owned(), unit);
        let standard_src =
            dir == "src" && package.is_empty() || dir.strip_suffix("/src") == Some(package);
        if !dir.is_empty() && dir != package && !standard_src {
            self.custom_dirs
                .entry(dir.to_owned())
                .or_insert_with(|| target.clone());
        }
        self.roots.entry(file).or_insert(target);
    }

    fn classify(&self, rel: &str) -> (String, String, String) {
        if let Some((package, unit)) = self.roots.get(rel) {
            return (package.clone(), unit.clone(), "crate".to_string());
        }
        // The nearest custom target takes precedence over package auto-discovery.
        let mut package = None;
        for (slash, _) in rel.rmatch_indices('/') {
            let dir = &rel[..slash];
            if let Some((pkg, unit)) = self.custom_dirs.get(dir) {
                let module = target_module(&rel[slash + 1..], false);
                return (pkg.clone(), unit.clone(), module);
            }
            if package.is_none() {
                package = self.by_dir.get(dir);
            }
        }
        let package = package.or_else(|| self.by_dir.get(""));
        let dir = package.map_or("", |p| &p.pkg_dir);
        let sub = relative_to(rel, dir).unwrap();
        let auto = package.map_or([true; 4], |p| p.auto);
        if auto[0] && sub == "src/main.rs" {
            return (
                dir.to_owned(),
                format!("{dir}#bin:main"),
                "crate".to_string(),
            );
        }
        for ((tag, _, prefix), enabled) in AUTO_TARGETS.into_iter().zip(auto) {
            if enabled && let Some(rest) = sub.strip_prefix(prefix) {
                let (name, module) = match rest.split_once('/') {
                    Some((name, tail)) => (name, target_module(tail, true)),
                    None => (
                        rest.strip_suffix(".rs").unwrap_or(rest),
                        "crate".to_string(),
                    ),
                };
                return (dir.to_owned(), format!("{dir}#{tag}:{name}"), module);
            }
        }
        let inner = package
            .and_then(|p| p.lib_dir.as_deref())
            .and_then(|lib| relative_to(rel, lib))
            .unwrap_or_else(|| sub.strip_prefix("src/").unwrap_or(sub));
        let name = inner.strip_suffix(".rs").unwrap_or(inner);
        let module = match name {
            "lib" | "main" => "crate".to_string(),
            _ => format!(
                "crate::{}",
                name.strip_suffix("/mod").unwrap_or(name).replace('/', "::")
            ),
        };
        let unit = package.map_or_else(|| "#lib".to_owned(), |p| p.default_unit.clone());
        (dir.to_owned(), unit, module)
    }
}

fn relative_to<'a>(path: &'a str, dir: &str) -> Option<&'a str> {
    if dir.is_empty() {
        Some(path)
    } else {
        path.strip_prefix(dir)?.strip_prefix('/')
    }
}

fn target_module(path: &str, auto: bool) -> String {
    let name = path.strip_suffix(".rs").unwrap_or(path);
    let module = name.strip_suffix("/mod").unwrap_or(name);
    if matches!(module, "" | "mod") || auto && module == "main" {
        "crate".to_owned()
    } else {
        format!("crate::{}", module.replace('/', "::"))
    }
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
    let path = raw_path.trim();
    let mut rest = path;
    let mut module = cur_module;
    loop {
        let (head, tail) = rest.split_once("::").unwrap_or((rest, ""));
        match head {
            "super" => {
                module = module
                    .rsplit_once("::")
                    .map_or("crate", |(parent, _)| parent);
            }
            "self" => {}
            // Leave crate names and absolute paths for Cargo dependency resolution.
            _ if rest == path => return path.to_owned(),
            _ => return format!("{module}::{rest}"),
        }
        if tail.is_empty() {
            return module.to_owned();
        }
        rest = tail;
    }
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
    if node.child_count() == 0 {
        return;
    }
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

fn impl_owner<'a>(node: Node<'_>, source: &'a str) -> Option<&'a str> {
    let ty = node.child_by_field_name("type")?;
    let name = source[ty.byte_range()]
        .split('<')
        .next()?
        .rsplit("::")
        .next()?;
    Some(name.trim())
}

#[derive(Clone, Copy)]
enum RustOwner<'a> {
    Free,
    Trait {
        name: &'a str,
        public: bool,
    },
    Impl {
        name: &'a str,
        trait_sig: Option<&'a str>,
    },
}

type RustFields = HashMap<(String, String), HashMap<String, String>>;

#[derive(Default)]
struct RustFileAst<'a> {
    path: &'a str,
    scope: ResolutionScope,
    file_module: &'a str,
    source: &'a str,
    defs: Vec<CompactRustDef>,
    imports: Vec<RustImport>,
    trait_impls: Vec<RustTraitImpl>,
    calls: Vec<RustCallSite>,
    exports: Vec<ExportedSymbolSig>,
    fields: RustFields,
    parse_error: Option<String>,
}

impl<'a> RustFileAst<'a> {
    fn parse(path: &'a str, file_module: &'a str, source: &'a str, scope: ResolutionScope) -> Self {
        let mut file = Self {
            path,
            scope,
            file_module,
            source,
            ..Self::default()
        };
        let Some(tree) = recover_tree(path, GrammarId::Rust, source, &mut file.parse_error)
            .filter(|_| file.parse_error.is_none())
        else {
            return file;
        };
        let root = tree.root_node();
        file.definitions(root, file_module, RustOwner::Free);
        // Calls can refer to fields declared later in the file.
        file.collect_calls(root, file_module, None, None, &mut LocalBindings::default());
        file.imports.shrink_to_fit();
        file.trait_impls.shrink_to_fit();
        file.calls.shrink_to_fit();
        file
    }

    fn exclude_test(&self, node: Node<'_>) -> bool {
        if self.scope == ResolutionScope::Worktree
            || !matches!(node.kind(), "mod_item" | "function_item" | "impl_item")
        {
            return false;
        }
        let mut prev = node.prev_sibling();
        while let Some(attr) = prev {
            match attr.kind() {
                "attribute_item"
                    if crate::search::is_rust_test_attribute(&self.source[attr.byte_range()]) =>
                {
                    return true;
                }
                "attribute_item" | "line_comment" | "block_comment" => prev = attr.prev_sibling(),
                _ => break,
            }
        }
        false
    }

    fn definitions(&mut self, node: Node<'_>, module: &str, owner: RustOwner<'_>) {
        if self.exclude_test(node) {
            return;
        }
        let source = self.source;
        let item = match node.kind() {
            "function_item" | "function_signature_item" => RustItemKind::Fn,
            "struct_item" => RustItemKind::Struct,
            "enum_item" => RustItemKind::Enum,
            "type_item" => RustItemKind::Type,
            "const_item" => RustItemKind::Const,
            "static_item" => RustItemKind::Static,
            "trait_item" => RustItemKind::Trait,
            "use_declaration" | "extern_crate_declaration" => {
                extract_use_or_extern_import(node, module, None, source, &mut self.imports);
                return;
            }
            "mod_item" => {
                if let Some(name) = node.child_by_field_name("name")
                    && let Some(body) = node.child_by_field_name("body")
                {
                    let sub = format!("{module}::{}", source[name.byte_range()].trim());
                    self.definitions(body, &sub, RustOwner::Free);
                }
                return;
            }
            "impl_item" => {
                let name = impl_owner(node, source).unwrap_or_default();
                let trait_sig = node
                    .child_by_field_name("trait")
                    .map(|n| source[n.byte_range()].trim());
                let context = if name.is_empty() {
                    RustOwner::Free
                } else {
                    RustOwner::Impl { name, trait_sig }
                };
                let mut methods = Vec::new();
                if let Some(body) = node.child_by_field_name("body") {
                    let mut cursor = body.walk();
                    for child in body.named_children(&mut cursor) {
                        if trait_sig.is_some()
                            && child.kind() == "function_item"
                            && let Some(method) = child.child_by_field_name("name")
                        {
                            methods.push((
                                source[method.byte_range()].trim().to_owned(),
                                child.start_position().row + 1,
                            ));
                        }
                        self.definitions(child, module, context);
                    }
                }
                if let Some(sig) = trait_sig {
                    let trait_name = sig.split('<').next().unwrap_or(sig).trim();
                    self.trait_impls.push((
                        module.into(),
                        name.into(),
                        trait_name.into(),
                        node.start_position().row + 1,
                        methods,
                    ));
                }
                return;
            }
            _ => {
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    self.definitions(child, module, owner);
                }
                return;
            }
        };

        if node.kind() == "function_item"
            && let Some(body) = node.child_by_field_name("body")
            && (source[body.byte_range()].contains("use")
                || source[body.byte_range()].contains("extern"))
        {
            collect_fn_body_imports(
                body,
                module,
                (node.start_byte(), node.end_byte()),
                source,
                &mut self.imports,
            );
        }
        let Some(name_node) = node.child_by_field_name("name") else {
            return;
        };
        let name = source[name_node.byte_range()].trim();
        let line = node.start_position().row + 1;
        // Only methods inherit visibility. Private inherent methods stay private.
        let (qualified, public) = match (item, owner) {
            (RustItemKind::Fn, RustOwner::Trait { name: ty, public }) => {
                (Some(format!("{ty}::{name}")), public)
            }
            (
                RustItemKind::Fn,
                RustOwner::Impl {
                    name: ty,
                    trait_sig,
                },
            ) => (
                Some(format!("{ty}::{name}")),
                trait_sig.is_some() || has_pub_visibility(node, source),
            ),
            _ => (None, has_pub_visibility(node, source)),
        };
        if public && self.scope == ResolutionScope::Worktree {
            let symbol = match (item, owner) {
                (
                    RustItemKind::Fn,
                    RustOwner::Impl {
                        name: ty,
                        trait_sig: Some(sig),
                    },
                ) => format!("<{ty} as {}>::{name}", normalize_sig(sig, usize::MAX)),
                _ => qualified.as_deref().unwrap_or(name).to_owned(),
            };
            let header = source[node.byte_range()].split(['{', ';']).next().unwrap();
            let signature = normalize_sig(&header[..header.floor_char_boundary(256)], usize::MAX);
            self.exports.push(ExportedSymbolSig {
                file: self.path.into(),
                symbol,
                kind: item.as_str().into(),
                sig_hash: blake3::hash(signature.as_bytes()).to_hex()[..16].to_owned(),
                signature,
                line,
            });
        }
        // A dot call requires a receiver. A same-named associated function
        // such as Snapshot::collect cannot implement iter.collect().
        let takes_self = qualified.is_some()
            && node
                .child_by_field_name("parameters")
                .is_some_and(|params| {
                    params.named_children(&mut params.walk()).any(|p| {
                        p.kind() == "self_parameter"
                            || p.child_by_field_name("pattern")
                                .is_some_and(|pat| pat.kind() == "self")
                    })
                });
        self.defs.push(CompactRustDef {
            takes_self,
            sub_mod: (module != self.file_module).then(|| module.into()),
            name: name.into(),
            qualified: qualified.map(String::into_boxed_str),
            line: line as u32,
            kind: item,
            is_pub: public,
        });
        if let Some(body) = node.child_by_field_name("body") {
            if item == RustItemKind::Trait {
                self.definitions(body, module, RustOwner::Trait { name, public });
            } else if item == RustItemKind::Struct
                && matches!(owner, RustOwner::Free)
                && body.kind() == "field_declaration_list"
            {
                let mut cursor = body.walk();
                let mut fields = HashMap::new();
                for field in body.named_children(&mut cursor) {
                    if field.kind() == "field_declaration"
                        && let Some(key) = field.child_by_field_name("name")
                        && let Some(ty) = field.child_by_field_name("type")
                        && let Some(ty) = clean_rust_type_expr(&source[ty.byte_range()], Some(name))
                    {
                        fields.insert(source[key.byte_range()].trim().into(), ty);
                    }
                }
                if !fields.is_empty() {
                    self.fields.insert((module.into(), name.into()), fields);
                }
            }
        }
    }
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

// A name can be local even when its receiver type is unknown. A callback
// parameter or closure shadows a same-named function in the enclosing module.
type RustLocals = LocalBindings<Option<String>>;

// Preserve the receiver through a match that forwards the successful value.
// A conversion, a new binding or another payload breaks the correspondence.
fn forwarded_payload<'a>(expr: Node<'a>, source: &str) -> Option<Node<'a>> {
    use crate::semantic_common::{field, text};

    let body = expr.child_by_field_name("body")?;
    let mut forwarded = false;
    for arm in body
        .named_children(&mut body.walk())
        .filter(|n| n.kind() == "match_arm")
    {
        let mut value = arm.child_by_field_name("value")?;
        if value.kind() == "block" {
            for child in value
                .named_children(&mut value.walk())
                .filter(|n| !n.is_extra())
            {
                if child.kind() == "let_declaration" {
                    return None;
                }
                value = child;
            }
        }
        if text(value, source) == "None" || value.kind() == "return_expression" {
            continue;
        }
        let pattern = arm.child_by_field_name("pattern")?.named_child(0)?;
        if !matches!(field(pattern, "type", source), Some("Ok" | "Some")) {
            return None;
        }
        let name = pattern
            .named_child(1)
            .filter(|n| n.kind() == "identifier")?;
        if field(value, "function", source) == Some("Some") {
            value = value.child_by_field_name("arguments")?.named_child(0)?;
        }
        if text(value, source) != text(name, source) {
            return None;
        }
        forwarded = true;
    }
    forwarded
        .then(|| expr.child_by_field_name("value"))
        .flatten()
}

// 显式类型参数可能跟在类型名或方法名之后。按语法节点取名称，保留接收者和关联函数路径。
fn rust_callee<'a, 't>(
    call: Node<'t>,
    source: &'a str,
) -> Option<(Cow<'a, str>, Option<Node<'t>>, bool)> {
    use crate::semantic_common::{field, text};

    let mut func = call.child_by_field_name("function")?;
    let explicit_types = func.kind() == "generic_function";
    if explicit_types {
        func = func.child_by_field_name("function")?;
    }
    if func.kind() == "field_expression" {
        let name = field(func, "field", source)?;
        return Some((
            Cow::Borrowed(name),
            Some(func.child_by_field_name("value")?),
            explicit_types,
        ));
    }
    let raw = text(func, source);
    let mut name = if func.kind() == "scoped_identifier"
        && raw.contains('<')
        && let Some(path) = func.child_by_field_name("path")
        && path.kind() == "generic_type"
    {
        let ty = field(path, "type", source)?;
        let item = field(func, "name", source)?;
        Cow::Owned(format!("{ty}::{item}"))
    } else {
        Cow::Borrowed(raw)
    };
    if name.contains(' ') {
        name.to_mut().retain(|ch| ch != ' ');
    }
    Some((name, None, explicit_types))
}

fn infer_rust_expr_type(
    expr: Node<'_>,
    source: &str,
    cur_mod: &str,
    owner: Option<&str>,
    local_types: &RustLocals,
    struct_fields: &RustFields,
    depth: usize,
) -> Option<String> {
    if depth > 6 {
        return None;
    }
    let infer = |inner| {
        infer_rust_expr_type(
            inner,
            source,
            cur_mod,
            owner,
            local_types,
            struct_fields,
            depth + 1,
        )
    };
    match expr.kind() {
        "match_expression" => infer(forwarded_payload(expr, source)?),
        "identifier" => {
            let ident = source[expr.start_byte()..expr.end_byte()].trim();
            if ident == "self" {
                return owner.map(str::to_string);
            }
            if let Some(ty) = local_types.get(ident) {
                return ty.clone();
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
            let val_ty = infer(val)?;
            let ty_tail = val_ty.rsplit("::").next().unwrap_or(&val_ty);
            struct_fields
                .get(&(cur_mod.to_string(), ty_tail.to_string()))
                .and_then(|m| m.get(fname).cloned())
        }
        "call_expression" => {
            let (name, receiver, explicit_types) = rust_callee(expr, source)?;
            let clean_fn = name.as_ref();
            if let Some(inner_val) = receiver {
                // read::<T>() 等调用的结果可能是 T，不能据方法名沿用接收者类型。
                if explicit_types {
                    return None;
                }
                if matches!(
                    clean_fn,
                    "clone"
                        | "as_ref"
                        | "as_mut"
                        | "borrow"
                        | "borrow_mut"
                        | "deref"
                        | "unwrap"
                        | "expect"
                        | "context"
                        | "with_context"
                        | "map_err"
                        | "ok"
                        | "lock"
                        | "read"
                        | "write"
                ) {
                    return infer(inner_val);
                }
                return None;
            }
            if let Some((prefix, method)) = clean_fn.rsplit_once("::") {
                let prefix_tail = prefix.rsplit("::").next().unwrap_or(prefix);
                if matches!(prefix_tail, "Box" | "Arc" | "Rc")
                    && method == "new"
                    && let Some(args) = expr.child_by_field_name("arguments")
                {
                    let mut c = args.walk();
                    if let Some(first_arg) = args.named_children(&mut c).next() {
                        return infer(first_arg);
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
                    && let Some(ty) = infer(ch)
                {
                    return Some(ty);
                }
            }
            None
        }
        _ => None,
    }
}

fn expression_macro(name: &str) -> bool {
    matches!(
        name,
        "assert"
            | "assert_eq"
            | "assert_ne"
            | "debug_assert"
            | "debug_assert_eq"
            | "debug_assert_ne"
            | "matches"
            | "dbg"
            | "vec"
            | "format"
            | "format_args"
            | "print"
            | "println"
            | "eprint"
            | "eprintln"
            | "write"
            | "writeln"
            | "panic"
            | "unreachable"
            | "unimplemented"
            | "todo"
    )
}

// Rust macro bodies are token trees. Reparse only macros whose arguments are
// Rust expressions, keeping their byte offsets for local imports and call sites.
fn macro_argument_tree(
    node: Node<'_>,
    source: &str,
) -> Option<(tree_sitter::Tree, usize, tree_sitter::Point)> {
    let mut name = source[node.child_by_field_name("macro")?.byte_range()]
        .rsplit("::")
        .next()?
        .trim();
    if !expression_macro(name) {
        return None;
    }
    let mut args = node
        .named_children(&mut node.walk())
        .find(|child| child.kind() == "token_tree")?;
    if args.has_error() {
        return None;
    }
    // 只有一个宏调用作为参数时，可沿现成的 token_tree 直接找到内层参数。
    // matches! 的第二个参数是模式，仍需按下方规则单独解析。
    while name != "matches"
        && matches!(args.child_count(), 5 | 6)
        && let Some(inner) = args.child(1).filter(|n| n.kind() == "identifier")
        && args.child(2)?.kind() == "!"
        && let Some(tokens) = args.child(3).filter(|n| n.kind() == "token_tree")
        && (args.child_count() == 5 || args.child(4)?.kind() == ",")
    {
        name = &source[inner.byte_range()];
        if !expression_macro(name) {
            return None;
        }
        args = tokens;
    }
    let body = &source[args.start_byte() + 1..args.end_byte() - 1];
    if !body.contains('(') {
        return None;
    }
    // Array syntax covers comma-separated expressions and vec![value; count].
    let mut tree = parse_tree(GrammarId::Rust, &format!("[{body}];"))?;
    let mut start = args.start_byte();
    let mut position = args.start_position();
    if name == "matches" {
        // Parse the second argument as a pattern. The array parser locates
        // the separator even when the first expression has generic arguments.
        let array = tree.root_node().named_child(0)?.named_child(0)?;
        let comma = array
            .children(&mut array.walk())
            .find(|n| n.kind() == ",")?;
        let value = &body[..comma.start_byte() - 1];
        // A trailing comma or comment belongs outside the synthetic match arm.
        let last = args
            .children(&mut args.walk())
            .filter(|n| !n.is_extra() && !matches!(n.kind(), "," | ")" | "]" | "}"))
            .last()?;
        let pattern = source.get(start + comma.end_byte()..last.end_byte())?;
        let expression = format!("match {value}{{{pattern} => ()}}");
        tree = parse_tree(GrammarId::Rust, &expression)?;
        // `match ` replaces the opening delimiter and the preceding five bytes.
        start -= 5;
        position.column = position.column.saturating_sub(5);
    }
    (!tree.root_node().has_error()).then_some((tree, start, position))
}

impl RustFileAst<'_> {
    fn bind_parameters(&self, node: Node<'_>, owner: Option<&str>, locals: &mut RustLocals) {
        if let Some(params) = node.child_by_field_name("parameters") {
            for param in params.named_children(&mut params.walk()) {
                let pattern = param.child_by_field_name("pattern").unwrap_or(param);
                if let Some(name) = extract_pattern_ident(pattern, self.source) {
                    let ty = param
                        .child_by_field_name("type")
                        .and_then(|n| clean_rust_type_expr(&self.source[n.byte_range()], owner));
                    locals.bind(name, Some(ty));
                }
            }
        }
    }

    fn collect_calls(
        &mut self,
        node: Node<'_>,
        module: &str,
        owner: Option<&str>,
        current_fn: Option<&str>,
        locals: &mut RustLocals,
    ) {
        if node.child_count() == 0 || self.exclude_test(node) {
            return;
        }
        let source = self.source;
        let mut binding = None;
        match node.kind() {
            "macro_invocation" => {
                if let Some((tree, start, position)) = macro_argument_tree(node, source) {
                    locals.nested(|inner| {
                        self.collect_calls(
                            tree.root_node_with_offset(start, position),
                            module,
                            owner,
                            current_fn,
                            inner,
                        );
                    });
                }
                return;
            }
            "mod_item" => {
                if let Some(name) = node.child_by_field_name("name")
                    && let Some(body) = node.child_by_field_name("body")
                {
                    let sub = format!("{module}::{}", source[name.byte_range()].trim());
                    self.collect_calls(body, &sub, None, None, &mut LocalBindings::default());
                }
                return;
            }
            "function_item" => {
                let Some(body) = node.child_by_field_name("body") else {
                    return;
                };
                let name = node
                    .child_by_field_name("name")
                    .map(|n| source[n.byte_range()].trim())
                    .unwrap_or("<fn>");
                let full = owner.map(|o| format!("{o}::{name}"));
                let mut args = LocalBindings::default();
                self.bind_parameters(node, owner, &mut args);
                self.collect_calls(
                    body,
                    module,
                    owner,
                    Some(full.as_deref().unwrap_or(name)),
                    &mut args,
                );
                return;
            }
            "closure_expression" => {
                if let Some(body) = node.child_by_field_name("body") {
                    locals.nested(|inner| {
                        self.bind_parameters(node, owner, inner);
                        self.collect_calls(body, module, owner, current_fn, inner);
                    });
                }
                return;
            }
            "let_declaration" => {
                if let Some(pat) = node.child_by_field_name("pattern")
                    && let Some(ident) = extract_pattern_ident(pat, source)
                {
                    let ty = node
                        .child_by_field_name("type")
                        .and_then(|n| clean_rust_type_expr(&source[n.byte_range()], owner))
                        .or_else(|| {
                            node.child_by_field_name("value").and_then(|v| {
                                infer_rust_expr_type(
                                    v,
                                    source,
                                    module,
                                    owner,
                                    locals,
                                    &self.fields,
                                    0,
                                )
                            })
                        });
                    binding = Some((ident, ty));
                }
            }
            "call_expression" => {
                if let Some((callee, receiver, explicit_types)) = rust_callee(node, source)
                    && (receiver.is_some() || locals.get(callee.as_ref()).is_none())
                {
                    let on_self = receiver.is_some_and(|v| &source[v.byte_range()] == "self");
                    let receiver_type = receiver.filter(|_| !on_self).and_then(|v| {
                        infer_rust_expr_type(v, source, module, owner, locals, &self.fields, 0)
                    });
                    self.calls.push(RustCallSite {
                        caller_fn: current_fn.unwrap_or("<module>").into(),
                        call_mod: module.into(),
                        call_byte: node.start_byte(),
                        line: node.start_position().row + 1,
                        callee: callee.into_owned(),
                        is_method: receiver.is_some(),
                        explicit_types,
                        on_self,
                        receiver_type,
                    });
                }
            }
            _ => {}
        }

        let owner = if node.kind() == "impl_item" {
            impl_owner(node, source)
        } else {
            owner
        };
        let mut visit = |scope: &mut RustLocals| {
            for child in node.named_children(&mut node.walk()) {
                self.collect_calls(child, module, owner, current_fn, scope);
            }
        };
        if node.kind() == "block"
            && node.parent().is_some_and(|parent| {
                !matches!(parent.kind(), "function_item" | "closure_expression")
            })
        {
            locals.nested(visit);
        } else {
            visit(locals);
        }
        // A shadowing initializer still sees the previous binding.
        if let Some((name, ty)) = binding {
            locals.bind(name, Some(ty));
        }
    }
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
        .filter(|s| !s.kind.starts_with("local_"))
        .map(|s| ((s.file.as_str(), s.symbol.as_str()), s))
        .collect();
    let curr_map: HashMap<(&str, &str), &ExportedSymbolSig> = curr
        .iter()
        .copied()
        .filter(|s| !s.kind.starts_with("local_"))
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
    RUST_FULL_INDEX_RUNS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    run_on_semantic_pool(|| index_rust_worktree_inner(root, worktree_id, rust_workspace_tracker()))
}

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
    imports: &[RustImport],
    trait_impls: &[RustTraitImpl],
    calls: &[RustCallSite],
) -> (u64, u64, RefBloom) {
    let mut reexp_h = std::collections::hash_map::DefaultHasher::new();
    let mut priv_h = std::collections::hash_map::DefaultHasher::new();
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
        reexp_h.finish(),
        priv_h.finish(),
        RefBloom::from_hashes(ref_hashes),
    )
}

struct RustFileLinks {
    pkg_dir: Box<str>,
    unit_id: Box<str>,
    mod_path: Box<str>,
    defs: Box<[CompactRustDef]>,
    imports: Vec<RustImport>,
    trait_impls: Vec<RustTraitImpl>,
    calls: Vec<RustCallSite>,
    parse_error: Option<String>,
}

struct CachedRustFileExtracted {
    links: RustFileLinks,
    blake3_hash: [u8; 32],
    exports: Box<[ExportedSymbolSig]>,
    reexport_fingerprint: u64,
    priv_mod_import_fingerprint: u64,
    ref_bloom: RefBloom,
    layout: Arc<str>,
}

impl RustFileLinks {
    fn parse(
        packages: &CargoLayout,
        rel: &str,
        text: &str,
        scope: ResolutionScope,
    ) -> (Self, Vec<ExportedSymbolSig>) {
        let (pkg_dir, unit_id, mod_path) = packages.classify(rel);
        let RustFileAst {
            defs,
            imports,
            trait_impls,
            calls,
            exports,
            parse_error,
            ..
        } = RustFileAst::parse(rel, &mod_path, text, scope);
        let file = Self {
            pkg_dir: pkg_dir.into(),
            unit_id: unit_id.into(),
            mod_path: mod_path.into(),
            defs: defs.into_boxed_slice(),
            imports,
            trait_impls,
            calls,
            parse_error,
        };
        (file, exports)
    }
    #[inline]
    fn def_mod_path_str<'a>(&'a self, d: &'a CompactRustDef) -> &'a str {
        d.sub_mod.as_deref().unwrap_or(&self.mod_path)
    }

    fn definition_stamps(&self) -> Box<[DefinitionStamp]> {
        // A method can keep its concrete owner and line yet dispatch through
        // a different trait. Treat that association as a change to the method.
        let bindings = self
            .trait_impls
            .iter()
            .flat_map(|(module, owner, tr, _, methods)| {
                methods
                    .iter()
                    .map(move |(name, line)| DefinitionStamp::new(name, *line, (module, owner, tr)))
            });
        self.defs
            .iter()
            .map(|d| {
                DefinitionStamp::new(
                    &d.name,
                    d.line as usize,
                    (
                        self.def_mod_path_str(d),
                        d.qualified.as_deref(),
                        d.kind,
                        d.is_pub,
                        d.takes_self,
                    ),
                )
            })
            .chain(bindings)
            .collect()
    }
}

#[derive(Clone, Copy)]
struct DefinitionStamp {
    key: (u64, u64),
    line: usize,
}

impl DefinitionStamp {
    fn new(name: &str, line: usize, shape: impl Hash) -> Self {
        let mut hash = std::collections::hash_map::DefaultHasher::new();
        shape.hash(&mut hash);
        Self {
            key: (hash_ident_u64(name), hash.finish()),
            line,
        }
    }
}

fn in_module(module: &str, parent: &str) -> bool {
    module == parent
        || module
            .strip_prefix(parent)
            .is_some_and(|tail| tail.starts_with("::"))
}

fn hash_unit_mod(unit_id: &str, mod_path: &str) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    (unit_id, 0xffu8, mod_path).hash(&mut h);
    h.finish()
}

#[derive(Clone)]
struct PrevRustFileLinkMeta {
    blake3_hash: [u8; 32],
    unit_mod_fp: u64,
    reexport_fingerprint: u64,
    priv_mod_import_fingerprint: u64,
    ref_bloom: RefBloom,
    definitions: Box<[DefinitionStamp]>,
    last_target_lines: Box<[(Box<str>, usize)]>,
}

#[derive(Clone)]
struct RustWorkspacePrevState {
    root: PathBuf,
    worktree_id: String,
    config_hash: String,
    tree_stamp: String,
    preparation_key: Arc<str>,
    files: HashMap<String, PrevRustFileLinkMeta>,
    watch_seq: Option<u64>,
}

impl RustWorkspacePrevState {
    fn stamps_after_changes<'src>(
        &self,
        walked: &'src [WalkedFileEntry],
        scip: &ScipOverlay,
        changed: &HashSet<String>,
        expected_tree: &str,
    ) -> Result<CompilerStamps<'src>> {
        let stamps = rust_stamps_from_walk(walked, scip, |rel| {
            if changed.contains(rel) {
                return None;
            }
            self.files.get(rel).map(|meta| meta.blake3_hash)
        })?;
        // Native callbacks may lag. Only trust reuse when the caller's full scan agrees.
        if stamps.tree_stamp == expected_tree && stamps.config_hash == self.config_hash {
            Ok(stamps)
        } else {
            rust_stamps_from_walk(walked, scip, |_| None)
        }
    }
}

type RustWorkspaceTracker = Mutex<Vec<Arc<RustWorkspacePrevState>>>;

fn rust_workspace_tracker() -> &'static RustWorkspaceTracker {
    static TRACKER: OnceLock<RustWorkspaceTracker> = OnceLock::new();
    TRACKER.get_or_init(RustWorkspaceTracker::default)
}

// Names and declaration order determine resolution. When only lines move,
// callers whose targets all precede the first move keep exactly the same edges.
fn first_affected_line(
    before: &[DefinitionStamp],
    after: &[DefinitionStamp],
    affected_names: &mut Vec<u64>,
) -> Option<usize> {
    if before.iter().map(|d| d.key).eq(after.iter().map(|d| d.key)) {
        return before
            .iter()
            .zip(after)
            .filter_map(|(old, new)| (old.line != new.line).then_some(old.line))
            .min();
    }
    // Count repeated declarations: adding a second copy can make a name ambiguous.
    let mut counts = HashMap::<_, isize>::new();
    for def in before {
        *counts.entry(def.key).or_default() -= 1;
    }
    for def in after {
        *counts.entry(def.key).or_default() += 1;
    }
    affected_names.extend(
        counts
            .into_iter()
            .filter_map(|((name, _), n)| (n != 0).then_some(name)),
    );
    Some(0)
}

fn build_prev_file_link_meta(
    ext: &CachedRustFileExtracted,
    edges: &[SemanticEdge],
) -> PrevRustFileLinkMeta {
    let mut targets = HashMap::new();
    for edge in edges {
        let line = targets.entry(edge.to_file.as_str()).or_insert(0);
        *line = (*line).max(edge.to_line);
    }
    PrevRustFileLinkMeta {
        blake3_hash: ext.blake3_hash,
        unit_mod_fp: hash_unit_mod(&ext.links.unit_id, &ext.links.mod_path),
        reexport_fingerprint: ext.reexport_fingerprint,
        priv_mod_import_fingerprint: ext.priv_mod_import_fingerprint,
        ref_bloom: ext.ref_bloom.clone(),
        definitions: ext.links.definition_stamps(),
        last_target_lines: targets
            .into_iter()
            .map(|(path, line)| (path.into(), line))
            .collect(),
    }
}

static RUST_FILE_CACHE: LazyLock<SemanticParsedFileCache<CachedRustFileExtracted>> =
    LazyLock::new(|| SemanticParsedFileCache::compiler(80));

impl PreparedRustWorkspace {
    fn extract_files(&self) -> Result<Vec<(String, Arc<CachedRustFileExtracted>)>> {
        let files = RUST_FILE_CACHE.parse(
            &self.root,
            &self.walked,
            |rel| rel.ends_with(".rs"),
            Some(&self.hashes),
            |hit, _| hit.layout == self.pkg_layout_key,
            |e, text, file_hash| {
                let (links, exports) = RustFileLinks::parse(
                    &self.packages,
                    &e.rel_path,
                    text,
                    ResolutionScope::Worktree,
                );
                let (reexp_fp, priv_fp, ref_bloom) = compute_rust_file_fingerprints(
                    &links.imports,
                    &links.trait_impls,
                    &links.calls,
                );
                let approx_bytes = std::mem::size_of::<CachedRustFileExtracted>()
                    + 64
                    + links.pkg_dir.len()
                    + links.unit_id.len()
                    + links.mod_path.len()
                    + links.defs.len() * (std::mem::size_of::<CompactRustDef>() + 32)
                    + links.imports.len() * (std::mem::size_of::<RustImport>() + 64)
                    + links.trait_impls.len() * 160
                    + links.calls.len() * (std::mem::size_of::<RustCallSite>() + 96)
                    + exports.len() * 160
                    + ref_bloom.approx_bytes();
                let fresh = CachedRustFileExtracted {
                    links,
                    blake3_hash: file_hash,
                    exports: exports.into_boxed_slice(),
                    reexport_fingerprint: reexp_fp,
                    priv_mod_import_fingerprint: priv_fp,
                    ref_bloom,
                    layout: Arc::clone(&self.pkg_layout_key),
                };
                (fresh, approx_bytes)
            },
        )?;
        if let Some(error) = files
            .iter()
            .find_map(|(_, file)| file.links.parse_error.as_ref())
        {
            anyhow::bail!("{error}");
        }
        Ok(files)
    }
}

fn resolve_rust_files_subset(
    extracted_files: &[(String, Arc<CachedRustFileExtracted>)],
    subset_indices: Option<&[usize]>,
    cargo_pkgs: &CargoLayout,
    exact_covered_from_files: &HashSet<String>,
) -> Vec<(usize, Vec<SemanticEdge>)> {
    // 只有导入、trait 实现和调用会产生出边。仍返回每个变动文件，
    // 让增量写入替换旧边和导出，无需为没有出边的文件建立全仓库查找表。
    if let Some(indices) = subset_indices
        && indices.iter().all(|&i| {
            let file = &extracted_files[i].1.links;
            file.imports.is_empty() && file.trait_impls.is_empty() && file.calls.is_empty()
        })
    {
        return indices.iter().map(|&i| (i, Vec::new())).collect();
    }
    let files: Vec<_> = extracted_files
        .iter()
        .map(|(rel, file)| (rel.as_str(), &file.links))
        .collect();
    resolve_rust_links(
        &files,
        subset_indices,
        cargo_pkgs,
        exact_covered_from_files,
        ResolutionScope::Worktree,
    )
}

pub(crate) fn candidate_calls(input: CandidateSources<'_>) -> Result<Vec<SemanticEdge>> {
    let scope = ResolutionScope::Candidates;
    let packages =
        collect_rust_cargo_pkgs_from_walk(input.root, &input.entries("Cargo.toml")?, scope)?;
    let parsed: Vec<_> = input
        .files
        .par_iter()
        .map(|&(rel, text)| RustFileLinks::parse(&packages, rel, text, scope).0)
        .collect();
    let files: Vec<_> = input
        .files
        .iter()
        .map(|&(rel, _)| rel)
        .zip(&parsed)
        .filter(|(_, file)| file.parse_error.is_none())
        .collect();
    let linked = resolve_rust_links(&files, None, &packages, &HashSet::new(), scope);
    Ok(linked.into_iter().flat_map(|(_, edges)| edges).collect())
}

fn resolve_rust_links(
    extracted_files: &[(&str, &RustFileLinks)],
    subset_indices: Option<&[usize]>,
    cargo_pkgs: &CargoLayout,
    exact_covered_from_files: &HashSet<String>,
    scope: ResolutionScope,
) -> Vec<(usize, Vec<SemanticEdge>)> {
    let complete = scope == ResolutionScope::Worktree;
    let pkg_by_dir = &cargo_pkgs.by_dir;
    let mut crate_ident_to_lib_units: HashMap<String, Vec<String>> = HashMap::new();
    for pkg in pkg_by_dir.values().filter(|p| p.lib_dir.is_some()) {
        crate_ident_to_lib_units
            .entry(pkg.crate_ident.clone())
            .or_default()
            .push(format!("{}#lib", pkg.pkg_dir));
    }

    let mut unit_reexports: HashMap<(&str, &str, &str), &str> = HashMap::new();
    let mut unit_private_mod_imports: HashMap<(&str, &str, &str), &str> = HashMap::new();
    let mut unit_glob_reexports: HashMap<(&str, &str), Vec<&str>> = HashMap::new();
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

    let is_extern_crate_head = |caller_pkg_dir: &str, caller_unit: &str, head: &str| -> bool {
        let clean_head = head.trim_start_matches("::");
        unit_root_extern_crates.contains_key(&(caller_unit, clean_head))
            || pkg_by_dir.get(caller_pkg_dir).map_or_else(
                || crate_ident_to_lib_units.contains_key(clean_head),
                |pkg| {
                    lookup_pkg_dep(pkg, clean_head).is_some()
                        || (clean_head == pkg.crate_ident && pkg.lib_dir.is_some())
                        || (!pkg.has_any_dep_table
                            && crate_ident_to_lib_units.contains_key(clean_head))
                },
            )
    };

    let normalize_import_target_in_pkg =
        |pkg_dir: &str, unit_id: &str, scope_mod: &str, target_path: &str| -> String {
            let head = target_path.split("::").next().unwrap();
            if matches!(head, "crate" | "std" | "core" | "alloc" | "proc_macro")
                || target_path.starts_with("::")
                || is_extern_crate_head(pkg_dir, unit_id, head)
            {
                target_path.to_owned()
            } else {
                format!("{scope_mod}::{target_path}")
            }
        };

    #[derive(Default, Clone)]
    struct Imports<'a> {
        aliases: HashMap<&'a str, &'a str>,
        externs: HashSet<&'a str>,
        globs: Vec<&'a str>,
    }

    impl<'a> Imports<'a> {
        fn add(&mut self, import: &'a RustImport, target: &'a str) {
            if import.is_glob {
                self.globs.push(target);
            } else {
                self.aliases.insert(&import.alias, target);
                if import.is_extern_crate {
                    self.externs.insert(&import.alias);
                } else if import.fn_span.is_some() {
                    self.externs.remove(import.alias.as_str());
                }
            }
        }
    }

    // Normalize once, then borrow the same paths for re-exports, trait links and calls.
    let targets: Vec<Vec<String>> = extracted_files
        .iter()
        .map(|(_, file)| {
            file.imports
                .iter()
                .map(|imp| {
                    normalize_import_target_in_pkg(
                        &file.pkg_dir,
                        &file.unit_id,
                        &imp.scope_mod,
                        &imp.target_path,
                    )
                })
                .collect()
        })
        .collect();
    let mut modules = HashMap::<(usize, &str), Imports>::new();
    for (fi, (_, file)) in extracted_files.iter().enumerate() {
        let unit = file.unit_id.as_ref();
        for (imp, target) in file.imports.iter().zip(&targets[fi]) {
            if imp.fn_span.is_some() {
                continue;
            }
            let scope = imp.scope_mod.as_str();
            modules.entry((fi, scope)).or_default().add(imp, target);
            if imp.is_glob {
                if imp.is_pub {
                    unit_glob_reexports
                        .entry((unit, scope))
                        .or_default()
                        .push(target);
                }
            } else {
                let key = (unit, scope, imp.alias.as_str());
                if imp.is_pub || imp.is_extern_crate {
                    unit_reexports.insert(key, target);
                } else {
                    unit_private_mod_imports.insert(key, target);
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

    // A name can describe several entries in one file. Keep its first definition,
    // but do not infer a target if the same name is declared in multiple files.
    let mut by_unit_mod_item = HashMap::<(&str, &str, &str), Option<DefRef>>::new();
    let mut by_qualified: HashMap<&str, Vec<DefRef>> = HashMap::new();
    let mut by_name: HashMap<&str, Vec<DefRef>> = HashMap::new();
    let mut methods_by_file: HashMap<(u32, &str), Vec<DefRef>> = HashMap::new();
    let mut methods_by_mod: HashMap<(&str, &str, &str), Vec<DefRef>> = HashMap::new();
    let mut methods_by_owner: HashMap<(u32, &str), Vec<DefRef>> = HashMap::new();
    // Keep one spare entry because a caller's own method is removed at resolution time.
    const UNIT_METHOD_CANDIDATE_CAP: usize = 6;
    let mut unit_methods_capped: HashMap<(&str, &str), Vec<DefRef>> = HashMap::new();
    let mut pub_fn_by_pkg: HashMap<(&str, &str), Vec<DefRef>> = HashMap::new();

    for (fi, (_, ext)) in extracted_files.iter().enumerate() {
        let unit_s: &str = &ext.unit_id;
        let pkg_s: &str = &ext.pkg_dir;
        for (di, d) in ext.defs.iter().enumerate() {
            let d_name = d.name.as_ref();
            let dr = DefRef {
                file_idx: fi as u32,
                def_idx: di as u32,
            };
            let mpath = ext.def_mod_path_str(d);
            // An associated item belongs to its owner. Only a free item can
            // satisfy a path such as functions::read or a use of that path.
            by_unit_mod_item
                .entry((unit_s, mpath, d.qualified_str()))
                .and_modify(|slot| {
                    if slot.is_some_and(|prev| prev.file_idx != dr.file_idx) {
                        *slot = None;
                    }
                })
                .or_insert(Some(dr));
            // A glob import can select an owner the caller never spells out.
            // Keep module bindings complete and narrow only the secondary indices.
            if needed_tails_opt
                .as_ref()
                .is_some_and(|t| d.kind != RustItemKind::Trait && !t.contains(d_name))
            {
                continue;
            }
            if let Some(q) = d.qualified.as_deref() {
                by_qualified.entry(q).or_default().push(dr);
            }
            by_name.entry(d_name).or_default().push(dr);
            if d.takes_self {
                methods_by_file.entry((fi as u32, d_name)).or_default().push(dr);
                methods_by_mod.entry((unit_s, mpath, d_name)).or_default().push(dr);
                let owner = d.qualified_str().split("::").next().unwrap();
                methods_by_owner
                    .entry((fi as u32, owner))
                    .or_default()
                    .push(dr);
                let capped = unit_methods_capped.entry((unit_s, d_name)).or_default();
                if capped.len() < UNIT_METHOD_CANDIDATE_CAP {
                    capped.push(dr);
                }
            }
            if d.kind == RustItemKind::Fn && d.is_pub && d.qualified.is_none() {
                let fns = pub_fn_by_pkg.entry((pkg_s, d_name)).or_default();
                // Keep several definitions per file so same-file ambiguity remains visible,
                // while bounding the index to two definitions from each of three files.
                let file_count = fns
                    .iter()
                    .enumerate()
                    .filter(|(index, prev)| {
                        fns[..*index]
                            .iter()
                            .all(|earlier| earlier.file_idx != prev.file_idx)
                    })
                    .count();
                let same_file_count = fns
                    .iter()
                    .filter(|prev| prev.file_idx == dr.file_idx)
                    .count();
                if (file_count < 3 || same_file_count > 0) && same_file_count < 2 {
                    fns.push(dr);
                }
            }
        }
    }

    fn lookup_pkg_dep<'a>(pkg: &'a RustCargoPkg, head: &str) -> Option<&'a CargoDepTarget> {
        pkg.normal_deps.get(head).or_else(|| pkg.dev_deps.get(head))
    }

    let resolve_target_in_unit =
        |start_pkg_dir: &str, start_unit: &str, raw: &str| -> Option<DefRef> {
            let mut pkg_dir = start_pkg_dir;
            let mut unit = Cow::Borrowed(start_unit);
            let mut path = Cow::Borrowed(raw.trim());
            for _ in 0..6 {
                let forced = path.starts_with("::");
                let mut cur = path.trim_start_matches("::");
                let local;
                if let Some((head, tail)) = cur.split_once("::")
                    && head != "crate"
                {
                    let mapped = (!forced)
                        .then(|| unit_root_extern_crates.get(&(unit.as_ref(), head)).copied())
                        .flatten();
                    let name = mapped.unwrap_or(head);
                    let pkg = pkg_by_dir.get(pkg_dir);
                    let as_crate = if mapped == Some("crate") {
                        true
                    } else if let Some(dep) = pkg.and_then(|p| lookup_pkg_dep(p, name)) {
                        let CargoDepTarget::WorkspaceLib {
                            pkg_dir: dir,
                            lib_unit,
                        } = dep
                        else {
                            return None;
                        };
                        pkg_dir = dir;
                        unit = Cow::Borrowed(lib_unit.as_str());
                        true
                    } else if let Some(p) = pkg
                        && name == p.crate_ident
                        && p.lib_dir.is_some()
                    {
                        unit = Cow::Owned(format!("{}#lib", p.pkg_dir));
                        true
                    } else if pkg.is_none_or(|p| !p.has_any_dep_table)
                        && let Some(libs) = crate_ident_to_lib_units.get(name)
                    {
                        let [lib] = libs.as_slice() else { return None };
                        unit = Cow::Borrowed(lib);
                        pkg_dir = lib.strip_suffix("#lib").unwrap();
                        true
                    } else {
                        false
                    };
                    if as_crate {
                        local = format!("crate::{tail}");
                        cur = &local;
                    }
                }

                let (module, name) = cur.rsplit_once("::")?;
                let key = (unit.as_ref(), module, name);
                if let Some(target) = by_unit_mod_item.get(&key) {
                    return *target;
                }
                if let Some((parent, _)) = module.rsplit_once("::")
                    && let Some(Some(dr)) =
                        by_unit_mod_item.get(&(unit.as_ref(), parent, &cur[parent.len() + 2..]))
                {
                    return Some(*dr);
                }

                if let Some(next) = unit_reexports.get(&key) {
                    path = Cow::Borrowed(next);
                } else if unit == start_unit
                    && let Some(next) = unit_private_mod_imports.get(&key)
                {
                    path = Cow::Borrowed(next);
                } else if let Some(globs) = unit_glob_reexports.get(&(unit.as_ref(), module))
                    && let [glob] = globs.as_slice()
                {
                    path = Cow::Owned(format!("{glob}::{name}"));
                } else if cur.starts_with("crate::") {
                    let mut prefix = module;
                    let next = loop {
                        let (parent, symbol) = prefix.rsplit_once("::")?;
                        if let Some(reexp) = unit_reexports.get(&(unit.as_ref(), parent, symbol)) {
                            break format!("{reexp}::{}", &cur[prefix.len() + 2..]);
                        }
                        prefix = parent;
                    };
                    path = Cow::Owned(next);
                } else {
                    break;
                }
            }
            None
        };

    let file_of = |dr: DefRef| extracted_files[dr.file_idx as usize].1;
    let definition = |dr: DefRef| &file_of(dr).defs[dr.def_idx as usize];

    // More than one match at the closest scope means an ambiguous reference.
    fn nearest(ids: impl Iterator<Item = DefRef>, rank: impl Fn(DefRef) -> u8) -> Option<DefRef> {
        let mut best = u8::MAX;
        let mut result = None;
        for dr in ids {
            let priority = rank(dr);
            if priority < best {
                best = priority;
                result = Some(dr);
            } else if priority == best {
                result = None;
                if best == 0 {
                    break;
                }
            }
        }
        result
    }

    let pick_unique_scoped = |ids: &[DefRef], unit: &str, pkg: &str, only_traits: bool| {
        let matches = ids
            .iter()
            .copied()
            .filter(|&dr| !only_traits || definition(dr).kind == RustItemKind::Trait);
        nearest(matches, |dr| {
            let file = file_of(dr);
            if file.unit_id.as_ref() == unit {
                0
            } else if file.pkg_dir.as_ref() == pkg {
                1
            } else {
                2
            }
        })
    };

    let empty = Imports::default();
    struct Implementation<'a> {
        owner: &'a str,
        method: Option<&'a str>,
        line: usize,
        target: DefRef,
    }
    let mut implementations = HashMap::<usize, Vec<Implementation>>::new();
    let mut impl_method_to_trait_method = HashMap::new();

    for (fi, (_, file)) in extracted_files.iter().enumerate() {
        if !complete {
            break;
        }
        let (pkg, unit) = (file.pkg_dir.as_ref(), file.unit_id.as_ref());
        for (module, owner, raw, line, methods) in &file.trait_impls {
            let aliases = &modules.get(&(fi, module)).unwrap_or(&empty).aliases;
            let resolved = aliases
                .get(raw.as_str())
                .map(|s| s.to_string())
                .or_else(|| {
                    let (head, tail) = raw.split_once("::")?;
                    aliases.get(head).map(|mapped| format!("{mapped}::{tail}"))
                })
                .unwrap_or_else(|| resolve_relative_rust_path(module, raw));
            let Some(target) = resolve_target_in_unit(pkg, unit, &resolved).or_else(|| {
                let short = raw.rsplit("::").next()?;
                pick_unique_scoped(by_name.get(short)?, unit, pkg, true)
            }) else {
                continue;
            };
            let links = implementations.entry(fi).or_default();
            links.push(Implementation {
                owner,
                method: None,
                line: *line,
                target,
            });
            let trait_name = &definition(target).name;
            for (method, line) in methods {
                let qualified = format!("{trait_name}::{method}");
                let matching = by_qualified
                    .get(qualified.as_str())
                    .into_iter()
                    .flatten()
                    .copied()
                    .filter(|dr| dr.file_idx == target.file_idx);
                let Some(trait_method) = nearest(matching, |_| 0) else {
                    continue;
                };
                links.push(Implementation {
                    owner,
                    method: Some(method),
                    line: *line,
                    target: trait_method,
                });
                let implementation = format!("{owner}::{method}");
                if let Some(&dr) = by_qualified
                    .get(implementation.as_str())
                    .into_iter()
                    .flatten()
                    .find(|dr| {
                        dr.file_idx as usize == fi && definition(**dr).line as usize == *line
                    })
                {
                    impl_method_to_trait_method.insert(dr, trait_method);
                }
            }
        }
    }

    let resolve_one_file = |file_idx: usize| -> (usize, Vec<SemanticEdge>) {
        let (rel, extracted) = extracted_files[file_idx];
        if exact_covered_from_files.contains(rel) {
            return (file_idx, Vec::new());
        }
        let mut local_edges = Vec::new();
        let mut local_seen = HashSet::new();
        let mut link = |symbol: &str, line: usize, target: DefRef, kind, source, detail: String| {
            let def = definition(target);
            if !complete && (target.file_idx as usize == file_idx || def.kind != RustItemKind::Fn) {
                return;
            }
            let name = def.qualified_str();
            if local_seen.insert((symbol.to_owned(), line, target.file_idx, name, kind)) {
                local_edges.push(SemanticEdge::new(
                    (rel, symbol.to_owned(), line),
                    (
                        extracted_files[target.file_idx as usize].0,
                        name.to_owned(),
                        def.line as usize,
                    ),
                    kind,
                    source,
                    detail,
                ));
            }
        };
        let (caller_pkg_dir, caller_unit): (&str, &str) = (&extracted.pkg_dir, &extracted.unit_id);
        let resolve = |target: &str| resolve_target_in_unit(caller_pkg_dir, caller_unit, target);
        // Join each import to its owner's methods once. The active scope below
        // still decides which alias is visible at each call site.
        let mut imported_methods = HashMap::<&str, Vec<(&str, &str, DefRef)>>::new();
        let mut locals = Vec::new();
        for (imp, target) in extracted.imports.iter().zip(&targets[file_idx]) {
            if let Some(span) = imp.fn_span {
                locals.push((span, imp, target.as_str()));
            }
            if complete
                && !imp.is_glob
                && let Some(dr) = resolve(target)
            {
                let owner = imp.alias.as_str();
                if let Some(methods) = methods_by_owner.get(&(dr.file_idx, owner)) {
                    for &method in methods {
                        imported_methods
                            .entry(&definition(method).name)
                            .or_default()
                            .push((owner, target, method));
                    }
                }
                if dr.file_idx as usize == file_idx {
                    continue;
                }
                let kind = if imp.is_pub {
                    EdgeKind::ReExports
                } else {
                    EdgeKind::Imports
                };
                link(
                    "<module>",
                    imp.line,
                    dr,
                    kind,
                    EdgeSource::SyntaxInferred,
                    format!("rust_use:{}", imp.target_path.trim_start_matches("::")),
                );
            }
        }
        for item in implementations.get(&file_idx).into_iter().flatten() {
            let owner = item.owner;
            let (symbol, detail) = match item.method {
                Some(name) => (
                    format!("{owner}::{name}"),
                    format!("rust_impl_method:{owner}::{name}"),
                ),
                None => (
                    owner.to_string(),
                    format!("rust_impl:{} for {owner}", definition(item.target).name),
                ),
            };
            link(
                &symbol,
                item.line,
                item.target,
                EdgeKind::ImplementsTrait,
                EdgeSource::SyntaxInferred,
                detail,
            );
        }

        // collect_calls visits nodes in source order. Function spans nest or are
        // disjoint, so the innermost active imports always expire first.
        locals.sort_by_key(|&((start, end), _, _)| (start, std::cmp::Reverse(end)));
        let mut locals = locals.into_iter().peekable();
        let mut active = Vec::new();
        let mut scope_mod = None;
        let mut scope = Cow::Borrowed(&empty);
        for call in &extracted.calls {
            let caller_fn = call.caller_fn.as_str();
            let call_mod = call.call_mod.as_str();
            let callee = call.callee.as_str();
            let is_method = call.is_method;
            while let Some(&(end, _, _)) = active.last()
                && end < call.call_byte
            {
                active.pop();
                scope_mod = None;
            }
            while let Some(((_, end), imp, target)) =
                locals.next_if(|&((start, _), _, _)| start <= call.call_byte)
            {
                if end >= call.call_byte {
                    active.push((end, imp, target));
                    scope_mod = None;
                }
            }
            if scope_mod != Some(call_mod) {
                scope_mod = Some(call_mod);
                scope = Cow::Borrowed(modules.get(&(file_idx, call_mod)).unwrap_or(&empty));
                for &(_, imp, target) in &active {
                    if imp.scope_mod == call_mod {
                        scope.to_mut().add(imp, target);
                    }
                }
            }
            let alias_map = &scope.aliases;
            let extern_alias_heads = &scope.externs;
            let glob_mods = &scope.globs;
            let recursive = |dr: DefRef| {
                dr.file_idx as usize == file_idx && definition(dr).qualified_str() == caller_fn
            };
            let mut emit = |target, source, detail| {
                // Check visibility after ranking. Dropping an inaccessible
                // method does not prove which type an untyped receiver has.
                let def = definition(target);
                let file = file_of(target);
                if def.qualified.is_some()
                    && !def.is_pub
                    && (file.unit_id.as_ref() != caller_unit
                        || !in_module(call_mod, file.def_mod_path_str(def)))
                {
                    return;
                }
                if !recursive(target) {
                    link(
                        caller_fn,
                        call.line,
                        target,
                        EdgeKind::Calls,
                        source,
                        detail,
                    );
                }
            };
            let method = |name: &str, owner_file: usize, allow_self: bool| {
                let owner_unit = &extracted_files[owner_file].1.unit_id;
                let matching = by_qualified.get(name)?.iter().copied().filter(|&dr| {
                    &file_of(dr).unit_id == owner_unit
                        && (complete || dr.file_idx as usize == owner_file)
                        && (!is_method || definition(dr).takes_self)
                        && (allow_self || !recursive(dr))
                });
                nearest(matching, |dr| u8::from(dr.file_idx as usize != owner_file))
            };

            let self_qualified =
                caller_fn
                    .rsplit_once("::")
                    .and_then(|(owner, _)| match is_method {
                        true if call.on_self => Some(format!("{owner}::{callee}")),
                        false => callee
                            .strip_prefix("Self::")
                            .map(|name| format!("{owner}::{name}")),
                        _ => None,
                    });
            if let Some(name) = self_qualified
                && let Some(target) = method(&name, file_idx, true)
            {
                emit(
                    target,
                    EdgeSource::SyntaxInferred,
                    format!("rust_self_call:{name}"),
                );
                continue;
            }

            if is_method {
                let Some(ids) = by_name.get(callee) else {
                    continue;
                };
                let receiver = call.receiver_type.as_deref().and_then(|ty| {
                    if let Some(target) = alias_map.get(ty).and_then(|mapped| resolve(mapped)) {
                        return Some(target);
                    }
                    if let Some((head, tail)) = ty.split_once("::") {
                        if let Some(base) = alias_map.get(head) {
                            return resolve(&format!("{base}::{tail}"));
                        }
                        return resolve(&resolve_relative_rust_path(call_mod, ty))
                            .or_else(|| resolve(&format!("{call_mod}::{ty}")));
                    }
                    resolve(&format!("{call_mod}::{ty}"))
                        .or_else(|| {
                            glob_mods
                                .iter()
                                .find_map(|gm| resolve(&format!("{gm}::{ty}")))
                        })
                        .or_else(|| {
                            let local = by_name.get(ty)?.iter().copied().filter(|&dr| {
                                dr.file_idx as usize == file_idx
                                    && matches!(
                                        definition(dr).kind,
                                        RustItemKind::Struct
                                            | RustItemKind::Enum
                                            | RustItemKind::Trait
                                            | RustItemKind::Type
                                    )
                            });
                            nearest(local, |_| 0)
                        })
                });

                // An inferred receiver selects a qualified name directly. Scanning
                // every type with this method name is only necessary for ambiguous calls.
                if let Some(owner) = receiver {
                    let ty = &definition(owner).name;
                    if let Some(dr) =
                        method(&format!("{ty}::{callee}"), owner.file_idx as usize, false)
                    {
                        emit(
                            dr,
                            EdgeSource::SyntaxInferred,
                            format!("rust_typed_method:{ty}.{callee}"),
                        );
                        if let Some(&trait_method) = impl_method_to_trait_method.get(&dr)
                            && trait_method != dr
                        {
                            emit(
                                trait_method,
                                EdgeSource::SyntaxInferred,
                                format!("rust_trait_method_call:.{callee}"),
                            );
                        }
                        continue;
                    }
                }

                // 局部图不能证明方法唯一。显式泛型调用也不能仅靠名称推断，
                // 例如字符串的 parse::<usize>() 可能与项目内的 parse 重名。
                if !complete || call.explicit_types {
                    continue;
                }
                let mut scoped = Vec::new();
                if let Some(list) = methods_by_file.get(&(file_idx as u32, callee)) {
                    scoped.extend(list.iter().copied().filter(|&dr| !recursive(dr)));
                }
                if let Some(list) = methods_by_mod.get(&(caller_unit, call_mod, callee)) {
                    scoped.extend(list.iter().copied().filter(|&dr| !recursive(dr)));
                }
                if let Some(methods) = imported_methods.get(callee) {
                    scoped.extend(methods.iter().filter_map(|&(owner, target, dr)| {
                        (alias_map.get(owner).copied() == Some(target) && !recursive(dr))
                            .then_some(dr)
                    }));
                }
                if !glob_mods.is_empty() {
                    let candidates = ids
                        .iter()
                        .copied()
                        .filter(|&dr| definition(dr).takes_self && !recursive(dr));
                    for dr in candidates {
                        let def = definition(dr);
                        let owner = def.qualified_str().split("::").next().unwrap();
                        if glob_mods.iter().any(|gm| {
                            resolve(&format!("{gm}::{owner}")).is_some_and(|id| id.file_idx == dr.file_idx)
                        }) {
                            scoped.push(dr);
                        }
                    }
                }
                scoped.sort_unstable_by_key(|dr| (dr.file_idx, dr.def_idx));
                scoped.dedup_by_key(|dr| (dr.file_idx, dr.def_idx));

                if let [target] = scoped.as_slice() {
                    emit(
                        *target,
                        EdgeSource::SyntaxInferred,
                        format!("rust_method_call:.{callee}"),
                    );
                    continue;
                }
                if let Some(&first) = scoped.first() {
                    // A trait and its implementations may all be in scope.
                    let family =
                        |dr: DefRef| impl_method_to_trait_method.get(&dr).copied().unwrap_or(dr);
                    let root = family(first);
                    if scoped.iter().all(|&dr| family(dr) == root) {
                        emit(
                            root,
                            EdgeSource::SyntaxInferred,
                            format!("rust_trait_method_call:.{callee}"),
                        );
                    } else if scoped.len() <= 4 {
                        for dr in scoped {
                            emit(
                                dr,
                                EdgeSource::DynamicCandidate,
                                format!("rust_ambiguous_method:.{callee}"),
                            );
                        }
                    }
                    continue;
                }

                let capped_candidates = unit_methods_capped
                    .get(&(caller_unit, callee))
                    .is_some_and(|candidates| candidates.len() == UNIT_METHOD_CANDIDATE_CAP);
                let unit: Vec<_> = unit_methods_capped
                    .get(&(caller_unit, callee))
                    .into_iter()
                    .flatten()
                    .copied()
                    .filter(|&dr| !recursive(dr))
                    .collect();
                // A full candidate bucket may have hidden additional definitions. Do
                // not turn the incomplete post-filter set into a false unique edge.
                match unit.as_slice() {
                    [dr] if !capped_candidates => emit(
                        *dr,
                        EdgeSource::SyntaxInferred,
                        format!("rust_unique_method:.{callee}"),
                    ),
                    [] if !capped_candidates && !glob_mods.is_empty() => {
                        let candidates = ids
                            .iter()
                            .copied()
                            .filter(|&dr| definition(dr).takes_self && !recursive(dr));
                        if let Some(dr) = nearest(candidates, |_| 0) {
                            emit(
                                dr,
                                EdgeSource::SyntaxInferred,
                                format!("rust_unique_method:.{callee}"),
                            );
                        }
                    }
                    choices if !capped_candidates && choices.len() <= 4 => {
                        for &dr in choices {
                            emit(
                                dr,
                                EdgeSource::DynamicCandidate,
                                format!("rust_ambiguous_unit_method:.{callee}"),
                            );
                        }
                    }
                    _ => {}
                }
                continue;
            }

            if let Some(mapped) = alias_map.get(callee)
                && let Some(dr) = resolve(mapped)
            {
                emit(
                    dr,
                    EdgeSource::SyntaxInferred,
                    format!("rust_use_call:{}", mapped.trim_start_matches("::")),
                );
                continue;
            }
            if let Some((head, tail)) = callee.split_once("::") {
                let external = |name: &str| {
                    is_extern_crate_head(caller_pkg_dir, caller_unit, name)
                        || crate_ident_to_lib_units.contains_key(name)
                };
                let non_local = matches!(head, "" | "crate" | "self" | "super") || external(head);
                let alias = alias_map.get(head);
                let (path, reason) = match alias {
                    Some(base) => (format!("{base}::{tail}"), "rust_scoped_use_call"),
                    None => (
                        resolve_relative_rust_path(call_mod, callee),
                        "rust_path_call",
                    ),
                };
                if let Some(dr) = resolve(&path) {
                    emit(
                        dr,
                        EdgeSource::SyntaxInferred,
                        format!("{reason}:{}", path.trim_start_matches("::")),
                    );
                    continue;
                }
                if non_local {
                    continue;
                }
                if alias.is_none() {
                    let child = format!("{call_mod}::{callee}");
                    if let Some(dr) = resolve(&child) {
                        emit(
                            dr,
                            EdgeSource::SyntaxInferred,
                            format!("rust_path_call:{child}"),
                        );
                        continue;
                    }
                }
                if complete
                    && !extern_alias_heads.contains(head)
                    && !alias.is_some_and(|p| {
                        external(p.trim_start_matches("::").split("::").next().unwrap())
                    })
                    && let Some(ids) = by_qualified.get(callee)
                    && let Some(dr) = pick_unique_scoped(ids, caller_unit, caller_pkg_dir, false)
                {
                    emit(
                        dr,
                        EdgeSource::SyntaxInferred,
                        format!("rust_assoc_call:{callee}"),
                    );
                }
                continue;
            }

            let imported = glob_mods.iter().find_map(|gm| {
                let path = format!("{gm}::{callee}");
                resolve(&path).map(|dr| (dr, path))
            });
            if let Some((dr, path)) = imported {
                emit(
                    dr,
                    EdgeSource::SyntaxInferred,
                    format!("rust_glob_call:{}", path.trim_start_matches("::")),
                );
            } else if let Some(dr) = resolve(&format!("{call_mod}::{callee}")) {
                emit(
                    dr,
                    EdgeSource::SyntaxInferred,
                    format!("rust_mod_call:{call_mod}::{callee}"),
                );
            } else if complete && let Some(ids) = pub_fn_by_pkg.get(&(caller_pkg_dir, callee)) {
                let public = ids.iter().copied().filter(|&dr| {
                    dr.file_idx as usize != file_idx && !recursive(dr)
                });
                if let Some(dr) = nearest(public, |_| 0) {
                    emit(
                        dr,
                        EdgeSource::SyntaxInferred,
                        format!("rust_unique_fn:{callee}"),
                    );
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
    let canon_root = semantic_root(root)?;
    let matches_prev = |st: &RustWorkspacePrevState| {
        st.root == canon_root
            && st.worktree_id == worktree_id
            && st.config_hash == expected_cfg
            && st.tree_stamp == prev_tree_stamp
    };
    let Some(prev_state) = tracker
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .find(|st| matches_prev(st))
        .cloned()
    else {
        return Ok(None);
    };
    let prepared = prepare_rust_workspace(canon_root.clone(), Some((&prev_state, new_tree_stamp)))?;
    if prepared.config_hash != expected_cfg
        || prepared.tree_stamp != new_tree_stamp
        || prev_state.preparation_key != prepared.pkg_layout_key
    {
        return Ok(None);
    }
    let changed_count = prepared
        .hashes
        .iter()
        .filter(|(rel, hash)| {
            prev_state
                .files
                .get(*rel)
                .is_none_or(|f| f.blake3_hash != **hash)
        })
        .take(MAX_INCREMENTAL_DIRTY_FILES + 1)
        .count();
    if changed_count > MAX_INCREMENTAL_DIRTY_FILES {
        return Ok(None);
    }
    let extracted_files = prepared.extract_files()?;
    let (dirty_indices, removed_files) = {
        let (mut removed, mut affected_hashes, mut first_changed) =
            (Vec::new(), Vec::new(), HashMap::new());
        let empty_fp = std::collections::hash_map::DefaultHasher::new().finish();
        let mut priv_import_scopes = Vec::new();

        for (old_rel, old_meta) in &prev_state.files {
            if !prepared.hashes.contains_key(old_rel) {
                if old_meta.reexport_fingerprint != empty_fp {
                    return Ok(None);
                }
                if old_meta.priv_mod_import_fingerprint != empty_fp {
                    // The checked Cargo layout still identifies the removed module.
                    let (_, unit, module) = prepared.packages.classify(old_rel);
                    priv_import_scopes.push((unit, module));
                }
                removed.push(old_rel.clone());
                first_changed.insert(old_rel.as_str(), 0);
                affected_hashes.extend(old_meta.definitions.iter().map(|d| d.key.0));
            }
        }
        let mut changed_or_added = Vec::new();
        for (fi, (rel, ext)) in extracted_files.iter().enumerate() {
            match prev_state.files.get(rel) {
                None => {
                    if ext.reexport_fingerprint != empty_fp {
                        return Ok(None);
                    }
                    if ext.priv_mod_import_fingerprint != empty_fp {
                        priv_import_scopes.push((
                            ext.links.unit_id.to_string(),
                            ext.links.mod_path.to_string(),
                        ));
                    }
                    changed_or_added.push(fi);
                    affected_hashes.extend(ext.links.defs.iter().map(|d| hash_ident_u64(&d.name)));
                }
                Some(old_meta) => {
                    if old_meta.blake3_hash != ext.blake3_hash
                        || old_meta.unit_mod_fp
                            != hash_unit_mod(&ext.links.unit_id, &ext.links.mod_path)
                    {
                        if old_meta.reexport_fingerprint != ext.reexport_fingerprint {
                            return Ok(None);
                        }
                        if old_meta.priv_mod_import_fingerprint != ext.priv_mod_import_fingerprint {
                            priv_import_scopes.push((
                                ext.links.unit_id.to_string(),
                                ext.links.mod_path.to_string(),
                            ));
                        }
                        changed_or_added.push(fi);
                        if let Some(line) = first_affected_line(
                            &old_meta.definitions,
                            &ext.links.definition_stamps(),
                            &mut affected_hashes,
                        ) {
                            first_changed.insert(rel.as_str(), line);
                        }
                    }
                }
            }
        }
        if removed.len() + changed_or_added.len() > MAX_INCREMENTAL_DIRTY_FILES {
            return Ok(None);
        }
        let imports_changed = |file: &RustFileLinks| {
            priv_import_scopes.iter().any(|(unit, module)| {
                file.unit_id.as_ref() == unit && in_module(&file.mod_path, module)
            })
        };
        // A caller can use only an alias or the method name. Follow both
        // kinds of indirection before consulting the per-file reference sets.
        if !affected_hashes.is_empty() || !priv_import_scopes.is_empty() {
            let mut dependents = HashMap::<u64, Vec<u64>>::new();
            for (_, file) in &extracted_files {
                for import in &file.links.imports {
                    if import.is_glob || import.fn_span.is_some() {
                        continue;
                    }
                    let name = symbol_tail_name(&import.target_path);
                    if name != import.alias {
                        dependents
                            .entry(hash_ident_u64(name))
                            .or_default()
                            .push(hash_ident_u64(&import.alias));
                    }
                }
                for (_, _, tr, _, methods) in &file.links.trait_impls {
                    let names = methods.iter().map(|(name, _)| hash_ident_u64(name));
                    if imports_changed(&file.links) {
                        affected_hashes.extend(names);
                    } else {
                        dependents
                            .entry(hash_ident_u64(symbol_tail_name(tr)))
                            .or_default()
                            .extend(names);
                    }
                }
            }
            let mut i = 0;
            while i < affected_hashes.len() {
                if let Some(next) = dependents.remove(&affected_hashes[i]) {
                    affected_hashes.extend(next);
                }
                i += 1;
            }
        }
        affected_hashes.sort_unstable();
        affected_hashes.dedup();
        if affected_hashes.len() > MAX_AFFECTED_DEF_HASHES {
            return Ok(None);
        }

        let has_bloom = !affected_hashes.is_empty();
        let mut dirty_set: HashSet<usize> = changed_or_added.into_iter().collect();
        if has_bloom || !first_changed.is_empty() || !priv_import_scopes.is_empty() {
            for (fi, (rel, ext)) in extracted_files.iter().enumerate() {
                if dirty_set.contains(&fi) {
                    continue;
                }
                let dep_hit = prev_state.files.get(rel).map_or_else(
                    || {
                        has_bloom
                            && affected_hashes
                                .iter()
                                .any(|h| ext.ref_bloom.contains_hash(*h))
                    },
                    |old| {
                        (!first_changed.is_empty()
                            && old.last_target_lines.iter().any(|(path, last)| {
                                first_changed
                                    .get(path.as_ref())
                                    .is_some_and(|first| last >= first)
                            }))
                            || (has_bloom
                                && affected_hashes
                                    .iter()
                                    .any(|h| old.ref_bloom.contains_hash(*h)))
                    },
                );
                if imports_changed(&ext.links) || dep_hit {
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
    drop(prev_state);
    {
        let mut guard = tracker.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(state) = guard.iter_mut().find(|st| matches_prev(st)) {
            let prev_state = Arc::make_mut(state);
            for rf in &removed_files {
                prev_state.files.remove(rf);
            }
            for (rel, meta) in new_meta_updates {
                prev_state.files.insert(rel, meta);
            }
            prev_state.tree_stamp = new_tree_stamp.to_string();
            prev_state.watch_seq = prepared.watch_seq;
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

fn index_rust_worktree_inner(
    root: &Path,
    worktree_id: &str,
    tracker: &RustWorkspaceTracker,
) -> Result<SemanticIndexSnapshot> {
    let prepared = prepare_rust_workspace(semantic_root(root)?, None)?;
    let extracted_files = prepared.extract_files()?;
    let PreparedRustWorkspace {
        root: canon_root,
        scip,
        config_hash,
        tree_stamp,
        packages,
        pkg_layout_key,
        watch_seq,
        ..
    } = prepared;
    let exports: Vec<ExportedSymbolSig> = extracted_files
        .iter()
        .flat_map(|(_, ext)| ext.exports.iter().cloned())
        .collect();

    // A missing SCIP overlay is a valid syntax-only indexing mode. Once an
    // overlay was loaded, extraction errors propagate instead of becoming empty edges.
    let exact_seed_edges = scip.into_edges(&canon_root)?.unwrap_or_default();
    let exact_covered_from_files: HashSet<String> = exact_seed_edges
        .iter()
        .map(|e| e.from_file.clone())
        .collect();
    let per_file_resolved =
        resolve_rust_files_subset(&extracted_files, None, &packages, &exact_covered_from_files);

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
        guard.push(Arc::new(RustWorkspacePrevState {
            root: canon_root,
            worktree_id: worktree_id.to_string(),
            config_hash: config_hash.clone(),
            tree_stamp: tree_stamp.clone(),
            preparation_key: pkg_layout_key,
            files: tracker_files,
            watch_seq,
        }));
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
        parse_issue: None,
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
    use crate::test_project::write_file;
    use tempfile::tempdir;

    #[test]
    fn cargo_target_precedence_and_renamed_dependencies_use_the_selected_package() {
        let temp = tempdir().unwrap();
        let root = temp.path();
        for dir in ["one", "two"] {
            fs::create_dir_all(root.join(dir).join("src")).unwrap();
            fs::write(root.join(dir).join("src/lib.rs"), "pub fn pick() {}").unwrap();
            fs::write(
                root.join(dir).join("Cargo.toml"),
                "[package]\nname = 'same'\n",
            )
            .unwrap();
        }
        fs::create_dir_all(root.join("client/custom")).unwrap();
        fs::create_dir_all(root.join("client/tests")).unwrap();
        fs::write(root.join("client/custom/root.rs"), "pub fn f() {}").unwrap();
        fs::write(root.join("client/custom/main.rs"), "fn main() {}").unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[workspace.dependencies]\nchosen = { package='same', path='one' }\n",
        )
        .unwrap();
        let manifest = format!(
            "[package]\nname='app'\nautotests=false\n[lib]\npath='custom/root.rs'\n[[bin]]\nname='runner'\npath='custom/main.rs'\n[dependencies]\nsame='1'\nchosen.workspace=true\n[dev-dependencies.other]\npackage='same'\npath='{}'\n",
            root.join("two").display()
        );
        fs::write(root.join("client/Cargo.toml"), manifest).unwrap();
        let prepared = prepare_rust_workspace(semantic_root(root).unwrap(), None).unwrap();
        let cargo = &prepared.packages;
        assert_eq!(
            cargo.classify("client/custom/main.rs").1,
            "client#bin:runner"
        );
        assert_eq!(cargo.classify("client/custom/helper.rs").1, "client#lib");
        assert_eq!(cargo.classify("client/tests/helper.rs").1, "client#lib");
        let pkg = &cargo.by_dir["client"];
        assert_eq!(pkg.normal_deps["same"], CargoDepTarget::ExternalOrAmbiguous);
        assert!(
            matches!(&pkg.normal_deps["chosen"], CargoDepTarget::WorkspaceLib {pkg_dir, ..} if pkg_dir == "one")
        );
        assert!(
            matches!(&pkg.dev_deps["other"], CargoDepTarget::WorkspaceLib {pkg_dir, ..} if pkg_dir == "two")
        );
    }

    #[test]
    fn dot_calls_exclude_static_functions_but_keep_typed_receivers() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        write_file(
            root.join("Cargo.toml"),
            "[package]\nname='demo'\nversion='0.1.0'\n",
        );
        write_file(
            root.join("src/lib.rs"),
            r#"pub struct Snapshot;
impl Snapshot {
    pub fn collect() -> Self { Self }
    pub fn consume(self: Box<Self>) {}
    pub fn len(&self) -> usize { 0 }
}
fn unrelated() { let _: Vec<_> = (0..5).collect(); }
fn real(s: Box<Snapshot>) { Snapshot::collect(); s.len(); s.consume(); }
"#,
        );
        let graph = index_rust_worktree(root, "demo").unwrap();
        let calls: Vec<_> = graph
            .edges
            .iter()
            .filter(|e| e.kind == EdgeKind::Calls)
            .collect();
        assert!(
            !calls
                .iter()
                .any(|e| e.from_symbol == "unrelated" && e.to_symbol == "Snapshot::collect"),
            "{calls:?}"
        );
        for name in ["Snapshot::collect", "Snapshot::consume", "Snapshot::len"] {
            assert!(
                calls
                    .iter()
                    .any(|e| e.from_symbol == "real" && e.to_symbol == name),
                "{name}: {calls:?}"
            );
        }
    }

    #[test]
    fn explicit_type_arguments_preserve_method_receivers_and_associated_paths() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        write_file(
            root.join("Cargo.toml"),
            "[package]\nname='demo'\nversion='0.1.0'\n",
        );
        write_file(
            root.join("src/lib.rs"),
            r#"pub struct Parser<T>(T);
impl<T> Parser<T> {
    pub fn from_value(v: T) -> Self { Self(v) }
    pub fn read<U: Default>(&self) -> U { U::default() }
}
pub struct Other;
impl Other { pub fn read<U: Default>(&self) -> U { U::default() } }
fn parse() {
    let parser = Parser::<u8>::from_value(1);
    let value = parser.read::<Vec<u8>>();
    assert_eq!(parser.read::<u16>(), 0);
    let _ = value;
    let _ = "10".parse::<usize>();
    let _: Vec<_> = (0..5).collect::<Vec<_>>();
}
impl Other {
    pub fn parse<T>(&self, _: T) {}
    pub fn collect(&self) {}
}"#,
        );
        let graph = index_rust_worktree(root, "demo").unwrap();
        let mut calls: Vec<_> = graph
            .edges
            .iter()
            .filter(|e| e.from_symbol == "parse" && e.kind == EdgeKind::Calls)
            .map(|e| (e.from_line, e.to_symbol.as_str()))
            .collect();
        calls.sort_unstable();
        assert_eq!(
            calls,
            [
                (9, "Parser::from_value"),
                (10, "Parser::read"),
                (11, "Parser::read")
            ]
        );
    }

    #[test]
    fn generic_read_does_not_transfer_the_parser_type_to_the_result() {
        let source = r#"struct Parser;
#[derive(Default)] struct Other;
impl Parser {
    fn read<T: Default>(&self) -> T { T::default() }
    fn finish(&self) {}
}
impl Other { fn finish(&self) {} }
fn parse(parser: Parser) {
    let value = parser.read::<Other>();
    value.finish();
}"#;
        let ast = RustFileAst::parse("src/lib.rs", "crate", source, ResolutionScope::Worktree);
        let finish = ast
            .calls
            .iter()
            .find(|call| call.callee == "finish")
            .unwrap();
        assert_ne!(finish.receiver_type.as_deref(), Some("Parser"));
    }

    #[test]
    fn nested_expression_macros_keep_offsets_and_skip_opaque_arguments() {
        let source = format!(
            "fn run() {{\n    {}\n    read(){};\n    dbg!(custom!(hidden()));\n    dbg!(dbg!(a()), b());\n}}",
            "dbg!(".repeat(64),
            ",)".repeat(64),
        );
        let ast = RustFileAst::parse("src/lib.rs", "crate", &source, ResolutionScope::Candidates);
        let calls: Vec<_> = ast
            .calls
            .iter()
            .map(|call| (call.callee.as_str(), call.line, call.call_byte))
            .collect();
        assert_eq!(
            calls,
            [
                ("read", 3, source.find("read()").unwrap()),
                ("a", 5, source.find("a()").unwrap()),
                ("b", 5, source.find("b()").unwrap()),
            ]
        );
    }

    #[test]
    fn nested_macro_bindings_are_local_to_their_arguments() {
        let source = r#"fn run(value: Outer) {
    dbg!({
        let value: Inner = make(value.first());
        dbg!(value.second());
    });
    value.last();
}"#;
        let ast = RustFileAst::parse("src/lib.rs", "crate", source, ResolutionScope::Candidates);
        let methods: Vec<_> = ast
            .calls
            .iter()
            .filter(|call| call.is_method)
            .map(|call| (call.callee.as_str(), call.receiver_type.as_deref()))
            .collect();
        assert_eq!(
            methods,
            [
                ("first", Some("Outer")),
                ("second", Some("Inner")),
                ("last", Some("Outer")),
            ]
        );
    }

    #[test]
    fn macro_calls_keep_source_positions_and_skip_non_expressions() {
        let source = r#"fn smoke(value: Sample) {
    std::assert_eq!(
        combined(), 7, "ignored() {}", dbg!(explain())
    );
    debug_assert!(matches!(read::<A, B>(), Some(x) if valid(x)));
    let _ = vec![value.measure(); count()];
    println!("{}", format!("{}", crate::detail()));
    assert_ne! { actual(), expected(), /* hidden() */ }
    custom!(not_an_expression());
    stringify!(never_called());
    assert!(true, "text_only()");
    assert!(matches!(probe(), Ok(_), // not_called()
    ));
}"#;
        let ast = RustFileAst::parse("src/lib.rs", "crate", source, ResolutionScope::Worktree);
        let calls: Vec<_> = ast
            .calls
            .iter()
            .map(|call| {
                assert_eq!(call.caller_fn, "smoke");
                assert_eq!(
                    call.call_byte,
                    source
                        .find(if call.is_method {
                            "value.measure"
                        } else {
                            &call.callee
                        })
                        .unwrap()
                );
                (
                    call.callee.as_str(),
                    call.line,
                    call.receiver_type.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            calls,
            [
                ("combined", 3, None),
                ("explain", 3, None),
                ("read", 5, None),
                ("valid", 5, None),
                ("measure", 6, Some("Sample")),
                ("count", 6, None),
                ("crate::detail", 7, None),
                ("actual", 8, None),
                ("expected", 8, None),
                ("probe", 12, None),
            ]
        );
    }

    #[test]
    fn macro_callers_resolve_local_imports_in_full_and_delta_indexes() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        write_file(
            root.join("Cargo.toml"),
            "[package]\nname='probe'\nversion='0.1.0'\n",
        );
        write_file(root.join("src/util.rs"), "pub fn combined() -> i32 { 7 }\n");
        let path = root.join("src/lib.rs");
        let source = "mod util;\n#[test]\nfn smoke() {\n    use crate::util::combined as sum;\n    assert_eq!(sum(), 7);\n}\n";
        fs::write(&path, source).unwrap();
        let tracker = RustWorkspaceTracker::default();
        let before = index_rust_worktree_inner(root, "probe", &tracker).unwrap();
        let assert_caller = |edges: &[SemanticEdge], line| {
            let calls = edges
                .iter()
                .filter(|e| e.kind == EdgeKind::Calls)
                .collect::<Vec<_>>();
            assert_eq!(calls.len(), 1, "{edges:?}");
            let call = calls[0];
            assert_eq!(call.from_symbol, "smoke");
            assert_eq!(call.from_line, line);
            assert_eq!(call.to_file, "src/util.rs");
            assert_eq!(call.to_symbol, "combined");
        };
        assert_caller(&before.edges, 5);
        fs::write(&path, source.replace("sum()", "\n        dbg!(sum())")).unwrap();
        let (config, tree) = compute_rust_stamps(root);
        let delta = try_index_rust_worktree_delta_inner(
            root,
            "probe",
            &config,
            &before.tree_stamp,
            &tree,
            &tracker,
        )
        .unwrap()
        .unwrap();
        assert_caller(&delta.edges, 6);
        let full = index_rust_worktree_inner(root, "probe", &tracker).unwrap();
        assert_eq!(delta.edges, full.edges);
    }

    #[test]
    fn changing_a_static_function_to_a_method_invalidates_other_callers() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        write_file(
            root.join("Cargo.toml"),
            "[package]\nname='scope'\nversion='0.1.0'\n",
        );
        write_file(
            root.join("src/lib.rs"),
            "mod a; mod b; mod job; fn select() -> a::A { a::A }",
        );
        write_file(
            root.join("src/a.rs"),
            "pub struct A; impl A { pub fn submit(&self) {} }",
        );
        write_file(
            root.join("src/job.rs"),
            "fn run() { crate::select().submit(); }",
        );
        let other = root.join("src/b.rs");
        fs::write(&other, "pub struct B; impl B { pub fn submit() {} }").unwrap();
        let tracker = RustWorkspaceTracker::default();
        let before = index_rust_worktree_inner(root, "scope", &tracker).unwrap();
        let calls = |edges: &[SemanticEdge]| {
            edges
                .iter()
                .filter(|e| e.from_file == "src/job.rs" && e.to_symbol.ends_with("::submit"))
                .cloned()
                .collect::<Vec<_>>()
        };
        let first = calls(&before.edges);
        assert_eq!(first.len(), 1, "{first:?}");
        assert_eq!(first[0].to_file, "src/a.rs");
        fs::write(&other, "pub struct B; impl B { pub fn submit(&self) {} }").unwrap();
        let (config, tree) = compute_rust_stamps(root);
        let delta = try_index_rust_worktree_delta_inner(
            root,
            "scope",
            &config,
            &before.tree_stamp,
            &tree,
            &tracker,
        )
        .unwrap()
        .unwrap();
        let full = index_rust_worktree_inner(root, "scope", &tracker).unwrap();
        let expected = calls(&full.edges);
        assert_eq!(expected.len(), 2, "{expected:?}");
        assert!(
            expected
                .iter()
                .all(|e| e.source == EdgeSource::DynamicCandidate)
        );
        assert!(
            delta.dirty_files.iter().any(|name| name == "src/job.rs"),
            "{delta:?}"
        );
        assert_eq!(calls(&delta.edges), expected);
    }

    #[test]
    fn only_the_unchanged_payload_keeps_the_match_input_type() {
        for (arm, expected) in [
            ("Ok(x) => Some(x)", true),
            ("Ok(x) => { ready(); x }", true),
            ("Some(x) => { let x = Other; Some(x) }", false),
            ("Ok(x) => Some(convert(x))", false),
            ("Err(x) => Some(x)", false),
            ("Ok(x) => Some(y)", false),
        ] {
            let code = format!("fn run() {{ match load() {{ {arm}, _ => None }} }}");
            let tree = parse_tree(GrammarId::Rust, &code).unwrap();
            let body = tree
                .root_node()
                .named_child(0)
                .unwrap()
                .child_by_field_name("body")
                .unwrap();
            let mut expr = body.named_child(0).unwrap();
            if expr.kind() == "expression_statement" {
                expr = expr.named_child(0).unwrap();
            }
            assert_eq!(expr.kind(), "match_expression");
            assert_eq!(forwarded_payload(expr, &code).is_some(), expected, "{arm}");
        }
    }

    #[test]
    fn result_wrappers_keep_the_receiver_from_the_current_block() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        write_file(
            root.join("Cargo.toml"),
            "[package]\nname='receivers'\nversion='0.1.0'\n",
        );
        write_file(
            root.join("src/lib.rs"),
            r#"mod app; mod db;
use app::Engine;
fn run() -> anyhow::Result<()> {
    use anyhow::Context;
    { let handle = Engine::open().with_context(|| "cannot open")?; handle.shutdown(); }
    let handle = match db::Store::open() {
        Ok(value) => { ready(); Some(value) }
        Err(_) => None,
    };
    if let Some(handle) = handle { handle.shutdown(); }
    Ok(())
}
fn ready() {}"#,
        );
        for (file, ty) in [("app", "Engine"), ("db", "Store")] {
            write_file(
                root.join(format!("src/{file}.rs")),
                &format!(
                    "pub struct {ty}; impl {ty} {{ pub fn open() -> std::io::Result<Self> {{ Ok(Self) }} pub fn shutdown(&self) {{}} }}"
                ),
            );
        }
        let graph = index_rust_worktree(root, "scope").unwrap();
        let calls: Vec<_> = graph
            .edges
            .iter()
            .filter(|e| e.from_symbol == "run" && e.to_symbol.ends_with("::shutdown"))
            .map(|e| (e.from_line, e.to_symbol.as_str(), e.source))
            .collect();
        assert_eq!(
            calls,
            [
                (5, "Engine::shutdown", EdgeSource::SyntaxInferred),
                (10, "Store::shutdown", EdgeSource::SyntaxInferred)
            ]
        );
    }

    #[test]
    fn local_callbacks_shadow_functions_only_within_their_scope() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        write_file(
            root.join("Cargo.toml"),
            "[package]\nname='callbacks'\nversion='0.1.0'\n",
        );
        let client = root.join("src/lib.rs");
        let body = "mod factory;
use factory::{open, read};
fn run() {
    open();
    {
        let open = || ();
        open();
    }
    open();
    let callback = |read: fn()| read();
    callback(read);
    read();
}
fn pass(open: impl Fn()) { open(); }
fn nested() {
    let _job = || { let read = || (); read(); };
    read();
}
";
        write_file(
            root.join("src/factory.rs"),
            "pub fn open() {} pub fn read() {}",
        );
        write_file(client.clone(), body);
        let tracker = RustWorkspaceTracker::default();
        let before = index_rust_worktree_inner(root, "scope", &tracker).unwrap();
        let relevant = |edges: &[SemanticEdge]| {
            edges
                .iter()
                .filter(|e| e.kind == EdgeKind::Calls && e.to_file == "src/factory.rs")
                .map(|e| (e.from_line, e.to_symbol.clone()))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            relevant(&before.edges),
            [
                (4, "open".into()),
                (9, "open".into()),
                (12, "read".into()),
                (17, "read".into())
            ]
        );
        fs::write(
            &client,
            body.replace("    open();\n    {", "    read();\n    {"),
        )
        .unwrap();
        let (cfg, tree) = compute_rust_stamps(root);
        let delta = try_index_rust_worktree_delta_inner(
            root,
            "scope",
            &cfg,
            &before.tree_stamp,
            &tree,
            &tracker,
        )
        .unwrap()
        .unwrap();
        let full =
            index_rust_worktree_inner(root, "fresh", &RustWorkspaceTracker::default()).unwrap();
        assert_eq!(relevant(&delta.edges), relevant(&full.edges));
        assert_eq!(relevant(&delta.edges)[0], (4, "read".into()));
    }

    #[test]
    fn module_functions_and_associated_methods_have_distinct_paths() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        write_file(
            root.join("Cargo.toml"),
            "[package]\nname='paths'\nversion='0.1.0'\n",
        );
        let client = root.join("src/lib.rs");
        let body = "mod functions;\nuse functions::read as fetch;\nfn job() { functions::read(); fetch(); functions::Span::read(); }";
        write_file(client.clone(), body);
        write_file(
            root.join("src/functions.rs"),
            "pub struct Span;\nimpl Span { pub fn read() {} }\npub fn read() {}",
        );
        let tracker = RustWorkspaceTracker::default();
        let before = index_rust_worktree_inner(root, "paths", &tracker).unwrap();
        let calls = |edges: &[SemanticEdge]| {
            edges
                .iter()
                .filter(|e| e.from_symbol == "job" && e.kind == EdgeKind::Calls)
                .map(|e| (e.to_symbol.clone(), e.to_line))
                .collect::<Vec<_>>()
        };
        // Same line, same caller and same target share one edge.
        assert_eq!(
            calls(&before.edges),
            [("read".to_owned(), 3), ("Span::read".to_owned(), 2)]
        );
        fs::write(&client, body.replace(" fetch();", "\n fetch();")).unwrap();
        let (config, tree) = compute_rust_stamps(root);
        let delta = try_index_rust_worktree_delta_inner(
            root,
            "paths",
            &config,
            &before.tree_stamp,
            &tree,
            &tracker,
        )
        .unwrap()
        .unwrap();
        let full =
            index_rust_worktree_inner(root, "full", &RustWorkspaceTracker::default()).unwrap();
        assert_eq!(
            calls(&full.edges),
            [
                ("read".to_owned(), 3),
                ("read".to_owned(), 3),
                ("Span::read".to_owned(), 2)
            ]
        );
        assert_eq!(calls(&delta.edges), calls(&full.edges));
    }

    #[test]
    fn private_methods_are_not_candidates_outside_their_module_tree() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        write_file(
            root.join("Cargo.toml"),
            "[package]\nname='privacy'\nversion='0.1.0'\n",
        );
        write_file(
            root.join("src/lib.rs"),
            "mod tools; mod service;\nfn outer(xs: &str) { xs.split(' ').next(); }\nmod fixture { struct Rng; impl Rng { fn next(&self) {} } }",
        );
        write_file(
            root.join("src/tools.rs"),
            "pub struct Counter; impl Counter { fn inspect_value(&self) {} }\nmod child;",
        );
        write_file(
            root.join("src/tools/child.rs"),
            "use super::Counter; fn child(c: &Counter) { c.inspect_value(); }",
        );
        write_file(
            root.join("src/service.rs"),
            "fn sibling(xs: &str) { xs.split(' ').next(); }",
        );
        let graph = index_rust_worktree(root, "privacy").unwrap();
        let refs = graph
            .edges
            .iter()
            .filter(|e| e.kind == EdgeKind::Calls && e.to_symbol.ends_with("::next"))
            .collect::<Vec<_>>();
        assert!(refs.is_empty(), "{refs:?}");
        assert!(
            graph
                .edges
                .iter()
                .any(|e| e.from_symbol == "child" && e.to_symbol == "Counter::inspect_value"),
            "{:?}",
            graph.edges
        );
    }

    #[test]
    fn dropping_a_private_candidate_does_not_confirm_an_unrelated_public_method() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        write_file(
            root.join("Cargo.toml"),
            "[package]\nname='choices'\nversion='0.1.0'\n",
        );
        write_file(
            root.join("src/lib.rs"),
            "mod hidden; mod other; fn count(xs: &[u8]) -> usize { xs.len() }",
        );
        write_file(
            root.join("src/hidden.rs"),
            "struct Internal; impl Internal { fn len(&self) -> usize { 0 } }",
        );
        write_file(
            root.join("src/other.rs"),
            "pub struct Other; impl Other { pub fn len(&self) -> usize { 0 } }",
        );
        let graph = index_rust_worktree(root, "choices").unwrap();
        let candidates = graph
            .edges
            .iter()
            .filter(|e| e.from_symbol == "count" && e.to_symbol.ends_with("::len"))
            .map(|e| (e.to_symbol.as_str(), e.source))
            .collect::<Vec<_>>();
        assert_eq!(candidates, [("Other::len", EdgeSource::DynamicCandidate)]);
    }

    #[test]
    fn changing_implemented_trait_or_its_import_relinks_typed_callers() {
        for alias in [false, true] {
            let dir = tempdir().unwrap();
            let root = dir.path();
            write_file(
                root.join("Cargo.toml"),
                "[package]\nname='binding'\nversion='0.1.0'\n",
            );
            let api = "pub trait A { fn submit(&self); }\npub trait B { fn submit(&self); }";
            let (modules, imports, provider) = if alias {
                write_file(root.join("src/api.rs"), api);
                (
                    "mod api; mod provider;",
                    "use crate::api::{A, B}; use crate::provider::Worker;",
                    "provider",
                )
            } else {
                ("mod api;", "use crate::api::{A, B, Worker};", "api")
            };
            write_file(root.join("src/lib.rs"), &format!("{modules} mod job;"));
            write_file(
                root.join("src/job.rs"),
                &format!("{imports}\nfn run(w: &Worker) {{ w.submit(); }}"),
            );
            let body = |name| {
                let header = if alias {
                    format!("use crate::api::{name} as Active;")
                } else {
                    api.into()
                };
                let implementation = if alias { "Active" } else { name };
                format!(
                    "{header}\npub struct Worker;\nimpl {implementation} for Worker {{ fn submit(&self) {{}} }}\n"
                )
            };
            let file = root.join(format!("src/{provider}.rs"));
            fs::write(&file, body("A")).unwrap();
            let tracker = RustWorkspaceTracker::default();
            let before = index_rust_worktree_inner(root, "binding", &tracker).unwrap();
            let targets = |edges: &[SemanticEdge]| {
                edges
                    .iter()
                    .filter(|e| e.from_file == "src/job.rs" && e.from_symbol == "run")
                    .map(|e| e.to_symbol.clone())
                    .collect::<Vec<_>>()
            };
            assert_eq!(targets(&before.edges), ["Worker::submit", "A::submit"]);
            fs::write(&file, body("B")).unwrap();
            let (config, tree) = compute_rust_stamps(root);
            let delta = try_index_rust_worktree_delta_inner(
                root,
                "binding",
                &config,
                &before.tree_stamp,
                &tree,
                &tracker,
            )
            .unwrap()
            .unwrap();
            let full =
                index_rust_worktree_inner(root, "full", &RustWorkspaceTracker::default()).unwrap();
            assert_eq!(targets(&full.edges), ["Worker::submit", "B::submit"]);
            assert_eq!(
                targets(&delta.edges),
                targets(&full.edges),
                "alias={alias} {:?}",
                delta.dirty_files
            );
        }
    }

    #[test]
    fn line_only_changes_relink_callers_after_the_first_moved_definition() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        write_file(
            root.join("Cargo.toml"),
            "[package]\nname='shift'\nversion='0.1.0'\n",
        );
        write_file(root.join("src/lib.rs"), "mod api; mod early; mod both;\n");
        let path = root.join("src/api.rs");
        write_file(path.clone(), "pub fn a() {}\npub fn b() {}\n");
        write_file(root.join("src/early.rs"), "fn run() { crate::api::a(); }\n");
        write_file(
            root.join("src/both.rs"),
            "fn run() { crate::api::a(); crate::api::b(); }\n",
        );
        let tracker = RustWorkspaceTracker::default();
        let before = index_rust_worktree_inner(root, "shift", &tracker).unwrap();
        fs::write(&path, "pub fn a() {}\n\npub fn b() {}\n").unwrap();
        let (config, tree) = compute_rust_stamps(root);
        let delta = try_index_rust_worktree_delta_inner(
            root,
            "shift",
            &config,
            &before.tree_stamp,
            &tree,
            &tracker,
        )
        .unwrap()
        .unwrap();
        assert_eq!(delta.dirty_files, ["src/api.rs", "src/both.rs"]);
        let full =
            index_rust_worktree_inner(root, "shift", &RustWorkspaceTracker::default()).unwrap();
        let mut merged = delta.edges;
        merged.extend(
            before
                .edges
                .into_iter()
                .filter(|e| e.from_file == "src/early.rs"),
        );
        assert_eq!(merged, full.edges);
        assert!(merged.iter().any(|e| e.to_symbol == "b" && e.to_line == 3));
    }

    #[test]
    fn restored_definition_relinks_callers_of_chained_reexports() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        write_file(
            root.join("Cargo.toml"),
            "[package]\nname='alias'\nversion='0.1.0'\n",
        );
        write_file(
            root.join("src/lib.rs"),
            "mod api; mod job; pub use api::exposed as entry;\n",
        );
        write_file(root.join("src/job.rs"), "fn run() { crate::entry(); }\n");
        let api = root.join("src/api.rs");
        let text = "pub fn original() {}\npub use original as exposed;\n";
        fs::write(&api, text.replace("fn original", "fn renamed")).unwrap();
        let tracker = RustWorkspaceTracker::default();
        let before = index_rust_worktree_inner(root, "alias", &tracker).unwrap();
        assert!(
            before
                .edges
                .iter()
                .all(|edge| edge.from_file != "src/job.rs")
        );
        fs::write(&api, text).unwrap();
        let (config, tree) = compute_rust_stamps(root);
        let delta = try_index_rust_worktree_delta_inner(
            root,
            "alias",
            &config,
            &before.tree_stamp,
            &tree,
            &tracker,
        )
        .unwrap()
        .unwrap();
        let full =
            index_rust_worktree_inner(root, "alias", &RustWorkspaceTracker::default()).unwrap();
        assert!(
            full.edges.iter().any(|edge| edge.from_file == "src/job.rs"
                && edge.to_file == "src/api.rs"
                && edge.to_symbol == "original"),
            "{:?}",
            full.edges
        );
        assert_eq!(delta.edges, full.edges);
    }

    #[test]
    fn changing_a_glob_caller_preserves_method_owner_and_function_scope() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        write_file(
            root.join("Cargo.toml"),
            "[package]\nname='scope'\nversion='0.1.0'\n",
        );
        write_file(root.join("src/lib.rs"), "mod a; mod b; mod job;\n");
        for ty in ["A", "B"] {
            write_file(
                root.join(format!("src/{}.rs", ty.to_lowercase())),
                &format!(
                    "pub struct {ty}; impl {ty} {{ pub fn submit(&self) {{}} }} pub fn make() -> {ty} {{ {ty} }}\n"
                ),
            );
        }
        let job = root.join("src/job.rs");
        let calls = "fn first() { use crate::a::*; make().submit(); make().submit(); }\nfn second() { use crate::b::*; make().submit(); }\n";
        fs::write(&job, calls).unwrap();
        let tracker = RustWorkspaceTracker::default();
        let before = index_rust_worktree_inner(root, "scope", &tracker).unwrap();
        fs::write(&job, format!("\n{calls}")).unwrap();
        let (config, tree) = compute_rust_stamps(root);
        let delta = try_index_rust_worktree_delta_inner(
            root,
            "scope",
            &config,
            &before.tree_stamp,
            &tree,
            &tracker,
        )
        .unwrap()
        .unwrap();
        let full =
            index_rust_worktree_inner(root, "scope", &RustWorkspaceTracker::default()).unwrap();
        let methods: Vec<_> = full
            .edges
            .iter()
            .filter(|e| e.from_file == "src/job.rs" && e.to_symbol.ends_with("::submit"))
            .map(|e| (e.from_line, e.to_symbol.as_str(), e.source))
            .collect();
        assert_eq!(
            methods,
            [
                (2, "A::submit", EdgeSource::SyntaxInferred),
                (3, "B::submit", EdgeSource::SyntaxInferred),
            ]
        );
        assert_eq!(delta.edges, full.edges);
    }

    #[test]
    fn calls_reuse_imports_only_within_the_same_function_scope_and_module() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        write_file(
            root.join("Cargo.toml"),
            "[package]\nname='scope'\nversion='0.1.0'\n",
        );
        for module in ["a", "b"] {
            write_file(root.join(format!("src/{module}.rs")), "pub fn pick() {}\n");
        }
        write_file(
            root.join("src/lib.rs"),
            r#"mod a;
mod b;
use crate::a::pick as choose;
fn skipped() { use crate::a::*; }
fn local() {
    use crate::b::*;
    extern crate self as root;
    pick();
    dbg!(pick());
    root::a::pick();
}
fn sibling() { use crate::a::*; pick(); }
fn before() { choose(); }
mod child { use crate::b::pick as choose; fn here() { choose(); } }
fn after() { choose(); }
"#,
        );
        let graph =
            index_rust_worktree_inner(root, "scope", &RustWorkspaceTracker::default()).unwrap();
        let calls: Vec<_> = graph
            .edges
            .iter()
            .filter(|e| e.kind == EdgeKind::Calls)
            .map(|e| (e.from_line, e.to_file.as_str()))
            .collect();
        assert_eq!(
            calls,
            [
                (8, "src/b.rs"),
                (9, "src/b.rs"),
                (10, "src/a.rs"),
                (12, "src/a.rs"),
                (13, "src/a.rs"),
                (14, "src/b.rs"),
                (15, "src/a.rs"),
            ]
        );
    }

    #[test]
    fn removing_parent_import_invalidates_unchanged_child_calls() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        write_file(
            root.join("Cargo.toml"),
            "[package]\nname='scope'\nversion='0.1.0'\n",
        );
        write_file(root.join("src/lib.rs"), "mod api; mod parent;\n");
        write_file(root.join("src/api.rs"), "pub fn pick() {}\n");
        let parent = root.join("src/parent/mod.rs");
        write_file(
            parent.clone(),
            "use crate::api::pick as choose; mod child;\n",
        );
        let child = "src/parent/child.rs";
        write_file(
            root.join(child),
            "fn run() { super::choose(); }\nfn direct() { super::super::api::pick(); }\n",
        );
        let tracker = RustWorkspaceTracker::default();
        let before = index_rust_worktree_inner(root, "scope", &tracker).unwrap();
        let callers = |edges: &[SemanticEdge]| {
            edges
                .iter()
                .filter(|e| {
                    e.from_file == child && e.kind == EdgeKind::Calls && e.to_symbol == "pick"
                })
                .map(|e| e.from_symbol.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(callers(&before.edges), ["run", "direct"]);

        fs::remove_file(parent).unwrap();
        crate::invalidate_walk_cache_for_root(root);
        let (config, tree) = compute_rust_stamps(root);
        let delta = try_index_rust_worktree_delta_inner(
            root,
            "scope",
            &config,
            &before.tree_stamp,
            &tree,
            &tracker,
        )
        .unwrap()
        .unwrap();
        let full = index_rust_worktree_inner(root, "scope", &tracker).unwrap();
        assert_eq!(callers(&full.edges), ["direct"]);
        assert!(delta.dirty_files.iter().any(|path| path == child));
        assert_eq!(delta.edges, full.edges);
    }

    #[test]
    fn nested_aliases_end_at_their_function_boundary_in_full_and_delta_indexes() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir(root.join("src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname='scope'\nversion='0.1.0'\n",
        )
        .unwrap();
        for module in ["a", "b"] {
            fs::write(root.join(format!("src/{module}.rs")), "pub fn pick() {}\n").unwrap();
        }
        let path = root.join("src/lib.rs");
        let original = "mod a;\nmod b;\npub fn outer() {\n use crate::a::pick as choose;\n choose();\n fn inner() { use crate::b::pick as choose; choose(); }\n choose();\n}\n";
        fs::write(&path, original).unwrap();
        let tracker = RustWorkspaceTracker::default();
        let before = index_rust_worktree_inner(root, "scope", &tracker).unwrap();
        let targets = |edges: &[SemanticEdge]| {
            edges
                .iter()
                .filter(|e| e.kind == EdgeKind::Calls)
                .map(|e| (e.from_line, e.to_file.clone()))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            targets(&before.edges),
            [
                (5, "src/a.rs".into()),
                (6, "src/b.rs".into()),
                (7, "src/a.rs".into())
            ]
        );
        fs::write(path, original.replace("crate::b::pick", "crate::a::pick")).unwrap();
        let (config, tree) = compute_rust_stamps(root);
        let delta = try_index_rust_worktree_delta_inner(
            root,
            "scope",
            &config,
            &before.tree_stamp,
            &tree,
            &tracker,
        )
        .unwrap()
        .unwrap();
        let full = index_rust_worktree_inner(root, "scope", &tracker).unwrap();
        assert_eq!(
            targets(&delta.edges),
            [
                (5, "src/a.rs".into()),
                (6, "src/a.rs".into()),
                (7, "src/a.rs".into())
            ]
        );
        assert_eq!(delta.edges, full.edges);
    }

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
        write_file(
            root.join("Cargo.toml"),
            "[package]\nname = \"f3demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        );
        write_file(
            root.join("src/lib.rs"),
            "pub mod pricing;\npub mod invoice;\npub mod checkout;\npub mod unrelated;\npub mod ambiguous;\n",
        );
        write_file(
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
        );
        write_file(
            root.join("src/invoice.rs"),
            r#"use crate::pricing::{PricingEngine, StandardPricing};
pub fn compute_invoice(engine: &StandardPricing, amount: u64) -> u64 {
    amount + engine.calculate_fee(amount)
}
"#,
        );
        write_file(
            root.join("src/checkout.rs"),
            r#"use crate::invoice::compute_invoice;
use crate::pricing::StandardPricing;
pub fn checkout_total(amount: u64) -> u64 {
    compute_invoice(&StandardPricing, amount)
}
"#,
        );
        write_file(
            root.join("src/unrelated.rs"),
            r#"pub struct UnrelatedCache;
impl UnrelatedCache {
    pub fn calculate_fee(&self, x: u64) -> u64 { x + 1 }
}
pub fn unrelated_caller() -> u64 { UnrelatedCache.calculate_fee(5) }
"#,
        );
        write_file(
            root.join("src/ambiguous.rs"),
            r#"use crate::pricing::PricingEngine;
use crate::unrelated::UnrelatedCache;
pub fn ambiguous_caller(c: &UnrelatedCache) -> u64 {
    let _ = std::marker::PhantomData::<&dyn PricingEngine>;
    c.calculate_fee(5)
}
"#,
        );
        write_file(
            root.join("tests/billing_test.rs"),
            "use f3demo::checkout::checkout_total;\n#[test]\nfn test_checkout_total() { assert_eq!(checkout_total(100), 110); }\n",
        );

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
    use crate::scip_wire::fixture::{set_mtime, write_mixed_scip};
    use crate::test_project::write_file;

    #[test]
    fn malformed_scip_is_reported_instead_of_returning_empty_edges() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write_file(
            root.join("Cargo.toml"),
            "[package]\nname = \"broken_scip\"\nversion = \"0.1.0\"\n",
        );
        write_file(root.join("src/lib.rs"), "pub fn available() {}\n");
        fs::write(root.join("index.scip"), [0x12, 0x03, 0x0a]).unwrap();

        let error = index_rust_worktree(root, "broken-scip").unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("stage=scip_overlay") && message.contains("invalid SCIP index"),
            "unexpected SCIP failure: {message}"
        );
    }

    #[test]
    fn stale_rust_file_falls_back_to_syntax_inference() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write_file(
            root.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        );
        write_file(
            root.join("src/lib.rs"),
            "pub mod util;\npub mod a;\npub mod b;\n",
        );
        write_file(root.join("src/util.rs"), "pub fn helper() {}\n");
        let caller = |name: &str| format!("pub fn {name}() {{\n    crate::util::helper();\n}}\n");
        fs::write(root.join("src/a.rs"), caller("from_a")).unwrap();
        fs::write(root.join("src/b.rs"), caller("from_b")).unwrap();

        let sym = "rust-analyzer cargo demo 0.1.0 util/helper().";
        let unmodified = write_mixed_scip(
            root,
            "rust",
            sym,
            ["src/util.rs", "src/a.rs", "src/b.rs"],
            1,
        );
        set_mtime(&root.join("src/lib.rs"), unmodified);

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
    fn scip_rebinding_reuses_unchanged_rust_syntax_and_all_stale_edits_use_a_delta() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write_file(
            root.join("Cargo.toml"),
            "[package]\nname='cart'\nversion='0.1.0'\n",
        );
        write_file(
            root.join("src/lib.rs"),
            "pub mod api;\npub mod cart;\npub mod extra;\n",
        );
        let api = root.join("src/api.rs");
        let cart = root.join("src/cart.rs");
        fs::write(&api, "pub fn charge() {}\n").unwrap();
        fs::write(&cart, "pub fn checkout() {\n    crate::api::charge();\n}\n").unwrap();
        fs::write(root.join("src/extra.rs"), "pub fn extra() {}\n").unwrap();
        write_mixed_scip(
            root,
            "rust",
            "rust-analyzer cargo cart 0.1.0 api/charge().",
            ["src/api.rs", "src/cart.rs", "src/extra.rs"],
            1,
        );
        let caller = || {
            let workspace = prepare_rust_workspace(semantic_root(root).unwrap(), None).unwrap();
            let (_, parsed) = workspace
                .extract_files()
                .unwrap()
                .into_iter()
                .find(|(path, _)| path == "src/cart.rs")
                .unwrap();
            (workspace.config_hash, parsed)
        };
        let (old_config, original) = caller();
        fs::write(&api, "\n\npub fn charge() {}\n").unwrap();
        let (new_config, cached) = caller();
        assert_ne!(old_config, new_config);
        assert!(
            Arc::ptr_eq(&original, &cached),
            "unchanged caller was reparsed"
        );

        set_mtime(&cart, std::time::SystemTime::now());
        let tracker = Mutex::new(Vec::new());
        let base = index_rust_worktree_inner(root, "cart", &tracker).unwrap();
        let extra_before = RUST_FILE_CACHE.cached(root, "src/extra.rs");
        fs::write(&api, "\n\n\npub fn charge() {}\n").unwrap();
        let (config, tree) = compute_rust_stamps(root);
        let delta = try_index_rust_worktree_delta_inner(
            root,
            "cart",
            &config,
            &base.tree_stamp,
            &tree,
            &tracker,
        )
        .unwrap()
        .expect("syntax-only edit should remain incremental");
        let extra_after = RUST_FILE_CACHE.cached(root, "src/extra.rs");
        assert!(Arc::ptr_eq(&extra_before, &extra_after));
        assert!(
            delta
                .edges
                .iter()
                .any(|e| e.from_symbol == "checkout" && e.to_symbol == "charge" && e.to_line == 4)
        );
        assert!(!delta.dirty_files.iter().any(|p| p == "src/extra.rs"));
    }

    #[test]
    fn removing_the_last_call_still_replaces_the_file_and_its_exports() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write_file(
            root.join("Cargo.toml"),
            "[package]\nname='leaf'\nversion='0.1.0'\n",
        );
        let file = root.join("src/lib.rs");
        let linked = "pub fn entry() -> u8 { helper() }\nfn helper() -> u8 { 1 }\n";
        write_file(file.clone(), linked);
        let tracker = RustWorkspaceTracker::default();
        let initial = index_rust_worktree_inner(root, "leaf", &tracker).unwrap();
        assert_eq!(initial.edges.len(), 1);
        let mut previous = initial.tree_stamp;
        for body in ["pub fn entry() -> u16 { 1 }\n", linked] {
            fs::write(&file, body).unwrap();
            let (config, tree) = compute_rust_stamps(root);
            let delta = try_index_rust_worktree_delta_inner(
                root, "leaf", &config, &previous, &tree, &tracker,
            )
            .unwrap()
            .unwrap();
            let full =
                index_rust_worktree_inner(root, "full", &RustWorkspaceTracker::default()).unwrap();
            assert_eq!(delta.dirty_files, ["src/lib.rs"]);
            assert_eq!(delta.edges, full.edges);
            assert_eq!(delta.exports, full.exports);
            assert!(!delta.exports.is_empty());
            previous = tree;
        }
    }

    #[test]
    fn delta_reuses_unchanged_extracts_and_tracks_rust_file_add_remove() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write_file(
            root.join("Cargo.toml"),
            "[package]\nname='delta_files'\nversion='0.1.0'\n",
        );
        write_file(root.join("src/lib.rs"), "mod keep;\nmod gone;\n");
        write_file(root.join("src/keep.rs"), "pub fn kept() {}\n");
        write_file(root.join("src/gone.rs"), "pub fn gone() {}\n");
        let tracker = Mutex::new(Vec::new());
        let before = index_rust_worktree_inner(root, "delta-files", &tracker).unwrap();
        let keep_before = RUST_FILE_CACHE.cached(root, "src/keep.rs");

        fs::write(root.join("src/lib.rs"), "mod keep;\nmod added;\n").unwrap();
        fs::remove_file(root.join("src/gone.rs")).unwrap();
        write_file(
            root.join("src/added.rs"),
            "pub fn added() { crate::keep::kept(); }\n",
        );
        let (config, tree) = compute_rust_stamps(root);
        let delta = try_index_rust_worktree_delta_inner(
            root,
            "delta-files",
            &config,
            &before.tree_stamp,
            &tree,
            &tracker,
        )
        .unwrap()
        .expect("single-file add/remove should remain incremental");
        assert!(delta.removed_files.iter().any(|path| path == "src/gone.rs"));
        assert!(delta.dirty_files.iter().any(|path| path == "src/added.rs"));
        {
            let state = tracker.lock().unwrap();
            let state = state.first().unwrap();
            assert!(Arc::ptr_eq(
                &keep_before,
                &RUST_FILE_CACHE.cached(root, "src/keep.rs")
            ));
            assert!(!state.files.contains_key("src/gone.rs"));
        }
        let full =
            index_rust_worktree_inner(root, "delta-files-full", &Mutex::new(Vec::new())).unwrap();
        assert_eq!(delta.edges, full.edges);
    }
    #[test]
    fn same_file_method_wrapper_connects_cross_module_2hop_callers_without_distractor_hijack() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write_file(
            root.join("Cargo.toml"),
            "[package]\nname = \"method_chain\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        );
        write_file(
            root.join("src/lib.rs"),
            "pub mod a;\npub mod flow;\npub mod other;\npub mod distractor;\n",
        );
        write_file(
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
        );
        write_file(
            root.join("src/flow.rs"),
            "pub fn mainflow() -> i32 {\n    let a = crate::a::A;\n    crate::a::wrap(&a)\n}\n",
        );
        write_file(
            root.join("src/other.rs"),
            "use crate::a::A;\npub fn other_call() -> i32 {\n    let a = A;\n    a.calc()\n}\n",
        );
        write_file(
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
        );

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
        for expected in [
            "wrap",
            "unit_wrap",
            "Holder::via_field",
            "other_call",
            "mainflow",
        ] {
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

    #[test]
    fn incomplete_watcher_events_cannot_reuse_a_changed_file_hash() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        write_file(root.join("lib.rs"), "mod other;\n");
        write_file(root.join("other.rs"), "pub fn old() {}\n");
        let tracker = RustWorkspaceTracker::default();
        index_rust_worktree_inner(&root, "lag", &tracker).unwrap();
        let prev = tracker.lock().unwrap()[0].clone();

        let updated = "pub fn renamed() {}\n";
        write_file(root.join("lib.rs"), "pub mod other;\n");
        write_file(root.join("other.rs"), updated);
        let (config, tree) = compute_rust_stamps(&root);
        let walked = collect_walk_files_cached(&root).unwrap();
        let scip = ScipOverlay::load(&root, "rust").unwrap();
        let reported = HashSet::from(["lib.rs".to_owned()]);
        let stamps = prev
            .stamps_after_changes(&walked, &scip, &reported, &tree)
            .unwrap();
        assert_eq!(
            stamps.file_hashes()["other.rs"],
            *blake3::hash(updated.as_bytes()).as_bytes()
        );
        assert_eq!(stamps.into_stamps(), (config, tree));
    }

    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    fn start_test_watcher(root: &Path) {
        // Linux inotify needs a separate subscription for each fixture directory.
        let dirs = [root.to_owned(), root.join("src")].map(|path| {
            let stamp = crate::search::path_stamp(&path).unwrap();
            (path, stamp)
        });
        crate::fswatch::ensure_root_watcher(root, Some(&dirs)).expect("watcher starts");
    }

    #[cfg(all(test, target_os = "linux"))]
    #[test]
    fn watcher_events_hash_only_modified_rust_file() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write_file(
            root.join("Cargo.toml"),
            "[package]\nname='watch_delta'\nversion='0.1.0'\n",
        );
        write_file(root.join("src/lib.rs"), "mod changed;\nmod keep;\n");
        write_file(root.join("src/changed.rs"), "pub fn old() {}\n");
        write_file(root.join("src/keep.rs"), "pub fn keep() {}\n");
        let canon = fs::canonicalize(root).unwrap();
        start_test_watcher(&canon);
        let tracker = Mutex::new(Vec::new());
        let before = index_rust_worktree_inner(root, "watch-delta", &tracker).unwrap();
        let previous = tracker.lock().unwrap().first().unwrap().clone();
        let watch_seq = previous
            .watch_seq
            .expect("full index saves watcher sequence");
        let keep_before = RUST_FILE_CACHE.cached(root, "src/keep.rs");
        fs::write(root.join("src/changed.rs"), "pub fn new_name() {}\n").unwrap();
        let mut saw_event = false;
        for _ in 0..200 {
            if let crate::fswatch::WatchDelta::Events { events, .. } =
                crate::fswatch::query_watch_delta(&canon, watch_seq)
                && events.iter().any(|event| {
                    event.abs_path.ends_with("src/changed.rs")
                        && !event.is_structural
                        && !event.is_ignore_file
                })
            {
                saw_event = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert!(saw_event, "watcher did not report the modified Rust file");
        let (config, tree) = compute_rust_stamps(root);
        let changed = watched_rust_changes(&canon, Some(watch_seq)).unwrap();
        assert_eq!(changed, HashSet::from(["src/changed.rs".to_owned()]));
        let prepared = prepare_rust_workspace(canon.clone(), Some((&previous, &tree))).unwrap();
        assert!(prepared.watch_seq.is_some());
        assert_eq!(prepared.tree_stamp, tree);
        assert_eq!(prepared.config_hash, config);
        drop(previous);
        let delta = try_index_rust_worktree_delta_inner(
            root,
            "watch-delta",
            &config,
            &before.tree_stamp,
            &tree,
            &tracker,
        )
        .unwrap()
        .expect("single Rust edit should remain incremental");
        assert!(
            delta
                .dirty_files
                .iter()
                .any(|path| path == "src/changed.rs")
        );
        let keep_after = RUST_FILE_CACHE.cached(root, "src/keep.rs");
        assert!(Arc::ptr_eq(&keep_before, &keep_after));
    }

    #[cfg(all(test, any(target_os = "macos", target_os = "linux", windows)))]
    #[test]
    fn structural_watcher_event_falls_back_to_full_prepare() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write_file(
            root.join("Cargo.toml"),
            "[package]\nname='watch_structural'\nversion='0.1.0'\n",
        );
        write_file(root.join("src/lib.rs"), "mod keep;\n");
        write_file(root.join("src/keep.rs"), "pub fn keep() {}\n");
        let canon = fs::canonicalize(root).unwrap();
        start_test_watcher(&canon);
        let tracker = Mutex::new(Vec::new());
        let before = index_rust_worktree_inner(root, "watch-structural", &tracker).unwrap();
        let watch_seq = tracker
            .lock()
            .unwrap()
            .first()
            .unwrap()
            .watch_seq
            .expect("full index saves watcher sequence");
        fs::write(root.join("src/lib.rs"), "mod keep;\nmod added;\n").unwrap();
        write_file(root.join("src/added.rs"), "pub fn added() {}\n");
        let mut saw_structural = false;
        for _ in 0..200 {
            if let crate::fswatch::WatchDelta::Events { events, .. } =
                crate::fswatch::query_watch_delta(&canon, watch_seq)
                && events
                    .iter()
                    .any(|event| event.abs_path.ends_with("src/added.rs") && event.is_structural)
            {
                saw_structural = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert!(
            saw_structural,
            "watcher did not report structural file creation"
        );
        let (config, tree) = compute_rust_stamps(root);
        let delta = try_index_rust_worktree_delta_inner(
            root,
            "watch-structural",
            &config,
            &before.tree_stamp,
            &tree,
            &tracker,
        )
        .unwrap()
        .expect("structural event should safely fall back to full prepare");
        assert!(delta.dirty_files.iter().any(|path| path == "src/added.rs"));
    }

    #[test]
    fn syntax_errors_are_reported_instead_of_indexing_partial_rust_definitions() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write_file(
            root.join("Cargo.toml"),
            "[package]\nname = \"broken_rust\"\nversion = \"0.1.0\"\n",
        );
        write_file(
            root.join("src/lib.rs"),
            "pub fn good() {}\npub fn broken(\n",
        );
        let error = index_rust_worktree(root, "rust-broken").unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("src/lib.rs"),
            "unexpected error: {message}"
        );
        assert!(
            message.contains("Tree-sitter syntax error"),
            "unexpected error: {message}"
        );
    }
}
