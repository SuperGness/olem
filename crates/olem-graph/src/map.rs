use ignore::WalkBuilder;
use olem_proto::GrammarId;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use crate::search::is_sensitive_path;

pub const DEFAULT_L0_MAX_BYTES: usize = 1050;
pub const DEFAULT_L0_BUDGET_MS: u64 = 200;
const MAX_L0_FAST_OUTLINES: usize = 30;
// Floors that hold even past the deadline, so a slow cold start never yields an empty map.
const MIN_COLD_L0_FILES: usize = 512;
const MIN_COLD_L0_ENTRIES: usize = 2048;
const MIN_COLD_L0_OUTLINES: usize = 8;
const MAX_COLD_L0_OUTLINE_ATTEMPTS: usize = MIN_COLD_L0_OUTLINES * 3;
const MAX_L0_FAST_FILE_BYTES: u64 = 128 * 1024;
const MAX_L0_FAST_FILES: usize = 5000;
const MAX_STAMP_ENTRIES: usize = 2500;

pub fn cached_global_gitignore() -> Option<&'static Path> {
    static GLOBAL_IGNORE: OnceLock<Option<PathBuf>> = OnceLock::new();
    GLOBAL_IGNORE
        .get_or_init(olem_proto::resolve_global_gitignore)
        .as_deref()
}

pub fn build_extra_ignore_matcher(
    canon_root: &Path,
    cfg: &olem_proto::WorkspaceIgnoreConfig,
) -> Option<std::sync::Arc<ignore::gitignore::Gitignore>> {
    if cfg.extra_patterns.is_empty() {
        return None;
    }
    let mut gb = ignore::gitignore::GitignoreBuilder::new(canon_root);
    let mut added = false;
    for pat in &cfg.extra_patterns {
        if gb.add_line(None, pat).is_ok() {
            added = true;
        }
    }
    if !added {
        return None;
    }
    gb.build().ok().map(std::sync::Arc::new)
}

fn enclosing_git_root_within(canon_root: &Path, search_root: &Path) -> Option<PathBuf> {
    let mut cur = Some(search_root);
    while let Some(d) = cur {
        if d.join(".git").exists() {
            return Some(d.to_path_buf());
        }
        if d == canon_root {
            break;
        }
        cur = d.parent();
    }
    None
}

fn has_ancestor_ignore_above(canon_root: &Path) -> bool {
    let mut cur = canon_root.parent();
    while let Some(d) = cur {
        if d.join(".gitignore").is_file() || d.join(".ignore").is_file() {
            return true;
        }
        cur = d.parent();
    }
    false
}

fn build_bounded_ancestor_ignore(
    canon_root: &Path,
    search_root: &Path,
) -> Option<std::sync::Arc<ignore::gitignore::Gitignore>> {
    let mut chain: Vec<&Path> = Vec::new();
    let mut cur = search_root.parent();
    while let Some(d) = cur {
        chain.push(d);
        if d == canon_root {
            break;
        }
        cur = d.parent();
    }
    chain.reverse();
    let mut gb = ignore::gitignore::GitignoreBuilder::new(canon_root);
    let mut added_any = false;
    for dir in chain {
        for name in [".gitignore", ".ignore"] {
            let p = dir.join(name);
            if p.is_file() {
                let _ = gb.add(&p);
                added_any = true;
            }
        }
    }
    if !added_any {
        return None;
    }
    gb.build().ok().map(std::sync::Arc::new)
}

pub fn configure_repo_walker_bounded(
    builder: &mut WalkBuilder,
    canon_root: &Path,
    search_root: &Path,
) -> Option<std::sync::Arc<ignore::gitignore::Gitignore>> {
    let is_subdir = search_root != canon_root;
    let has_enclosing_git = enclosing_git_root_within(canon_root, search_root).is_some();
    let block_outer_parents =
        is_subdir && !has_enclosing_git && has_ancestor_ignore_above(canon_root);
    let bounded_anc = if block_outer_parents {
        build_bounded_ancestor_ignore(canon_root, search_root)
    } else {
        None
    };
    builder
        .hidden(false)
        .require_git(is_subdir && has_enclosing_git)
        .parents(is_subdir && !block_outer_parents)
        .git_global(false)
        .git_ignore(true)
        .git_exclude(true)
        .ignore(true);
    if let Some(g) = olem_proto::resolve_global_gitignore() {
        let _ = builder.add_ignore(g);
    }
    bounded_anc
}

pub fn configure_repo_walker(builder: &mut WalkBuilder, canon_root: &Path, search_root: &Path) {
    let _ = configure_repo_walker_bounded(builder, canon_root, search_root);
}

pub fn walk_repo_files(
    canon_root: &Path,
    walk_dir: &Path,
    max_depth: Option<usize>,
    skip_build_dirs: bool,
) -> Vec<(usize, PathBuf)> {
    let mut builder = WalkBuilder::new(walk_dir);
    let bounded_anc = configure_repo_walker_bounded(&mut builder, canon_root, walk_dir);
    if let Some(d) = max_depth {
        builder.max_depth(Some(d));
    }
    let has_root_gi = olem_proto::root_has_gitignore_coverage(canon_root);
    let extra_ignore = std::sync::Arc::new(olem_proto::load_workspace_ignore_config(canon_root));
    let extra_patterns = build_extra_ignore_matcher(canon_root, &extra_ignore);
    let canon_root_buf = canon_root.to_path_buf();
    let walk_dir_buf = walk_dir.to_path_buf();
    builder.filter_entry(move |e| {
        if e.depth() == 0 {
            return true;
        }
        let is_dir = e.file_type().is_some_and(|ft| ft.is_dir());
        if let Some(ref anc_gi) = bounded_anc
            && anc_gi.matched(e.path(), is_dir).is_ignore()
        {
            return false;
        }
        if let Some(ref pat_gi) = extra_patterns
            && pat_gi.matched(e.path(), is_dir).is_ignore()
        {
            return false;
        }
        let name = e.file_name().to_string_lossy();
        if skip_build_dirs {
            return !olem_proto::should_prune_walk_entry(
                &canon_root_buf,
                e.path(),
                name.as_ref(),
                is_dir,
                &walk_dir_buf,
                has_root_gi,
                Some(&extra_ignore),
            );
        }
        if is_dir {
            !(olem_proto::is_vcs_metadata_dir_name(name.as_ref())
                || olem_proto::is_olem_internal_dir_name(name.as_ref()))
        } else {
            !olem_proto::is_junk_file_name(name.as_ref()) || is_sensitive_path(e.path())
        }
    });
    builder
        .build()
        .flatten()
        .filter(|e| e.file_type().is_some_and(|t| t.is_file()))
        .map(|e| (e.depth(), e.into_path()))
        .collect()
}

pub fn is_agent_host_config_rel(rel: &str) -> bool {
    let norm = rel.replace('\\', "/");
    let trimmed = norm.trim_start_matches("./");
    if trimmed
        .split('/')
        .any(olem_proto::is_agent_host_dir_name)
    {
        return true;
    }
    matches!(
        trimmed,
        ".mcp.json" | "AGENTS.md" | "CLAUDE.md" | "GEMINI.md"
    )
}

pub fn is_aux_or_archive_rel(rel: &str) -> bool {
    let norm = rel.replace('\\', "/");
    norm.rsplit_once('/').is_some_and(|(dirs, _)| {
        dirs.split('/').any(|seg| {
            matches!(
                seg.to_ascii_lowercase().as_str(),
                "legacy"
                    | "fixtures"
                    | "fixture"
                    | "testdata"
                    | "snapshots"
                    | "vendor"
                    | "third_party"
                    | "archive"
                    | "archives"
                    | "examples"
                    | "benches"
            )
        })
    })
}

/// Returns `true` if `rel` is under an auxiliary/archive dir OR a non-`src` build/output dir
/// (`build/`, `_build/`, `dist/`, `out/`, `obj/`, `coverage/`), so even non-fingerprinted build
/// helper dirs never crowd out real source symbols from the L0 byte budget.
fn is_l0_aux_or_build_rel(rel: &str) -> bool {
    if is_aux_or_archive_rel(rel) {
        return true;
    }
    let norm = rel.replace('\\', "/");
    norm.rsplit_once('/').is_some_and(|(dirs, _)| {
        let mut inside_src = false;
        for seg in dirs.split('/') {
            let lower = seg.to_ascii_lowercase();
            if lower == "src" {
                inside_src = true;
                continue;
            }
            if !inside_src
                && matches!(
                    lower.as_str(),
                    "build" | "_build" | "dist" | "out" | "obj" | "coverage"
                )
            {
                return true;
            }
        }
        false
    })
}

fn is_module_entry_filename(file_name: &str) -> bool {
    matches!(
        file_name,
        "mod.rs" | "lib.rs" | "main.rs" | "index.ts" | "index.tsx" | "index.js" | "__init__.py"
    )
}

fn should_cap_nested_leaf(rel: &str, nested_leaf_counts: &mut HashMap<String, usize>) -> bool {
    let slash_count = rel.matches('/').count();
    let Some((par, file_name)) = (slash_count >= 2).then(|| rel.rsplit_once('/')).flatten() else {
        return false;
    };
    if (slash_count == 2 && par.ends_with("/src")) || is_module_entry_filename(file_name) {
        return false;
    }
    let cnt = nested_leaf_counts.entry(par.into()).or_insert(0);
    if *cnt >= 2 {
        true
    } else {
        *cnt += 1;
        false
    }
}

fn is_l0_landmark(rel: &str) -> bool {
    !is_aux_or_archive_rel(rel)
        && (!rel.contains('/')
            || [
                "db/",
                "sql/",
                "migrations/",
                "schema/",
                "prisma/",
                "tests/",
                "test/",
            ]
            .iter()
            .any(|p| rel.starts_with(p))
            || [".sql", ".prisma", ".proto", ".graphql"]
                .iter()
                .any(|s| rel.ends_with(s)))
}

const GENERIC_SYMBOL_NAMES: &[&str] = &[
    "from",
    "into",
    "try_from",
    "try_into",
    "fmt",
    "new",
    "default",
    "clone",
    "eq",
    "ne",
    "hash",
    "drop",
    "deref",
    "deref_mut",
    "as_ref",
    "as_mut",
    "next",
    "cmp",
    "partial_cmp",
    "from_str",
    "to_string",
    "serialize",
    "deserialize",
];

fn is_generic_symbol_name(name: &str) -> bool {
    GENERIC_SYMBOL_NAMES.contains(&name.rsplit("::").next().unwrap_or(name))
}

fn is_meta_or_asset_rel(rel: &str) -> bool {
    const LOCKFILES: &[&str] = &[
        "Cargo.lock",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "bun.lockb",
        "go.sum",
        "poetry.lock",
        "uv.lock",
        "Gemfile.lock",
        "composer.lock",
    ];
    const NAME_PREFIXES: &[&str] = &[
        "LICENSE",
        "NOTICE",
        "THIRD_PARTY",
        "CHANGELOG",
        ".gitignore",
        ".gitattributes",
        ".editorconfig",
    ];
    const ASSET_EXTS: &[&str] = &[
        "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "pdf", "woff", "woff2", "ttf", "zip",
        "gz",
    ];
    const MANIFESTS: &[&str] = &[
        "Cargo.toml",
        "package.json",
        "go.mod",
        "pyproject.toml",
        "setup.py",
        "build.gradle",
        "pom.xml",
    ];
    let name = rel.rsplit('/').next().unwrap_or(rel);
    (rel.contains('/') && MANIFESTS.contains(&name))
        || LOCKFILES.contains(&name)
        || NAME_PREFIXES.iter().any(|p| name.starts_with(p))
        || name
            .rsplit_once('.')
            .is_some_and(|(_, ext)| ASSET_EXTS.contains(&ext.to_ascii_lowercase().as_str()))
}

struct OtherGroup {
    dir: String,
    files: Vec<String>,
    rendered: String,
    collapsible: bool,
}

impl OtherGroup {
    fn collapsed_token(&self) -> String {
        format!("{}/ ({} files)", self.dir, self.files.len())
    }
    fn is_test_dir(&self) -> bool {
        self.dir
            .split('/')
            .any(|s| matches!(s, "tests" | "test" | "__tests__" | "spec"))
    }
}

fn brace_or_count_token(dir: &str, list: &[&str], outlined: bool) -> (String, bool) {
    if list.len() == 1 {
        return (list[0].into(), false);
    }
    if !is_aux_or_archive_rel(dir) && list.len() <= 6 {
        let names: Vec<&str> = list
            .iter()
            .map(|p| {
                p.strip_prefix(dir)
                    .and_then(|r| r.strip_prefix('/'))
                    .unwrap_or(p)
            })
            .collect();
        return (format!("{dir}/{{{}}}", names.join(",")), true);
    }
    if is_aux_or_archive_rel(dir) && list.len() < 4 {
        return (list.join(", "), false);
    }
    (
        if outlined {
            format!("{dir}/ (+{} more)", list.len())
        } else {
            format!("{dir}/ ({} files)", list.len())
        },
        false,
    )
}

fn format_l0_other_line_bounded(
    tail_files: &[String],
    outlined_dirs: &HashSet<String>,
    budget: usize,
    deadline: Option<&Instant>,
    mut timed_out_out: Option<&mut bool>,
) -> Option<String> {
    if tail_files.is_empty() {
        return None;
    }
    let expired = || deadline.is_some_and(|d| Instant::now() >= *d);
    if expired() {
        if let Some(f) = timed_out_out {
            *f = true;
        }
        return None;
    }
    const PREFIX: &str = "  other: ";
    let mut landmark_dirs: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut rest_dirs: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    let mut noise = 0usize;
    for rel in tail_files {
        if expired() {
            if let Some(f) = timed_out_out {
                *f = true;
            }
            return None;
        }
        if is_meta_or_asset_rel(rel) {
            noise += 1;
        } else if is_l0_landmark(rel) {
            landmark_dirs
                .entry(rel.rsplit_once('/').map_or("", |(d, _)| d))
                .or_default()
                .push(rel);
        } else {
            let bucket = if !rel.contains('/') {
                String::new()
            } else if is_aux_or_archive_rel(rel) && rel.matches('/').count() >= 3 {
                let mut segs = rel.split('/');
                format!(
                    "{}/{}",
                    segs.next().unwrap_or(""),
                    segs.next().unwrap_or("")
                )
            } else {
                rel.rsplit_once('/').map_or("", |(d, _)| d).into()
            };
            rest_dirs.entry(bucket).or_default().push(rel);
        }
    }
    let mut root_files: Vec<&str> = rest_dirs
        .remove("")
        .into_iter()
        .flatten()
        .chain(landmark_dirs.remove("").into_iter().flatten())
        .collect();
    let mut groups: Vec<OtherGroup> = Vec::new();
    for (dir, mut list) in rest_dirs {
        list.sort_unstable();
        let (rendered, collapsible) =
            brace_or_count_token(&dir, &list, outlined_dirs.contains(&dir));
        groups.push(OtherGroup {
            files: list.iter().map(|p| (*p).into()).collect(),
            dir,
            rendered,
            collapsible: collapsible || list.len() > 1,
        });
    }
    for (dir, mut list) in landmark_dirs {
        list.sort_unstable();
        let rendered = if list.len() <= 6 {
            list.join(", ")
        } else {
            let mut parts: Vec<String> = list.iter().take(3).map(|p| (*p).into()).collect();
            parts.push(format!("{dir}/ (+{} more)", list.len() - 3));
            parts.join(", ")
        };
        groups.push(OtherGroup {
            collapsible: list.len() > 1,
            files: list.iter().map(|p| (*p).into()).collect(),
            dir: dir.into(),
            rendered,
        });
    }
    root_files.sort_unstable();
    let mut tail_tokens: Vec<String> = root_files.into_iter().map(str::to_string).collect();
    if noise > 0 {
        tail_tokens.push(format!("+{noise} meta/asset files"));
    }
    let assemble = |gs: &[OtherGroup], tail: &[String]| -> Option<String> {
        let tokens: Vec<&str> = gs
            .iter()
            .map(|g| g.rendered.as_str())
            .chain(tail.iter().map(String::as_str))
            .collect();
        (!tokens.is_empty()).then(|| format!("{PREFIX}{}", tokens.join(", ")))
    };
    let fits = |line: &Option<String>| line.as_ref().is_none_or(|l| l.len() <= budget);
    let mut line = assemble(&groups, &tail_tokens);
    while !fits(&line) {
        if expired() {
            if let Some(f) = timed_out_out {
                *f = true;
            }
            return None;
        }
        let Some(i) = groups
            .iter()
            .enumerate()
            .filter(|(_, g)| g.collapsible && g.collapsed_token().len() < g.rendered.len())
            .max_by_key(|(_, g)| (g.is_test_dir(), g.rendered.len()))
            .map(|(i, _)| i)
        else {
            break;
        };
        groups[i].rendered = groups[i].collapsed_token();
        groups[i].collapsible = false;
        line = assemble(&groups, &tail_tokens);
    }
    if !fits(&line) {
        let mut tokens: Vec<String> = groups
            .iter()
            .map(|g| g.rendered.clone())
            .chain(tail_tokens.iter().cloned())
            .collect();
        let total = tokens.len();
        loop {
            if expired() {
                if let Some(f) = timed_out_out.as_deref_mut() {
                    *f = true;
                }
                return None;
            }
            let suffix = format!("+{} more dirs", total - tokens.len());
            let parts: Vec<&str> = tokens
                .iter()
                .map(String::as_str)
                .chain(std::iter::once(suffix.as_str()))
                .collect();
            let candidate = format!("{PREFIX}{}", parts.join(", "));
            if candidate.len() <= budget {
                return Some(candidate);
            }
            tokens.pop()?;
        }
    }
    line
}

fn is_test_or_meta_rel(rel: &str) -> bool {
    let fname = rel.rsplit('/').next().unwrap_or(rel);
    ["tests/", "test/", "."].iter().any(|p| rel.starts_with(p))
        || ["/tests/", "/test/", "/__tests__/"]
            .iter()
            .any(|p| rel.contains(p))
        || [
            "_test.rs",
            "_tests.rs",
            ".test.ts",
            ".test.tsx",
            ".test.js",
            ".spec.ts",
            ".spec.js",
        ]
        .iter()
        .any(|s| fname.ends_with(s))
        || [".md", ".toml", ".json", ".lock"]
            .iter()
            .any(|s| rel.ends_with(s))
}

fn path_role_score(rel: &str) -> i32 {
    let f = rel.rsplit('/').next().unwrap_or(rel);
    let mut score = if matches!(
        f,
        "lib.rs"
            | "main.rs"
            | "mod.rs"
            | "index.ts"
            | "index.tsx"
            | "index.js"
            | "__init__.py"
            | "app.py"
            | "main.go"
    ) {
        30
    } else if f == "build.rs" {
        22
    } else {
        0
    };
    if ["src/", "crates/", "lib/"]
        .iter()
        .any(|p| rel.starts_with(p))
    {
        score += 10;
    }
    score += (5 - (rel.matches('/').count() as i32).min(5)).max(0);
    if is_l0_aux_or_build_rel(rel) {
        score -= 40;
    }
    score
}

fn module_stem_for_rel(rel: &str) -> Option<String> {
    let p = Path::new(rel);
    let (file_name, stem) = (p.file_name()?.to_str()?, p.file_stem()?.to_str()?);
    let cand = if matches!(
        file_name,
        "mod.rs" | "index.ts" | "index.tsx" | "index.js" | "__init__.py"
    ) {
        p.parent()?.file_name()?.to_str()?
    } else if file_name == "lib.rs" {
        let par = p.parent()?;
        if par.file_name().and_then(|s| s.to_str()) == Some("src") {
            par.parent()
                .and_then(|g| g.file_name())
                .and_then(|s| s.to_str())
                .unwrap_or("lib")
        } else {
            "lib"
        }
    } else {
        stem
    };
    (cand.len() >= 2 && !matches!(cand, "main" | "lib" | "src" | "mod" | "test" | "tests"))
        .then(|| cand.replace('-', "_"))
}

fn collect_import_identifiers(text: &str, out: &mut HashSet<String>) {
    for t in text.lines().take(120).map(str::trim_start) {
        let is_mod_decl = t.starts_with("mod ") || t.starts_with("pub mod ");
        let is_gd_dep = t.starts_with("extends ")
            || ((t.starts_with("const ") || t.starts_with("var ") || t.starts_with("@onready "))
                && (t.contains("preload(") || t.contains("load(")));
        if !is_mod_decl
            && !is_gd_dep
            && !["use ", "pub use ", "import ", "from ", "#include"]
                .iter()
                .any(|p| t.starts_with(p))
        {
            continue;
        }
        for tok in t.split(|c: char| !(c.is_alphanumeric() || c == '_')) {
            if tok.len() >= 2
                && !matches!(
                    tok,
                    "use"
                        | "pub"
                        | "crate"
                        | "super"
                        | "self"
                        | "mod"
                        | "import"
                        | "from"
                        | "as"
                        | "std"
                        | "include"
                        | "extends"
                        | "const"
                        | "var"
                        | "onready"
                        | "preload"
                        | "load"
                        | "res"
                        | "gd"
                        | "tscn"
                )
                && (is_mod_decl || tok != "core")
            {
                out.insert(tok.into());
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct L0RepoMap {
    pub root: PathBuf,
    pub toolchain: String,
    pub total_files: usize,
    pub truncated: bool,
    #[serde(default)]
    pub walk_timed_out: bool,
    #[serde(default)]
    pub redacted_paths: Vec<String>,
    pub elapsed_ms: u64,
    pub rendered: String,
}

#[inline]
fn rel_slash_string(root: &Path, path: &Path) -> String {
    let stripped = path.strip_prefix(root).unwrap_or(path);
    let lossy = stripped.to_string_lossy();
    if lossy.contains('\\') {
        lossy.replace('\\', "/")
    } else {
        lossy.into_owned()
    }
}

pub fn build_l0_map(root: &Path, max_bytes: usize, budget_ms: u64) -> L0RepoMap {
    build_l0_map_fast(root, max_bytes, budget_ms.max(10))
}

pub fn build_l0_map_fast(root: &Path, max_bytes: usize, budget_ms: u64) -> L0RepoMap {
    let started = Instant::now();
    let max_bytes = max_bytes.clamp(256, 4096);
    let canon_root = olem_proto::normalize_canon_path(root);
    let topology = (!olem_proto::has_any_vcs_marker(&canon_root))
        .then(|| olem_proto::discover_container_topology(&canon_root))
        .filter(|t| !t.subrepos.is_empty());
    let mut toolchain = detect_toolchain(&canon_root);
    if toolchain == "generic" && topology.is_some() {
        toolchain = "multi-repo".into();
    }
    let unmanaged_set: HashSet<String> = topology
        .as_ref()
        .map(|t| t.unmanaged_top_dirs.iter().cloned().collect())
        .unwrap_or_default();
    let (scan_deadline, walk_deadline) = (
        started + Duration::from_millis(budget_ms),
        started + Duration::from_millis(budget_ms / 2),
    );

    let (mut files, mut redacted_paths, mut timed_out) = (Vec::new(), Vec::new(), false);
    collect_files_fast(
        &canon_root,
        &unmanaged_set,
        &walk_deadline,
        &mut files,
        &mut redacted_paths,
        &mut timed_out,
    );
    redacted_paths.sort();
    redacted_paths.dedup();
    let (walk_timed_out, total_files) = (timed_out, files.len());

    let mut scored_files: Vec<(i32, String, PathBuf, GrammarId)> = files
        .into_iter()
        .map(|path| {
            let rel = rel_slash_string(&canon_root, &path);
            let grammar = GrammarId::from_path(&path);
            let score = if is_test_or_meta_rel(&rel) || !grammar.is_primary_code() {
                -10
            } else {
                path_role_score(&rel)
            };
            (score, rel, path, grammar)
        })
        .collect();
    if budget_ms >= 50 && scored_files.len() <= 400 {
        let import_deadline = started + Duration::from_millis((budget_ms / 2).max(15));
        let mut stem_to_indices: HashMap<String, Vec<usize>> = HashMap::new();
        for (idx, (_, rel, _, g)) in scored_files.iter().enumerate() {
            if !is_test_or_meta_rel(rel)
                && g.is_primary_code()
                && let Some(s) = module_stem_for_rel(rel)
            {
                stem_to_indices.entry(s).or_default().push(idx);
            }
        }
        let (mut in_degrees, mut refs) = (vec![0i32; scored_files.len()], HashSet::new());
        for (idx, (_, rel, path, g)) in scored_files.iter().enumerate() {
            if is_test_or_meta_rel(rel) || !g.is_primary_code() {
                continue;
            }
            if Instant::now() >= import_deadline {
                break;
            }
            let Some(text) = read_fast_source(path, Some(&import_deadline)) else {
                continue;
            };
            refs.clear();
            collect_import_identifiers(&text, &mut refs);
            for ident in &refs {
                for &t_idx in stem_to_indices.get(ident).into_iter().flatten() {
                    if t_idx != idx {
                        in_degrees[t_idx] += 1;
                    }
                }
            }
        }
        for (idx, deg) in in_degrees.into_iter().enumerate() {
            scored_files[idx].0 += deg * 15;
        }
    }
    let mut pkg_rep_count = 0usize;
    if total_files > 20 {
        let file_lens: Vec<u64> = scored_files
            .iter()
            .map(|(score, _, path, _)| {
                if *score < 0 {
                    0
                } else {
                    std::fs::metadata(path).map_or(0, |m| m.len())
                }
            })
            .collect();
        let mut order: Vec<usize> = (0..scored_files.len()).collect();
        order.sort_by(|&ia, &ib| {
            scored_files[ib]
                .0
                .cmp(&scored_files[ia].0)
                .then_with(|| file_lens[ib].cmp(&file_lens[ia]))
                .then_with(|| scored_files[ia].1.cmp(&scored_files[ib].1))
        });
        let mut seen_pkgs: HashSet<String> = HashSet::new();
        for idx in order {
            if scored_files[idx].0 < 0 {
                continue;
            }
            let flen = file_lens[idx];
            if flen == 0 || flen > MAX_L0_FAST_FILE_BYTES {
                continue;
            }
            let rel = &scored_files[idx].1;
            let fname = rel.rsplit('/').next().unwrap_or(rel);
            let pkg_key = if let Some(ref topo) = topology
                && let Some((sub, _)) = topo.subrepo_for_rel_path(rel)
            {
                sub.rel_prefix.clone()
            } else {
                let mut segs = rel.split('/');
                let Some((top, pkg)) = segs
                    .next()
                    .zip(segs.next())
                    .filter(|(t, _)| matches!(*t, "crates" | "packages" | "apps" | "libs"))
                else {
                    continue;
                };
                format!("{top}/{pkg}")
            };
            if seen_pkgs.contains(&pkg_key) {
                continue;
            }
            if is_module_entry_filename(fname) && flen <= 2_200 {
                continue;
            }
            seen_pkgs.insert(pkg_key);
            scored_files[idx].0 = scored_files[idx].0.max(45) + 1_000;
        }
        pkg_rep_count = seen_pkgs.len();
    }
    if !unmanaged_set.is_empty() {
        for (score, rel, _, _) in &mut scored_files {
            if let Some(top) = rel.split('/').next()
                && unmanaged_set.contains(top)
            {
                *score = (*score).min(-20);
            }
        }
    }
    let cmp_scored = |a: &(i32, String, PathBuf, GrammarId),
                      b: &(i32, String, PathBuf, GrammarId)| {
        b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1))
    };
    let (base_header, partial_suffix) = (
        format!("[olem L0 map] toolchain={toolchain} files={total_files}"),
        format!(" ({budget_ms}ms-partial)"),
    );
    let has_primary = scored_files.iter().any(|(_, rel, _, g)| {
        !is_test_or_meta_rel(rel) && g.is_primary_code() && !is_l0_aux_or_build_rel(rel)
    });

    let (mut body_lines, mut tail_files, mut outlined_dirs, mut nested_leaf_counts) =
        (Vec::new(), Vec::new(), HashSet::new(), HashMap::new());
    let sym_cap = if total_files <= 20 {
        6
    } else if pkg_rep_count >= 6 {
        1
    } else {
        2
    };
    let (other_reserve, total_scored) = ((max_bytes / 6).min(240), scored_files.len());
    let (mut scanned, mut attempts, mut nested_skips, mut sorted_end, mut idx) =
        (0usize, 0usize, 0usize, 0usize, 0usize);
    let (mut scan_timed_out, mut partial) = (false, false);
    let mut est_bytes = base_header.len()
        + 1
        + if walk_timed_out {
            partial_suffix.len()
        } else {
            0
        };
    if let Some(ref topo) = topology {
        let mut sub_line = String::from("  subrepos: ");
        for (shown, sub) in topo.subrepos.iter().enumerate() {
            let item = if sub.toolchain == "generic" {
                format!("{}/ ({})", sub.rel_prefix, sub.vcs.as_str())
            } else {
                format!("{}/ ({},{})", sub.rel_prefix, sub.vcs.as_str(), sub.toolchain)
            };
            let sep = if shown == 0 { "" } else { ", " };
            if shown > 0 && sub_line.len() + sep.len() + item.len() > 160 {
                let rem = topo.subrepos.len() - shown;
                sub_line.push_str(&format!(", +{rem} more"));
                break;
            }
            sub_line.push_str(sep);
            sub_line.push_str(&item);
        }
        if est_bytes + sub_line.len() + 1 < max_bytes {
            est_bytes += sub_line.len() + 1;
            body_lines.push(sub_line);
        }
        if !topo.unmanaged_top_dirs.is_empty() {
            let mut unm_line = String::from("  unmanaged (deprioritized): ");
            for (u_shown, dir) in topo.unmanaged_top_dirs.iter().enumerate() {
                let item = format!("{dir}/");
                let sep = if u_shown == 0 { "" } else { ", " };
                if u_shown > 0 && unm_line.len() + sep.len() + item.len() > 120 {
                    let rem = topo.unmanaged_top_dirs.len() - u_shown;
                    unm_line.push_str(&format!(", +{rem} more"));
                    break;
                }
                unm_line.push_str(sep);
                unm_line.push_str(&item);
            }
            if est_bytes + unm_line.len() + 1 < max_bytes {
                est_bytes += unm_line.len() + 1;
                body_lines.push(unm_line);
            }
        }
    }

    while idx < total_scored {
        if scanned >= MAX_L0_FAST_OUTLINES
            || est_bytes + other_reserve >= max_bytes
            || scan_timed_out
        {
            tail_files.extend(scored_files.drain(idx..).map(|(_, rel, _, _)| rel));
            break;
        }
        if idx == sorted_end {
            let rem = &mut scored_files[sorted_end..];
            let chunk = MAX_L0_FAST_OUTLINES.min(rem.len());
            if chunk > 0 && chunk < rem.len() {
                rem.select_nth_unstable_by(chunk - 1, cmp_scored);
                rem[..chunk].sort_by(cmp_scored);
            } else {
                rem.sort_by(cmp_scored);
            }
            sorted_end += chunk;
        }
        let (rel, path, grammar) = (
            std::mem::take(&mut scored_files[idx].1),
            std::mem::take(&mut scored_files[idx].2),
            scored_files[idx].3,
        );
        idx += 1;
        if !is_test_or_meta_rel(&rel)
            && grammar.is_primary_code()
            && !(has_primary && is_l0_aux_or_build_rel(&rel))
        {
            let past_floor = scanned >= MIN_COLD_L0_OUTLINES
                || attempts >= MAX_COLD_L0_OUTLINE_ATTEMPTS
                || nested_skips >= MAX_COLD_L0_OUTLINE_ATTEMPTS * 4;
            let limit = past_floor.then_some(&scan_deadline);
            if limit.is_some_and(|d| Instant::now() >= *d) {
                scan_timed_out = true;
                timed_out = true;
                tail_files.push(rel);
                continue;
            }
            if should_cap_nested_leaf(&rel, &mut nested_leaf_counts) {
                nested_skips += 1;
                tail_files.push(rel);
                continue;
            }
            attempts += 1;
            if let Some(content) = read_fast_source(&path, limit)
                && let Some((lc, syms)) = scan_top_symbols_fast(&content, sym_cap, limit)
            {
                let fname = rel.rsplit('/').next().unwrap_or(&rel);
                if total_files > 12
                    && syms.is_empty()
                    && lc <= 60
                    && is_module_entry_filename(fname)
                {
                    tail_files.push(rel);
                    continue;
                }
                let line = if syms.is_empty() {
                    format!("  {rel} ({lc}L)")
                } else {
                    format!("  {rel} ({lc}L): {}", syms.join(", "))
                };
                if let Some((par, _)) = rel.rsplit_once('/') {
                    outlined_dirs.insert(par.into());
                }
                est_bytes += line.len() + 1;
                body_lines.push(line);
                scanned += 1;
                continue;
            }
            partial = true;
            if limit.is_some_and(|d| Instant::now() >= *d) {
                scan_timed_out = true;
                timed_out = true;
            }
        }
        tail_files.push(rel);
    }

    let hdr_len = base_header.len()
        + 1
        + if walk_timed_out || timed_out {
            partial_suffix.len()
        } else {
            0
        };
    let other_budget =
        max_bytes.saturating_sub(hdr_len + body_lines.iter().map(|l| l.len() + 1).sum::<usize>());
    let mut other_timed_out = false;
    if let Some(other_line) = format_l0_other_line_bounded(
        &tail_files,
        &outlined_dirs,
        other_budget,
        (tail_files.len() > MIN_COLD_L0_FILES).then_some(&scan_deadline),
        Some(&mut other_timed_out),
    ) {
        body_lines.push(other_line);
    }
    timed_out |= other_timed_out;
    let mut header = format!(
        "{base_header}{}\n",
        if walk_timed_out || timed_out {
            partial_suffix.as_str()
        } else {
            ""
        }
    );
    let mut truncated = walk_timed_out || timed_out || partial;
    for line in body_lines {
        if header.len() + line.len() + 1 > max_bytes {
            truncated = true;
            break;
        }
        header.push_str(&line);
        header.push('\n');
    }
    L0RepoMap {
        root: canon_root,
        toolchain,
        total_files,
        truncated,
        walk_timed_out,
        redacted_paths,
        elapsed_ms: started.elapsed().as_millis() as u64,
        rendered: header.trim_end().to_string(),
    }
}

fn collect_files_fast(
    root: &Path,
    unmanaged_top_dirs: &HashSet<String>,
    deadline: &Instant,
    out: &mut Vec<PathBuf>,
    redacted_out: &mut Vec<String>,
    timed_out: &mut bool,
) {
    const MAX_UNMANAGED_L0_FILES_PER_DIR: usize = 64;
    if let Ok(rd) = fs::read_dir(root) {
        for entry in rd.flatten() {
            if entry.file_type().is_ok_and(|ft| ft.is_file()) {
                let p = entry.path();
                if is_sensitive_path(&p) {
                    let rel = rel_slash_string(root, &p);
                    redacted_out.push(rel);
                }
            }
        }
    }
    let has_root_gi = olem_proto::root_has_gitignore_coverage(root);
    let extra_ignore = std::sync::Arc::new(olem_proto::load_workspace_ignore_config(root));
    let extra_patterns = build_extra_ignore_matcher(root, &extra_ignore);
    let (saw_aux, mut visited) = (
        std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        0usize,
    );
    let mut unmanaged_counts: HashMap<String, usize> = HashMap::new();
    for aux_pass in [false, true] {
        if aux_pass && !saw_aux.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        let mut walker = WalkBuilder::new(root);
        configure_repo_walker(&mut walker, root, root);
        let (walk_root, saw_aux_c, unm_c, extra_ign_c, extra_pat_c) = (
            root.to_path_buf(),
            std::sync::Arc::clone(&saw_aux),
            unmanaged_top_dirs.clone(),
            std::sync::Arc::clone(&extra_ignore),
            extra_patterns.clone(),
        );
        walker.max_depth(Some(5)).filter_entry(move |entry| {
            if entry.depth() == 0 {
                return true;
            }
            let is_dir = entry.file_type().is_some_and(|ft| ft.is_dir());
            if let Some(ref pat_gi) = extra_pat_c
                && pat_gi.matched(entry.path(), is_dir).is_ignore()
            {
                return false;
            }
            let name = entry.file_name().to_string_lossy();
            if olem_proto::should_prune_walk_entry(
                &walk_root,
                entry.path(),
                name.as_ref(),
                is_dir,
                &walk_root,
                has_root_gi,
                Some(&extra_ign_c),
            ) {
                return false;
            }
            if is_dir && !aux_pass {
                if entry.depth() == 1 && unm_c.contains(name.as_ref()) {
                    saw_aux_c.store(true, std::sync::atomic::Ordering::Relaxed);
                    return false;
                }
                let mut rel_dir = rel_slash_string(&walk_root, entry.path());
                rel_dir.push('/');
                if is_l0_aux_or_build_rel(&rel_dir) {
                    saw_aux_c.store(true, std::sync::atomic::Ordering::Relaxed);
                    return false;
                }
            }
            true
        });
        for entry in walker.build() {
            if out.len() >= MAX_L0_FAST_FILES
                || ((out.len() >= MIN_COLD_L0_FILES || visited >= MIN_COLD_L0_ENTRIES)
                    && Instant::now() >= *deadline)
            {
                *timed_out = true;
                return;
            }
            visited += 1;
            let Ok(entry) = entry else { continue };
            if entry.file_type().is_some_and(|ft| ft.is_file()) {
                let path = entry.into_path();
                let rel = rel_slash_string(root, &path);
                let in_unmanaged = rel
                    .split('/')
                    .next()
                    .filter(|top| unmanaged_top_dirs.contains(*top));
                if let Some(top) = in_unmanaged {
                    let c = unmanaged_counts.entry(top.to_string()).or_insert(0);
                    if *c >= MAX_UNMANAGED_L0_FILES_PER_DIR {
                        continue;
                    }
                    *c += 1;
                }
                if is_sensitive_path(&path) {
                    if !aux_pass {
                        redacted_out.push(rel);
                    }
                } else if aux_pass == (is_l0_aux_or_build_rel(&rel) || in_unmanaged.is_some()) {
                    out.push(path);
                }
            }
        }
    }
}

fn read_fast_source(path: &Path, deadline: Option<&Instant>) -> Option<String> {
    let expired = || deadline.is_some_and(|d| Instant::now() >= *d);
    let file = fs::File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_L0_FAST_FILE_BYTES || expired() {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MAX_L0_FAST_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > MAX_L0_FAST_FILE_BYTES || expired() {
        return None;
    }
    String::from_utf8(bytes).ok()
}

fn retain_smallest<T: Ord>(heap: &mut BinaryHeap<T>, value: T, cap: usize) {
    if cap == 0 {
        return;
    }
    if heap.len() < cap {
        heap.push(value);
    } else if heap.peek().is_some_and(|worst| value < *worst) {
        *heap.peek_mut().unwrap() = value;
    }
}

fn scan_top_symbols_fast(
    content: &str,
    max_syms: usize,
    deadline: Option<&Instant>,
) -> Option<(usize, Vec<String>)> {
    const PREFIXES: &[(&str, &str)] = &[
        ("pub async fn ", "fn"),
        ("pub fn ", "fn"),
        ("fn ", "fn"),
        ("pub struct ", "struct"),
        ("pub enum ", "enum"),
        ("pub trait ", "trait"),
        ("pub const ", "const"),
        ("pub type ", "type"),
        ("export async function ", "fn"),
        ("export function ", "fn"),
        ("export class ", "class"),
        ("export interface ", "interface"),
        ("def ", "def"),
        ("class ", "class"),
        ("func ", "func"),
    ];
    let (mut line_count, mut candidates) = (0usize, BinaryHeap::<(u8, usize, String)>::new());
    for (idx, raw_line) in content.lines().enumerate() {
        if idx & 255 == 255 && deadline.is_some_and(|d| Instant::now() >= *d) {
            return None;
        }
        line_count = idx + 1;
        let t = raw_line.trim_start();
        let col0 = t.len() == raw_line.len();
        for &(prefix, kind) in PREFIXES {
            let Some(rest) = t.strip_prefix(prefix) else {
                continue;
            };
            let name: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            let tier = if col0 {
                if prefix.starts_with("pub ")
                    || prefix.starts_with("export ")
                    || matches!(prefix, "def " | "class " | "func ")
                    || name == "main"
                {
                    0
                } else {
                    1
                }
            } else if matches!(prefix, "pub fn " | "pub async fn ") {
                2
            } else {
                break;
            };
            if !name.is_empty() && !is_generic_symbol_name(&name) {
                retain_smallest(
                    &mut candidates,
                    (tier, idx, format!("{name}({kind} L{})", idx + 1)),
                    max_syms,
                );
            }
            break;
        }
    }
    let mut v = candidates.into_vec();
    v.sort_by_key(|(_, idx, _)| *idx);
    Some((line_count, v.into_iter().map(|(_, _, s)| s).collect()))
}

fn detect_toolchain(root: &Path) -> String {
    if root.join("Cargo.toml").exists() {
        "cargo"
    } else if root.join("package.json").exists() {
        "node"
    } else if root.join("pyproject.toml").exists() || root.join("pytest.ini").exists() {
        "python"
    } else if root.join("go.mod").exists() {
        "go"
    } else if root.join("composer.json").exists() {
        "php"
    } else {
        "generic"
    }
    .into()
}

pub fn compute_worktree_l0_stamp(root: &Path, git_dir: &Path) -> Option<String> {
    let full_deadline = Instant::now() + Duration::from_millis(5);
    let canon_root = olem_proto::normalize_canon_path(root);
    let mut base = blake3::Hasher::new();
    hash_meta_stamp(&mut base, b"ROOT:", &canon_root);
    if let Ok(head_raw) = fs::read(git_dir.join("HEAD")) {
        base.update(b"HEAD:");
        base.update(&head_raw);
        if let Ok(s) = std::str::from_utf8(&head_raw)
            && let Some(rel) = s.trim().strip_prefix("ref:")
            && let Ok(rv) = fs::read(git_dir.join(rel.trim()))
        {
            base.update(&rv);
        }
    }
    hash_meta_stamp(&mut base, b"INDEX:", &git_dir.join("index"));
    hash_meta_stamp(&mut base, b"GITIGNORE:", &canon_root.join(".gitignore"));
    hash_meta_stamp(&mut base, b"IGNORE:", &canon_root.join(".ignore"));
    let extra_ignore = olem_proto::load_workspace_ignore_config(&canon_root);
    for cfg_path in &extra_ignore.watched_config_paths {
        hash_meta_stamp(&mut base, b"CFG:", cfg_path);
    }
    if let Some(g) = olem_proto::resolve_global_gitignore() {
        hash_meta_stamp(&mut base, b"GLOBAL_IGNORE:", &g);
    }
    let has_root_gi = olem_proto::root_has_gitignore_coverage(&canon_root);
    let (mut full_hasher, mut file_budget) = (base.clone(), MAX_STAMP_ENTRIES);
    if stamp_walk_dir(
        &canon_root,
        &canon_root,
        0,
        &full_deadline,
        &mut file_budget,
        &mut full_hasher,
        has_root_gi,
        &extra_ignore,
    ) {
        return Some(full_hasher.finalize().to_hex().to_string());
    }
    let (mut dir_budget, mut entry_budget) = (256usize, MAX_STAMP_ENTRIES);
    stamp_walk_dirs_only(
        &canon_root,
        &canon_root,
        0,
        &mut dir_budget,
        &mut entry_budget,
        &mut base,
        has_root_gi,
        &extra_ignore,
    );
    Some(format!("partial:{}", base.finalize().to_hex()))
}

#[allow(clippy::too_many_arguments)]
fn stamp_walk_dirs_only(
    root: &Path,
    cur: &Path,
    depth: usize,
    dir_budget: &mut usize,
    entry_budget: &mut usize,
    hasher: &mut blake3::Hasher,
    has_root_gi: bool,
    extra_ignore: &olem_proto::WorkspaceIgnoreConfig,
) {
    if depth > 3 || *dir_budget == 0 {
        return;
    }
    *dir_budget -= 1;
    if let Ok(rel) = cur.strip_prefix(root) {
        hasher.update(b"DO:");
        hasher.update(rel.to_string_lossy().as_bytes());
    }
    hash_meta_stamp(hasher, b":", cur);
    for (sd, _) in bounded_stamp_entries(
        root,
        cur,
        None,
        entry_budget,
        *dir_budget,
        true,
        has_root_gi,
        extra_ignore,
    )
    .0
    {
        if *dir_budget == 0 {
            break;
        }
        stamp_walk_dirs_only(
            root,
            &sd,
            depth + 1,
            dir_budget,
            entry_budget,
            hasher,
            has_root_gi,
            extra_ignore,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn bounded_stamp_entries(
    root: &Path,
    cur: &Path,
    deadline: Option<&Instant>,
    entry_budget: &mut usize,
    cap: usize,
    dirs_only: bool,
    has_root_gi: bool,
    extra_ignore: &olem_proto::WorkspaceIgnoreConfig,
) -> (Vec<(PathBuf, bool)>, bool) {
    let expired = || deadline.is_some_and(|d| Instant::now() >= *d);
    let mut entries = BinaryHeap::new();
    if expired() || *entry_budget == 0 {
        return (Vec::new(), false);
    }
    let Ok(mut rd) = fs::read_dir(cur) else {
        return (Vec::new(), true);
    };
    let mut complete = true;
    loop {
        if expired() || *entry_budget == 0 {
            complete = false;
            break;
        }
        let Some(entry) = rd.next() else { break };
        *entry_budget -= 1;
        let Ok(entry) = entry else { continue };
        let Ok(ft) = entry.file_type() else { continue };
        let is_dir = ft.is_dir();
        let is_file = ft.is_file();
        if (!is_file || dirs_only) && !is_dir {
            continue;
        }
        let path = entry.path();
        let name = entry.file_name();
        let name_s = name.to_string_lossy();
        if olem_proto::should_prune_walk_entry(
            root,
            &path,
            name_s.as_ref(),
            is_dir,
            root,
            has_root_gi,
            Some(extra_ignore),
        ) {
            continue;
        }
        if entries.len() >= cap {
            complete = false;
        }
        retain_smallest(&mut entries, (path, is_dir), cap);
    }
    (entries.into_sorted_vec(), complete)
}

fn hash_meta_stamp(hasher: &mut blake3::Hasher, tag: &[u8], path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        hasher.update(tag);
        hasher.update(&meta.len().to_le_bytes());
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            hasher.update(&meta.mtime().to_le_bytes());
            hasher.update(&meta.mtime_nsec().to_le_bytes());
        }
        #[cfg(not(unix))]
        if let Ok(m) = meta.modified()
            && let Ok(d) = m.duration_since(std::time::UNIX_EPOCH)
        {
            hasher.update(&d.as_nanos().to_le_bytes());
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn stamp_walk_dir(
    root: &Path,
    cur: &Path,
    depth: usize,
    deadline: &Instant,
    file_budget: &mut usize,
    hasher: &mut blake3::Hasher,
    has_root_gi: bool,
    extra_ignore: &olem_proto::WorkspaceIgnoreConfig,
) -> bool {
    if depth > 5 {
        return true;
    }
    if Instant::now() >= *deadline {
        return false;
    }
    hash_meta_stamp(hasher, b"D:", cur);
    let cap = *file_budget;
    let (entries, complete) = bounded_stamp_entries(
        root,
        cur,
        Some(deadline),
        file_budget,
        cap,
        false,
        has_root_gi,
        extra_ignore,
    );
    if !complete {
        return false;
    }
    for (path, is_dir) in entries {
        if Instant::now() >= *deadline {
            return false;
        }
        if is_dir {
            if !stamp_walk_dir(
                root,
                &path,
                depth + 1,
                deadline,
                file_budget,
                hasher,
                has_root_gi,
                extra_ignore,
            ) {
                return false;
            }
        } else if !is_sensitive_path(&path) {
            if let Ok(rel) = path.strip_prefix(root) {
                hasher.update(b"F:");
                hasher.update(rel.to_string_lossy().as_bytes());
            }
            hash_meta_stamp(hasher, b":", &path);
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn l0_map_renders_container_subrepos_and_deprioritizes_unmanaged_siblings() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();

        // Git Rust subrepo
        fs::create_dir_all(root.join("backend/.git")).unwrap();
        fs::create_dir_all(root.join("backend/src")).unwrap();
        fs::write(root.join("backend/Cargo.toml"), "[package]\nname=\"b\"\n").unwrap();
        fs::write(
            root.join("backend/src/service.rs"),
            "pub fn handle_order(id: u64) -> u64 { id + 1 }\n",
        )
        .unwrap();

        // Git Node subrepo
        fs::create_dir_all(root.join("frontend/.git")).unwrap();
        fs::create_dir_all(root.join("frontend/src")).unwrap();
        fs::write(root.join("frontend/package.json"), "{}").unwrap();
        fs::write(
            root.join("frontend/src/dashboard.ts"),
            "export function renderDashboard(): string { return 'ok'; }\n",
        )
        .unwrap();

        // SVN subrepo with pristine noise that must be ignored
        fs::create_dir_all(root.join("legacy_svn/.svn/pristine/ab")).unwrap();
        fs::write(
            root.join("legacy_svn/.svn/pristine/ab/deadbeef.svn-base"),
            "pub fn svn_pristine_ghost() {}\n",
        )
        .unwrap();
        fs::write(
            root.join("legacy_svn/core.py"),
            "def legacy_sync():\n    return True\n",
        )
        .unwrap();

        // Unmanaged dump sibling with 90 noisy files
        fs::create_dir_all(root.join("db-dumps")).unwrap();
        for i in 0..90 {
            fs::write(
                root.join(format!("db-dumps/export_{i:03}.rs")),
                format!("pub fn dump_noise_{i}() {{}}\n"),
            )
            .unwrap();
        }

        let map = build_l0_map_fast(root, 1200, 200);
        assert_eq!(map.toolchain, "multi-repo", "rendered:\n{}", map.rendered);
        assert!(
            map.rendered.contains("subrepos:")
                && map.rendered.contains("backend/ (git,cargo)")
                && map.rendered.contains("frontend/ (git,node)")
                && map.rendered.contains("legacy_svn/ (svn)"),
            "expected container subrepo summary:\n{}",
            map.rendered
        );
        assert!(
            map.rendered.contains("unmanaged (deprioritized): db-dumps/"),
            "expected unmanaged sibling line:\n{}",
            map.rendered
        );
        assert!(
            map.rendered.contains("backend/src/service.rs")
                && map.rendered.contains("frontend/src/dashboard.ts"),
            "subrepo primary files must survive unmanaged noise:\n{}",
            map.rendered
        );
        assert!(
            !map.rendered.contains("svn_pristine_ghost") && !map.rendered.contains(".svn"),
            "SVN metadata must never leak into L0:\n{}",
            map.rendered
        );
    }

    #[test]
    fn bounded_ancestor_ignore_blocks_stray_gitignore_above_workspace_root() {
        let outer = tempfile::tempdir().unwrap();
        // Stray `.gitignore` ABOVE workspace root ignoring all `.rs` files!
        fs::write(outer.path().join(".gitignore"), "*.rs\n").unwrap();

        let ws = outer.path().join("workspace");
        fs::create_dir_all(ws.join("sub")).unwrap();
        fs::write(ws.join(".gitignore"), "*.ignored\n").unwrap();
        fs::write(ws.join("sub/keep.rs"), "pub fn keep() {}\n").unwrap();
        fs::write(ws.join("sub/drop.ignored"), "noise\n").unwrap();

        let canon_ws = olem_proto::normalize_canon_path(&ws);
        let canon_sub = canon_ws.join("sub");
        let files = walk_repo_files(&canon_ws, &canon_sub, None, true);
        let rels: Vec<String> = files
            .iter()
            .map(|(_, p)| rel_slash_string(&canon_ws, p))
            .collect();
        assert!(
            rels.contains(&"sub/keep.rs".to_string()),
            "stray .gitignore above workspace root must not hide keep.rs: {rels:?}"
        );
        assert!(
            !rels.contains(&"sub/drop.ignored".to_string()),
            "workspace-internal .gitignore must still ignore drop.ignored: {rels:?}"
        );
    }

    #[test]
    fn l0_map_excludes_tool_dirs_cachedir_tag_extra_config_and_5000_venv_files() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();

        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/lib.rs"), "pub fn real_fn() -> i32 { 42 }\n").unwrap();

        // Issue #2 Acceptance #1, #2, #4, #5:
        // Pure non-git workspace with .svn, 5000 .venv files (NO pyvenv.cfg!), .idea, .hg,
        // .terraform, .pytest_cache, arbitrary CACHEDIR.TAG dir, [ignore] extra_dirs, and junk files.
        fs::create_dir_all(root.join(".svn/pristine")).unwrap();
        fs::write(root.join(".svn/pristine/app.rs.svn-base"), "pub fn svn_ghost() {}\n").unwrap();

        fs::create_dir_all(root.join(".venv/lib")).unwrap();
        for i in 0..5000 {
            fs::write(
                root.join(format!(".venv/lib/mod_{i:04}.py")),
                "def venv_junk(): pass\n",
            )
            .unwrap();
        }

        fs::create_dir_all(root.join(".idea")).unwrap();
        fs::write(root.join(".idea/workspace.xml"), "<project/>").unwrap();
        fs::create_dir_all(root.join(".hg/store")).unwrap();
        fs::write(root.join(".hg/store/app.rs.i"), "junk").unwrap();
        fs::create_dir_all(root.join(".terraform/providers")).unwrap();
        fs::write(root.join(".terraform/providers/x.json"), "{}").unwrap();
        fs::create_dir_all(root.join(".pytest_cache")).unwrap();
        fs::write(root.join(".pytest_cache/README.md"), "cache").unwrap();

        fs::create_dir_all(root.join("my_custom_cache")).unwrap();
        fs::write(
            root.join("my_custom_cache/CACHEDIR.TAG"),
            "Signature: 8a477f597d28d172789f06886806bc55\n",
        )
        .unwrap();
        fs::write(root.join("my_custom_cache/cached.rs"), "pub fn cached_fn() {}\n").unwrap();

        fs::create_dir_all(root.join(".olem")).unwrap();
        fs::write(
            root.join(".olem/config.toml"),
            "[ignore]\nextra_dirs = [\"generated_junk\"]\nextra_patterns = [\"*.gen.rs\"]\n",
        )
        .unwrap();
        fs::create_dir_all(root.join("generated_junk")).unwrap();
        fs::write(root.join("generated_junk/g.rs"), "pub fn gen_fn() {}\n").unwrap();
        fs::write(root.join("src/skip.gen.rs"), "pub fn skip_gen() {}\n").unwrap();

        fs::write(root.join(".DS_Store"), "junk").unwrap();
        fs::write(root.join("src/lib.rs~"), "pub fn backup_fn() {}\n").unwrap();

        let map = build_l0_map_fast(root, 1200, 200);
        assert!(
            !map.walk_timed_out,
            "5000 .venv files must not exhaust L0 walk budget:\n{}",
            map.rendered
        );
        assert!(
            map.rendered.contains("src/lib.rs") && map.rendered.contains("real_fn"),
            "L0 map must list src/lib.rs and its symbol real_fn:\n{}",
            map.rendered
        );
        for forbidden in [
            ".svn",
            ".venv",
            ".idea",
            ".hg",
            ".terraform",
            ".pytest_cache",
            "my_custom_cache",
            "generated_junk",
            "skip.gen.rs",
            ".DS_Store",
            "lib.rs~",
            "cached_fn",
            "gen_fn",
        ] {
            assert!(
                !map.rendered.contains(forbidden),
                "L0 map must exclude '{forbidden}':\n{}",
                map.rendered
            );
        }
    }

    #[test]
    fn l0_map_issue4_regression_prunes_build_dist_out_obj_coverage_with_active_gitignore() {
        // Case A (Issue #4 repro 2): Cargo repo with `.gitignore` = `node_modules/`
        let tmp_a = tempfile::tempdir().unwrap();
        let root_a = tmp_a.path();
        fs::create_dir_all(root_a.join("src")).unwrap();
        fs::create_dir_all(root_a.join("build/debug")).unwrap();
        fs::create_dir_all(root_a.join("dist")).unwrap();
        fs::write(root_a.join("Cargo.toml"), "[package]\nname=\"bd\"\n").unwrap();
        fs::write(root_a.join(".gitignore"), "node_modules/\n").unwrap();
        fs::write(root_a.join("src/lib.rs"), "pub fn real_fn() {}\n").unwrap();
        fs::write(root_a.join("build/debug/gen.rs"), "pub fn junk_fn() {}\n").unwrap();
        fs::write(root_a.join("dist/app.js"), "console.log('junk');\n").unwrap();

        let map_a = build_l0_map_fast(root_a, 1050, 200);
        assert_eq!(map_a.total_files, 3, "unexpected L0:\n{}", map_a.rendered);
        assert!(
            map_a.rendered.contains("src/lib.rs") && map_a.rendered.contains("real_fn"),
            "L0 must include src/lib.rs:\n{}",
            map_a.rendered
        );
        for forbidden in ["build/", "dist/", "junk_fn"] {
            assert!(
                !map_a.rendered.contains(forbidden),
                "L0 must exclude '{forbidden}':\n{}",
                map_a.rendered
            );
        }

        // Case B (Issue #4 repro 3.1 + 3.2): Vite/Node & CMake with active `.gitignore`
        let tmp_b = tempfile::tempdir().unwrap();
        let root_b = tmp_b.path();
        fs::create_dir_all(root_b.join("src")).unwrap();
        fs::create_dir_all(root_b.join("dist/assets")).unwrap();
        fs::create_dir_all(root_b.join("build")).unwrap();
        fs::create_dir_all(root_b.join("out")).unwrap();
        fs::create_dir_all(root_b.join("obj/Debug")).unwrap();
        fs::create_dir_all(root_b.join("bin/Debug")).unwrap();
        fs::create_dir_all(root_b.join("coverage")).unwrap();
        fs::write(root_b.join("package.json"), "{\"name\":\"vite-app\"}\n").unwrap();
        fs::write(root_b.join("vite.config.ts"), "export default {};\n").unwrap();
        fs::write(root_b.join(".gitignore"), "node_modules/\n").unwrap();
        fs::write(root_b.join("src/index.js"), "export function appMain() { return 1; }\n").unwrap();
        fs::write(root_b.join("dist/index.html"), "<html/>\n").unwrap();
        fs::write(root_b.join("dist/assets/app.js"), "export function distJunk() {}\n").unwrap();
        fs::write(root_b.join("build/index.html"), "<html/>\n").unwrap();
        fs::write(root_b.join("build/static.js"), "export function buildJunk() {}\n").unwrap();
        fs::write(root_b.join("out/x.js"), "export function outJunk() {}\n").unwrap();
        fs::write(root_b.join("obj/Debug/x.cs"), "class ObjJunk {}\n").unwrap();
        fs::write(root_b.join("bin/Debug/x.dll"), "bin\n").unwrap();
        fs::write(root_b.join("coverage/index.html"), "<html/>\n").unwrap();

        let map_b = build_l0_map_fast(root_b, 1050, 200);
        assert_eq!(map_b.total_files, 4, "unexpected Vite L0:\n{}", map_b.rendered);
        assert!(map_b.rendered.contains("src/index.js"));
        for forbidden in ["dist/", "build/", "out/", "obj/", "bin/", "coverage/"] {
            assert!(
                !map_b.rendered.contains(forbidden),
                "Vite L0 must exclude '{forbidden}':\n{}",
                map_b.rendered
            );
        }

        let tmp_cmake = tempfile::tempdir().unwrap();
        let root_cmake = tmp_cmake.path();
        fs::create_dir_all(root_cmake.join("src")).unwrap();
        fs::create_dir_all(root_cmake.join("build")).unwrap();
        fs::write(root_cmake.join("CMakeLists.txt"), "project(demo)\n").unwrap();
        fs::write(root_cmake.join(".gitignore"), "*.log\n").unwrap();
        fs::write(root_cmake.join("src/main.c"), "int main(void) { return 0; }\n").unwrap();
        fs::write(root_cmake.join("build/CMakeCache.txt"), "CMAKE_BUILD_TYPE:STRING=Debug\n")
            .unwrap();
        fs::write(root_cmake.join("build/gen.c"), "int gen_junk(void) { return 1; }\n").unwrap();

        let map_cmake = build_l0_map_fast(root_cmake, 1050, 200);
        assert_eq!(
            map_cmake.total_files, 3,
            "unexpected CMake L0:\n{}",
            map_cmake.rendered
        );
        assert!(!map_cmake.rendered.contains("build/"));

        // Case C (Issue #4 repro 3.3): 120 `build/pkgNNN/index.ts` must NOT crowd out `src/util*.ts`
        let tmp_c = tempfile::tempdir().unwrap();
        let root_c = tmp_c.path();
        fs::create_dir_all(root_c.join("src")).unwrap();
        for i in 1..=30 {
            fs::write(
                root_c.join(format!("src/util{i}.ts")),
                format!("export function srcfn{i}() {{ return {i}; }}\n"),
            )
            .unwrap();
        }
        for i in 0..120 {
            let pkg = root_c.join(format!("build/pkg{i:03}"));
            fs::create_dir_all(&pkg).unwrap();
            fs::write(
                pkg.join("index.ts"),
                format!("export function genfn{i}() {{ return {i}; }}\n"),
            )
            .unwrap();
        }
        fs::write(root_c.join("package.json"), "{\"name\":\"sqz\",\"version\":\"1.0.0\"}\n")
            .unwrap();
        fs::write(root_c.join(".gitignore"), "node_modules/\n").unwrap();

        let map_c = build_l0_map_fast(root_c, 1050, 200);
        assert_eq!(map_c.total_files, 32, "unexpected TS L0:\n{}", map_c.rendered);
        assert!(
            map_c.rendered.contains("src/util") && map_c.rendered.contains("srcfn"),
            "real src/util*.ts symbols must appear in L0:\n{}",
            map_c.rendered
        );
        assert!(
            !map_c.rendered.contains("build/pkg") && !map_c.rendered.contains("genfn"),
            "build/pkgNNN artifacts must be pruned from L0:\n{}",
            map_c.rendered
        );

        // Case D (L0 defense-in-depth): even a non-fingerprinted `build/` dir in a generic repo
        // without manifests must never crowd out `src/` symbols from L0.
        let tmp_d = tempfile::tempdir().unwrap();
        let root_d = tmp_d.path();
        fs::create_dir_all(root_d.join("src")).unwrap();
        for i in 1..=10 {
            fs::write(
                root_d.join(format!("src/mod{i}.ts")),
                format!("export function realMod{i}() {{ return {i}; }}\n"),
            )
            .unwrap();
        }
        for i in 0..40 {
            let sub = root_d.join(format!("build/custom{i:02}"));
            fs::create_dir_all(&sub).unwrap();
            fs::write(
                sub.join("index.ts"),
                format!("export function helper{i}() {{ return {i}; }}\n"),
            )
            .unwrap();
        }
        let map_d = build_l0_map_fast(root_d, 1050, 200);
        assert!(
            map_d.rendered.contains("src/mod") && map_d.rendered.contains("realMod"),
            "src/ symbols must outrank non-fingerprinted build/ in L0:\n{}",
            map_d.rendered
        );
    }
}
