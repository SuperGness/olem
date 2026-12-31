use anyhow::Context;
use ignore::WalkBuilder;
use olem_proto::GrammarId;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet, VecDeque};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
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
) -> Option<Arc<ignore::gitignore::Gitignore>> {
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
    gb.build().ok().map(Arc::new)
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
) -> Option<Arc<ignore::gitignore::Gitignore>> {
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
    gb.build().ok().map(Arc::new)
}

pub fn configure_repo_walker_bounded(
    builder: &mut WalkBuilder,
    canon_root: &Path,
    search_root: &Path,
) -> Option<Arc<ignore::gitignore::Gitignore>> {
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

pub(crate) fn repo_walker(
    root: &Path,
    start: &Path,
    config: Arc<olem_proto::WorkspaceIgnoreConfig>,
    skip_build_dirs: bool,
    keep_dir: impl Fn(&Path, &ignore::DirEntry, &str) -> bool + Sync + Send + 'static,
) -> WalkBuilder {
    let mut builder = WalkBuilder::new(start);
    let ancestors = configure_repo_walker_bounded(&mut builder, root, start);
    let patterns = build_extra_ignore_matcher(root, &config);
    let has_root_gi = olem_proto::root_has_gitignore_coverage(root);
    let root = root.to_path_buf();
    let start = start.to_path_buf();
    builder.filter_entry(move |entry| {
        if entry.depth() == 0 {
            return true;
        }
        let is_dir = entry.file_type().is_some_and(|ft| ft.is_dir());
        if [&ancestors, &patterns]
            .into_iter()
            .flatten()
            .any(|matcher| matcher.matched(entry.path(), is_dir).is_ignore())
        {
            return false;
        }
        let name = entry.file_name().to_string_lossy();
        let prune = if skip_build_dirs {
            olem_proto::should_prune_walk_entry(
                &root,
                entry.path(),
                &name,
                is_dir,
                &start,
                has_root_gi,
                Some(&config),
            )
        } else if is_dir {
            olem_proto::is_vcs_metadata_dir_name(&name)
                || olem_proto::is_olem_internal_dir_name(&name)
        } else {
            olem_proto::is_junk_file_name(&name) && !is_sensitive_path(entry.path())
        };
        !prune && (!is_dir || keep_dir(&root, entry, &name))
    });
    builder
}

/// A failed visit is distinct from a missing file when updating an index.
pub fn repo_files(
    root: &Path,
    start: &Path,
    max_depth: Option<usize>,
    skip_build_dirs: bool,
) -> impl Iterator<Item = Result<(usize, PathBuf), ignore::Error>> {
    let config = Arc::new(olem_proto::load_workspace_ignore_config(root));
    repo_walker(root, start, config, skip_build_dirs, |_, _, _| true)
        .max_depth(max_depth)
        .build()
        .filter_map(|entry| match entry {
            Ok(e) if e.file_type().is_some_and(|t| t.is_file()) => {
                Some(Ok((e.depth(), e.into_path())))
            }
            Ok(_) => None,
            Err(error) => Some(Err(error)),
        })
}

pub fn walk_repo_files(
    root: &Path,
    start: &Path,
    max_depth: Option<usize>,
    skip_build_dirs: bool,
) -> Vec<(usize, PathBuf)> {
    repo_files(root, start, max_depth, skip_build_dirs)
        .filter_map(|entry| match entry {
            Ok(file) => Some(file),
            Err(error) => {
                olem_proto::log_daemon_event("warn", "walk_file_skipped", &error.to_string());
                None
            }
        })
        .collect()
}

// 忽略规则可能排除搜索目录里的敏感文件。核对这些文件时一并统计直属条目和子目录。
pub(crate) fn inspect_walk_root(
    root: &Path,
    start: &Path,
    out: &mut Vec<String>,
) -> std::io::Result<(usize, usize)> {
    let (mut entries, mut dirs) = (0, 0);
    for entry in fs::read_dir(start)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        entries += 1;
        dirs += usize::from(kind.is_dir());
        if kind.is_file() && is_sensitive_path(&entry.path()) {
            out.push(rel_slash_string(root, &entry.path()));
        }
    }
    Ok((entries, dirs))
}

pub fn is_agent_host_config_rel(rel: &str) -> bool {
    let path = olem_proto::norm_rel_path_cow(rel);
    matches!(
        path.as_ref(),
        ".mcp.json" | "AGENTS.md" | "CLAUDE.md" | "GEMINI.md"
    ) || path.split('/').any(olem_proto::is_agent_host_dir_name)
}

pub(crate) fn lowercase(path: &str) -> std::borrow::Cow<'_, str> {
    if path.bytes().any(|b| b.is_ascii_uppercase()) {
        path.to_ascii_lowercase().into()
    } else {
        path.into()
    }
}

pub(crate) fn is_spec_file(path: &str) -> bool {
    [
        ".spec.ts",
        ".spec.tsx",
        ".spec.js",
        ".spec.jsx",
        ".spec.mjs",
        ".spec.cjs",
    ]
    .iter()
    .any(|suffix| path.ends_with(suffix))
}

pub(crate) fn has_test_marker(path: &str) -> bool {
    path.starts_with("tests/")
        || path.starts_with("test/")
        || path.contains("/test/")
        || path.contains("/tests/")
        || path.contains("/__tests__/")
        || is_spec_file(path)
        || [
            "_test.rs",
            "_tests.rs",
            ".test.ts",
            ".test.tsx",
            ".test.js",
            ".test.jsx",
            ".test.mjs",
            ".test.cjs",
        ]
        .iter()
        .any(|suffix| path.ends_with(suffix))
}

/// Test paths used to prioritize related files in search and failure diagnostics.
pub fn is_test_like_rel_path(path: &str) -> bool {
    if path.contains('\\') {
        return is_test_like_rel_path(&path.replace('\\', "/"));
    }
    has_test_marker(path) || path.rsplit('/').next().unwrap().starts_with("test_")
}

pub fn is_aux_or_archive_rel(rel: &str) -> bool {
    has_aux_directory(rel, false)
}

/// L0 also excludes build outputs outside source directories.
fn is_l0_aux_or_build_rel(rel: &str) -> bool {
    has_aux_directory(rel, true)
}

fn has_aux_directory(rel: &str, mut include_build: bool) -> bool {
    let Some((parent, _)) = rel.rsplit_once(['/', '\\']) else {
        return false;
    };
    for part in parent.split(['/', '\\']) {
        match lowercase(part).as_ref() {
            "legacy" | "fixtures" | "fixture" | "testdata" | "snapshots" | "vendor"
            | "third_party" | "archive" | "archives" | "examples" | "benches" => return true,
            "src" => include_build = false,
            "build" | "_build" | "dist" | "out" | "obj" | "coverage" if include_build => {
                return true;
            }
            _ => {}
        }
    }
    false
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

fn first_two_components(rel: &str) -> &str {
    rel.match_indices('/')
        .nth(1)
        .map_or(rel, |(end, _)| &rel[..end])
}

fn other_dir_token(dir: &str, paths: &mut [&str], landmark: bool, outlined: bool) -> String {
    let count = paths.len();
    if count == 1 {
        return paths[0].into();
    }
    paths.sort_unstable();
    if landmark {
        return if count <= 6 {
            paths.join(", ")
        } else {
            format!("{}, {dir}/ (+{} more)", paths[..3].join(", "), count - 3)
        };
    }
    if is_aux_or_archive_rel(dir) {
        if count < 4 {
            return paths.join(", ");
        }
    } else if count <= 6 {
        for path in paths.iter_mut() {
            *path = &path[dir.len() + 1..];
        }
        return format!("{dir}/{{{}}}", paths.join(","));
    }
    if outlined {
        format!("{dir}/ (+{count} more)")
    } else {
        format!("{dir}/ ({count} files)")
    }
}

fn format_l0_other_line_bounded(
    tail_files: &[String],
    outlined_dirs: &HashSet<String>,
    budget: usize,
    deadline: Option<&Instant>,
    timed_out: &mut bool,
) -> Option<String> {
    const PREFIX: &str = "  other: ";
    let mut expired = || {
        let late = deadline.is_some_and(|d| Instant::now() >= *d);
        *timed_out |= late;
        late
    };
    let mut groups: BTreeMap<(bool, &str), Vec<&str>> = BTreeMap::new();
    let mut root_files = Vec::new();
    let mut noise = 0;
    for rel in tail_files {
        if expired() {
            return None;
        }
        if is_meta_or_asset_rel(rel) {
            noise += 1;
            continue;
        }
        let Some((mut dir, _)) = rel.rsplit_once('/') else {
            root_files.push(rel.as_str());
            continue;
        };
        let landmark = is_l0_landmark(rel);
        if !landmark && is_aux_or_archive_rel(rel) {
            dir = first_two_components(dir);
        }
        groups.entry((landmark, dir)).or_default().push(rel);
    }

    let mut tokens = Vec::with_capacity(groups.len() + root_files.len() + 1);
    let mut choices = Vec::new();
    for ((landmark, dir), mut files) in groups {
        if expired() {
            return None;
        }
        let text = other_dir_token(dir, &mut files, landmark, outlined_dirs.contains(dir));
        if files.len() > 1 {
            let short = format!("{dir}/ ({} files)", files.len());
            if short.len() < text.len() {
                let test = dir
                    .split('/')
                    .any(|part| matches!(part, "tests" | "test" | "__tests__" | "spec"));
                // On ties the last group in output order is shortened first.
                choices.push(((test, text.len(), tokens.len()), short));
            }
        }
        tokens.push(text);
    }
    root_files.sort_unstable();
    tokens.extend(root_files.into_iter().map(str::to_owned));
    if noise > 0 {
        tokens.push(format!("+{noise} meta/asset files"));
    }
    if tokens.is_empty() {
        return None;
    }

    let mut len = PREFIX.len() + tokens.iter().map(|token| token.len() + 2).sum::<usize>() - 2;
    if len > budget {
        choices.sort_unstable_by_key(|(key, _)| *key);
        while len > budget {
            let Some(((_, old_len, i), short)) = choices.pop() else {
                break;
            };
            if expired() {
                return None;
            }
            len -= old_len - short.len();
            tokens[i] = short;
        }
    }
    if len > budget {
        let total = tokens.len();
        loop {
            if expired() {
                return None;
            }
            len -= tokens.pop()?.len() + 2;
            let omitted = total - tokens.len();
            let suffix_len = "+ more dirs".len() + 1 + omitted.ilog10() as usize;
            if len + 2 + suffix_len <= budget {
                tokens.push(format!("+{omitted} more dirs"));
                break;
            }
        }
    }
    Some(format!("{PREFIX}{}", tokens.join(", ")))
}

fn is_test_or_meta_rel(rel: &str) -> bool {
    has_test_marker(rel)
        || rel.starts_with('.')
        || rel.starts_with("test/")
        || rel.contains("/test/")
        || [".md", ".toml", ".json", ".lock"]
            .iter()
            .any(|s| rel.ends_with(s))
}

fn path_role_score(rel: &str, auxiliary: bool) -> i32 {
    let f = rel.rsplit('/').next().unwrap_or(rel);
    let mut score = if is_module_entry_filename(f) || matches!(f, "app.py" | "main.go") {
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
    score += 5 - rel.matches('/').take(5).count() as i32;
    if auxiliary {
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

fn visit_import_identifiers(text: &str, mut visit: impl FnMut(&str)) {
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
                visit(tok);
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
pub(crate) fn rel_slash_string(root: &Path, path: &Path) -> String {
    olem_proto::git::slash_path(path.strip_prefix(root).unwrap_or(path))
}

struct MapFile {
    rel: String,
    path: PathBuf,
    score: i32,
    source: bool,
    auxiliary: bool,
}

fn score_imports(files: &mut [MapFile], deadline: Instant) {
    let mut stems: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, file) in files.iter().enumerate() {
        if file.source
            && let Some(stem) = module_stem_for_rel(&file.rel)
        {
            stems.entry(stem).or_default().push(i);
        }
    }
    let mut refs = HashSet::new();
    for i in 0..files.len() {
        if Instant::now() >= deadline {
            break;
        }
        if files[i].source
            && let Some(text) = read_fast_source(&files[i].path, Some(&deadline))
        {
            refs.clear();
            visit_import_identifiers(&text, |name| {
                // Borrow stable keys from the module table. Only local modules
                // can affect ranking, at most once per importing source file.
                if let Some((module, targets)) = stems.get_key_value(name)
                    && refs.insert(module)
                {
                    for &other in targets {
                        if i != other {
                            files[other].score += 15;
                        }
                    }
                }
            });
        }
    }
}

fn package_representatives(
    files: &mut [MapFile],
    topology: Option<&olem_proto::ContainerTopology>,
) -> usize {
    use std::cmp::Reverse;
    let mut best = HashMap::new();
    for (i, file) in files.iter().enumerate() {
        if file.score < 0 {
            continue;
        }
        let rel = file.rel.as_str();
        let package = if let Some((sub, _)) = topology.and_then(|t| t.subrepo_for_rel_path(rel)) {
            sub.rel_prefix.as_str()
        } else {
            if !matches!(
                rel.split_once('/'),
                Some(("crates" | "packages" | "apps" | "libs", _))
            ) {
                continue;
            }
            first_two_components(rel)
        };
        let Ok(meta) = fs::metadata(&file.path) else {
            continue;
        };
        let size = meta.len();
        if size == 0
            || size > MAX_L0_FAST_FILE_BYTES
            || (size <= 2_200 && is_module_entry_filename(rel.rsplit('/').next().unwrap()))
        {
            continue;
        }
        let candidate = (file.score, size, Reverse(rel), i);
        let winner = best.entry(package).or_insert(candidate);
        *winner = (*winner).max(candidate);
    }
    let selected: Vec<_> = best.into_values().map(|(_, _, _, i)| i).collect();
    for &i in &selected {
        files[i].score = files[i].score.max(45) + 1_000;
    }
    selected.len()
}

fn topology_line(
    prefix: &str,
    limit: usize,
    items: impl ExactSizeIterator<Item = String>,
) -> String {
    let mut line = prefix.to_owned();
    let total = items.len();
    for (i, item) in items.enumerate() {
        if i > 0 {
            line.push_str(", ");
            if line.len() + item.len() > limit {
                line.push_str(&format!("+{} more", total - i));
                break;
            }
        }
        line.push_str(&item);
    }
    line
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
    let toolchain = olem_proto::detect_manifest_toolchain(&canon_root)
        .unwrap_or(if topology.is_some() {
            "multi-repo"
        } else {
            "generic"
        })
        .to_owned();
    let unmanaged_set: HashSet<String> = topology
        .as_ref()
        .map(|t| t.unmanaged_top_dirs.iter().cloned().collect())
        .unwrap_or_default();
    let (scan_deadline, walk_deadline) = (
        started + Duration::from_millis(budget_ms),
        started + Duration::from_millis(budget_ms / 2),
    );

    let mut walked = Vec::new();
    let mut redacted_paths = Vec::new();
    let mut partial = false;
    let mut timed_out = collect_files_fast(
        &canon_root,
        &unmanaged_set,
        &walk_deadline,
        &mut walked,
        &mut redacted_paths,
        &mut partial,
    );
    redacted_paths.sort();
    redacted_paths.dedup();
    let (walk_timed_out, total_files) = (timed_out, walked.len());

    let mut files: Vec<_> = walked
        .into_iter()
        .map(|(path, rel, auxiliary)| {
            let source =
                !is_test_or_meta_rel(&rel) && GrammarId::from_path(&path).is_primary_code();
            let score = if source {
                path_role_score(&rel, auxiliary)
            } else {
                -10
            };
            MapFile {
                rel,
                path,
                score,
                source,
                auxiliary,
            }
        })
        .collect();

    if budget_ms >= 50 && total_files <= 400 {
        score_imports(&mut files, walk_deadline);
    }
    let pkg_rep_count = if total_files > 20 {
        package_representatives(&mut files, topology.as_deref())
    } else {
        0
    };
    if !unmanaged_set.is_empty() {
        for file in &mut files {
            if unmanaged_set.contains(file.rel.split('/').next().unwrap()) {
                file.score = file.score.min(-20);
            }
        }
    }
    files.sort_unstable_by(|a, b| b.score.cmp(&a.score).then_with(|| a.rel.cmp(&b.rel)));
    let (base_header, partial_suffix) = (
        format!("[olem L0 map] toolchain={toolchain} files={total_files}"),
        format!(" ({budget_ms}ms-partial)"),
    );
    let has_primary = files.iter().any(|file| file.source && !file.auxiliary);

    let (mut body_lines, mut tail_files, mut outlined_dirs, mut nested_leaf_counts) =
        (Vec::new(), Vec::new(), HashSet::new(), HashMap::new());
    let sym_cap = if total_files <= 20 {
        6
    } else if pkg_rep_count >= 6 {
        1
    } else {
        2
    };
    let other_reserve = (max_bytes / 6).min(240);
    let (mut scanned, mut attempts, mut nested_skips) = (0, 0, 0);
    let mut scan_timed_out = false;
    let mut est_bytes = base_header.len()
        + 1
        + if walk_timed_out {
            partial_suffix.len()
        } else {
            0
        };
    if let Some(topo) = topology {
        let mut add = |line: String| {
            if est_bytes + line.len() + 1 < max_bytes {
                est_bytes += line.len() + 1;
                body_lines.push(line);
            }
        };
        add(topology_line(
            "  subrepos: ",
            160,
            topo.subrepos.iter().map(|sub| {
                if sub.toolchain == "generic" {
                    format!("{}/ ({})", sub.rel_prefix, sub.vcs.as_str())
                } else {
                    format!(
                        "{}/ ({},{})",
                        sub.rel_prefix,
                        sub.vcs.as_str(),
                        sub.toolchain
                    )
                }
            }),
        ));
        if !topo.unmanaged_top_dirs.is_empty() {
            add(topology_line(
                "  unmanaged (deprioritized): ",
                120,
                topo.unmanaged_top_dirs.iter().map(|dir| format!("{dir}/")),
            ));
        }
    }

    for file in files {
        let MapFile {
            rel,
            path,
            source,
            auxiliary,
            ..
        } = file;
        if scanned < MAX_L0_FAST_OUTLINES
            && est_bytes + other_reserve < max_bytes
            && !scan_timed_out
            && source
            && !(has_primary && auxiliary)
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

    if timed_out && !walk_timed_out {
        est_bytes += partial_suffix.len();
    }
    let other_budget = max_bytes.saturating_sub(est_bytes);
    if let Some(other_line) = format_l0_other_line_bounded(
        &tail_files,
        &outlined_dirs,
        other_budget,
        (tail_files.len() > MIN_COLD_L0_FILES).then_some(&scan_deadline),
        &mut timed_out,
    ) {
        body_lines.push(other_line);
    }
    let mut header = format!(
        "{base_header}{}\n",
        if timed_out {
            partial_suffix.as_str()
        } else {
            ""
        }
    );
    let mut truncated = timed_out || partial;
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
    out: &mut Vec<(PathBuf, String, bool)>,
    redacted_out: &mut Vec<String>,
    partial: &mut bool,
) -> bool {
    const MAX_UNMANAGED_L0_FILES_PER_DIR: usize = 64;
    let mut incomplete = |error: &dyn std::fmt::Display| {
        if !*partial {
            olem_proto::log_daemon_event(
                "warn",
                "map_walk_incomplete",
                &format!("root={} error={error}", root.display()),
            );
            *partial = true;
        }
    };
    if let Err(error) = inspect_walk_root(root, root, redacted_out) {
        incomplete(&error);
    }
    let config = Arc::new(olem_proto::load_workspace_ignore_config(root));
    let saw_aux = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut visited = 0usize;
    let mut unmanaged_counts: HashMap<String, usize> = HashMap::new();
    for aux_pass in [false, true] {
        if aux_pass && !saw_aux.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        let skipped = Arc::clone(&saw_aux);
        let unmanaged = unmanaged_top_dirs.clone();
        let mut walker = repo_walker(
            root,
            root,
            Arc::clone(&config),
            true,
            move |root, entry, name| {
                if aux_pass {
                    return true;
                }
                let mut rel = rel_slash_string(root, entry.path());
                rel.push('/');
                let defer = (entry.depth() == 1 && unmanaged.contains(name))
                    || is_l0_aux_or_build_rel(&rel);
                if defer {
                    skipped.store(true, std::sync::atomic::Ordering::Relaxed);
                }
                !defer
            },
        );
        walker.max_depth(Some(5));
        for entry in walker.build() {
            if out.len() >= MAX_L0_FAST_FILES
                || ((out.len() >= MIN_COLD_L0_FILES || visited >= MIN_COLD_L0_ENTRIES)
                    && Instant::now() >= *deadline)
            {
                return true;
            }
            visited += 1;
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    incomplete(&error);
                    continue;
                }
            };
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
                // The first pass has already pruned every deferred directory.
                let auxiliary = aux_pass && is_l0_aux_or_build_rel(&rel);
                if aux_pass && !auxiliary && in_unmanaged.is_none() {
                    continue;
                }
                if is_sensitive_path(&path) {
                    redacted_out.push(rel);
                } else {
                    out.push((path, rel, auxiliary));
                }
            }
        }
    }
    false
}

fn read_fast_source(path: &Path, deadline: Option<&Instant>) -> Option<String> {
    let expired = || deadline.is_some_and(|d| Instant::now() >= *d);
    let (file, meta) = olem_proto::encoding::open_regular_file(path).ok()?;
    if meta.len() > MAX_L0_FAST_FILE_BYTES || expired() {
        return None;
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize + 1);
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

pub fn compute_worktree_l0_stamp(root: &Path, git_dir: &Path) -> Option<String> {
    match worktree_stamp(root, git_dir) {
        Ok(stamp) => Some(stamp),
        Err(error) => {
            olem_proto::log_daemon_event(
                "warn",
                "map_stamp_incomplete",
                &format!("root={} error={error:#}", root.display()),
            );
            None
        }
    }
}

fn worktree_stamp(root: &Path, git_dir: &Path) -> anyhow::Result<String> {
    let full_deadline = Instant::now() + Duration::from_millis(5);
    let canon_root = olem_proto::normalize_canon_path(root);
    let mut base = blake3::Hasher::new();
    hash_meta_stamp(&mut base, b"ROOT:", &canon_root)?;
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
    hash_meta_stamp(&mut base, b"INDEX:", &git_dir.join("index"))?;
    hash_meta_stamp(&mut base, b"GITIGNORE:", &canon_root.join(".gitignore"))?;
    hash_meta_stamp(&mut base, b"IGNORE:", &canon_root.join(".ignore"))?;
    let extra_ignore = olem_proto::load_workspace_ignore_config(&canon_root);
    for cfg_path in &extra_ignore.watched_config_paths {
        hash_meta_stamp(&mut base, b"CFG:", cfg_path)?;
    }
    if let Some(g) = olem_proto::resolve_global_gitignore() {
        hash_meta_stamp(&mut base, b"GLOBAL_IGNORE:", &g)?;
    }
    // A breadth-first walk visits the shallow directories needed by both stamps first.
    // Once the file budget expires, finish just that prefix without reopening directories.
    let has_root_gi = olem_proto::root_has_gitignore_coverage(&canon_root);
    let mut pending = VecDeque::from([(canon_root.clone(), 0)]);
    let mut contents = blake3::Hasher::new();
    let mut complete = true;
    let mut dirs_left = 256;
    let mut entries_left = MAX_STAMP_ENTRIES;
    while let Some((dir, depth)) = pending.pop_front() {
        let shallow = depth <= 3 && dirs_left > 0;
        complete = complete && Instant::now() < full_deadline;
        if !complete && !shallow {
            break;
        }
        if depth > 0
            && olem_proto::should_prune_walk_dir_with_config(
                &canon_root,
                &dir,
                &dir.file_name().unwrap().to_string_lossy(),
                &canon_root,
                has_root_gi,
                Some(&extra_ignore),
            )
        {
            continue;
        }
        let hash = if shallow {
            dirs_left -= 1;
            &mut base
        } else {
            &mut contents
        };
        hash.update(b"D:");
        hash.update(
            dir.strip_prefix(&canon_root)?
                .as_os_str()
                .as_encoded_bytes(),
        );
        hash_meta_stamp(hash, b":", &dir)?;
        if entries_left == 0 {
            continue;
        }

        let mut children = Vec::new();
        let mut files = Vec::new();
        let entries =
            fs::read_dir(&dir).with_context(|| format!("read directory {}", dir.display()))?;
        for entry in entries.take(entries_left) {
            entries_left -= 1;
            let entry = entry.with_context(|| format!("list entries in {}", dir.display()))?;
            let ty = entry
                .file_type()
                .with_context(|| format!("inspect {}", entry.path().display()))?;
            if ty.is_dir() && depth < 5 {
                children.push(entry.path());
            } else if complete
                && ty.is_file()
                && !olem_proto::is_junk_file_name(&entry.file_name().to_string_lossy())
            {
                files.push(entry.path());
            }
        }
        children.sort_unstable();
        pending.extend(children.into_iter().map(|path| (path, depth + 1)));
        complete = complete && entries_left > 0 && Instant::now() < full_deadline;
        if complete {
            files.sort_unstable();
            for path in files {
                if Instant::now() >= full_deadline {
                    complete = false;
                    break;
                }
                if !is_sensitive_path(&path) {
                    contents.update(b"F:");
                    contents.update(
                        path.strip_prefix(&canon_root)?
                            .as_os_str()
                            .as_encoded_bytes(),
                    );
                    hash_meta_stamp(&mut contents, b":", &path)?;
                }
            }
        }
    }
    if complete {
        base.update(contents.finalize().as_bytes());
        Ok(base.finalize().to_hex().to_string())
    } else {
        Ok(format!("partial:{}", base.finalize().to_hex()))
    }
}

fn hash_meta_stamp(hasher: &mut blake3::Hasher, tag: &[u8], path: &Path) -> anyhow::Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        result => result.with_context(|| format!("inspect {}", path.display()))?,
    };
    hasher.update(tag);
    hasher.update(&meta.len().to_le_bytes());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        hasher.update(&meta.mtime().to_le_bytes());
        hasher.update(&meta.mtime_nsec().to_le_bytes());
        // Restoring mtime after an in-place write still advances ctime.
        hasher.update(&meta.ino().to_le_bytes());
        hasher.update(&meta.ctime().to_le_bytes());
        hasher.update(&meta.ctime_nsec().to_le_bytes());
    }
    #[cfg(not(unix))]
    if let Ok(m) = meta.modified()
        && let Ok(d) = m.duration_since(std::time::UNIX_EPOCH)
    {
        hasher.update(&d.as_nanos().to_le_bytes());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_project::write_file;

    #[test]
    fn import_scores_count_each_local_module_once_per_source() {
        let dir = tempfile::tempdir().unwrap();
        let mut files: Vec<_> = [
            (
                "api.rs",
                "use crate::api;\nuse shared::Thing;\nuse shared::Other;\n",
            ),
            ("a/shared.rs", "use crate::shared;\n"),
            ("b/shared.rs", "// no imports\n"),
            ("external.rs", "use elsewhere::Thing;\n"),
        ]
        .into_iter()
        .map(|(rel, body)| {
            let path = dir.path().join(rel);
            write_file(path.clone(), body);
            MapFile {
                rel: rel.to_owned(),
                path,
                score: 0,
                source: true,
                auxiliary: false,
            }
        })
        .collect();
        score_imports(&mut files, Instant::now() + Duration::from_secs(5));
        assert_eq!(
            files.iter().map(|f| f.score).collect::<Vec<_>>(),
            [0, 15, 30, 0]
        );
    }

    #[cfg(unix)]
    #[test]
    fn l0_stamp_rechecks_same_size_edits_with_a_restored_mtime() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let file = root.join("lib.rs");
        let stamp = || compute_worktree_l0_stamp(root, &root.join(".git")).unwrap();
        fs::write(&file, "fn old() {}\n").unwrap();
        let mtime = fs::metadata(&file).unwrap().modified().unwrap();
        let before = stamp();
        std::thread::sleep(Duration::from_millis(10));
        fs::write(&file, "fn new() {}\n").unwrap();
        fs::File::options()
            .write(true)
            .open(&file)
            .unwrap()
            .set_modified(mtime)
            .unwrap();
        assert_ne!(stamp(), before, "the map still advertises old()");
    }

    #[cfg(unix)]
    #[test]
    fn l0_stamp_cannot_certify_an_unreadable_subtree() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let src = root.join("src");
        write_file(src.join("lib.rs"), "pub fn task() {}\n");
        let permissions = fs::metadata(&src).unwrap().permissions();
        fs::set_permissions(&src, fs::Permissions::from_mode(0o000)).unwrap();
        let denied = fs::read_dir(&src).is_err();
        let stamp = compute_worktree_l0_stamp(root, &root.join(".git"));
        fs::set_permissions(src, permissions).unwrap();
        if denied {
            assert!(stamp.is_none(), "read failure got a valid stamp {stamp:?}");
        }
    }

    #[test]
    fn l0_recognizes_the_same_manifests_at_the_root_and_in_subprojects() {
        for (manifest, expected) in [
            ("setup.py", "python"),
            ("phpunit.xml", "php"),
            ("build.gradle.kts", "gradle"),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            write_file(root.join(manifest), "");
            let map = build_l0_map_fast(root, 1024, 200);
            assert_eq!(map.toolchain, expected, "{manifest}");
        }
    }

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
        write_file(
            root.join("legacy_svn/.svn/pristine/ab/deadbeef.svn-base"),
            "pub fn svn_pristine_ghost() {}\n",
        );
        write_file(
            root.join("legacy_svn/core.py"),
            "def legacy_sync():\n    return True\n",
        );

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
            map.rendered
                .contains("unmanaged (deprioritized): db-dumps/"),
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
        fs::write(
            root.join(".svn/pristine/app.rs.svn-base"),
            "pub fn svn_ghost() {}\n",
        )
        .unwrap();

        fs::create_dir_all(root.join(".venv/lib")).unwrap();
        for i in 0..5000 {
            fs::write(
                root.join(format!(".venv/lib/mod_{i:04}.py")),
                "def venv_junk(): pass\n",
            )
            .unwrap();
        }

        write_file(root.join(".idea/workspace.xml"), "<project/>");
        write_file(root.join(".hg/store/app.rs.i"), "junk");
        write_file(root.join(".terraform/providers/x.json"), "{}");
        write_file(root.join(".pytest_cache/README.md"), "cache");
        write_file(
            root.join("my_custom_cache/CACHEDIR.TAG"),
            "Signature: 8a477f597d28d172789f06886806bc55\n",
        );
        write_file(
            root.join("my_custom_cache/cached.rs"),
            "pub fn cached_fn() {}\n",
        );
        write_file(
            root.join(".olem/config.toml"),
            "[ignore]\nextra_dirs = [\"generated_junk\"]\nextra_patterns = [\"*.gen.rs\"]\n",
        );
        write_file(root.join("generated_junk/g.rs"), "pub fn gen_fn() {}\n");
        write_file(root.join("src/skip.gen.rs"), "pub fn skip_gen() {}\n");
        write_file(root.join(".DS_Store"), "junk");
        write_file(root.join("src/lib.rs~"), "pub fn backup_fn() {}\n");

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
        write_file(root_a.join("Cargo.toml"), "[package]\nname=\"bd\"\n");
        write_file(root_a.join(".gitignore"), "node_modules/\n");
        write_file(root_a.join("src/lib.rs"), "pub fn real_fn() {}\n");
        write_file(root_a.join("build/debug/gen.rs"), "pub fn junk_fn() {}\n");
        write_file(root_a.join("dist/app.js"), "console.log('junk');\n");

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
        write_file(root_b.join("package.json"), "{\"name\":\"vite-app\"}\n");
        write_file(root_b.join("vite.config.ts"), "export default {};\n");
        write_file(root_b.join(".gitignore"), "node_modules/\n");
        write_file(
            root_b.join("src/index.js"),
            "export function appMain() { return 1; }\n",
        );
        write_file(root_b.join("dist/index.html"), "<html/>\n");
        write_file(
            root_b.join("dist/assets/app.js"),
            "export function distJunk() {}\n",
        );
        write_file(root_b.join("build/index.html"), "<html/>\n");
        write_file(
            root_b.join("build/static.js"),
            "export function buildJunk() {}\n",
        );
        write_file(root_b.join("out/x.js"), "export function outJunk() {}\n");
        write_file(root_b.join("obj/Debug/x.cs"), "class ObjJunk {}\n");
        write_file(root_b.join("bin/Debug/x.dll"), "bin\n");
        write_file(root_b.join("coverage/index.html"), "<html/>\n");

        let map_b = build_l0_map_fast(root_b, 1050, 200);
        assert_eq!(
            map_b.total_files, 4,
            "unexpected Vite L0:\n{}",
            map_b.rendered
        );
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
        write_file(root_cmake.join("CMakeLists.txt"), "project(demo)\n");
        write_file(root_cmake.join(".gitignore"), "*.log\n");
        write_file(
            root_cmake.join("src/main.c"),
            "int main(void) { return 0; }\n",
        );
        write_file(
            root_cmake.join("build/CMakeCache.txt"),
            "CMAKE_BUILD_TYPE:STRING=Debug\n",
        );
        write_file(
            root_cmake.join("build/gen.c"),
            "int gen_junk(void) { return 1; }\n",
        );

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
        fs::write(
            root_c.join("package.json"),
            "{\"name\":\"sqz\",\"version\":\"1.0.0\"}\n",
        )
        .unwrap();
        fs::write(root_c.join(".gitignore"), "node_modules/\n").unwrap();

        let map_c = build_l0_map_fast(root_c, 1050, 200);
        assert_eq!(
            map_c.total_files, 32,
            "unexpected TS L0:\n{}",
            map_c.rendered
        );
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
