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
        .get_or_init(|| {
            if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
                && !xdg.trim().is_empty()
            {
                let cand = PathBuf::from(xdg).join("git/ignore");
                if cand.is_file() {
                    return Some(cand);
                }
            }
            if let Ok(home) = std::env::var("HOME")
                && !home.trim().is_empty()
            {
                let h = PathBuf::from(home);
                for rel in [".config/git/ignore", ".gitignore_global"] {
                    let cand = h.join(rel);
                    if cand.is_file() {
                        return Some(cand);
                    }
                }
            }
            None
        })
        .as_deref()
}

pub fn configure_repo_walker(builder: &mut WalkBuilder, canon_root: &Path, search_root: &Path) {
    let is_subdir = search_root != canon_root;
    builder
        .hidden(false)
        .require_git(is_subdir && canon_root.join(".git").exists())
        .parents(is_subdir)
        .git_global(false)
        .git_ignore(true)
        .git_exclude(true)
        .ignore(true);
    if let Some(g) = cached_global_gitignore() {
        let _ = builder.add_ignore(g);
    }
}

pub fn walk_repo_files(
    canon_root: &Path,
    walk_dir: &Path,
    max_depth: Option<usize>,
    skip_build_dirs: bool,
) -> Vec<(usize, PathBuf)> {
    let mut builder = WalkBuilder::new(walk_dir);
    configure_repo_walker(&mut builder, canon_root, walk_dir);
    if let Some(d) = max_depth {
        builder.max_depth(Some(d));
    }
    builder.filter_entry(move |e| {
        let name = e.file_name().to_str();
        if skip_build_dirs {
            !matches!(
                name,
                Some(
                    ".git"
                        | "target"
                        | "node_modules"
                        | ".agents"
                        | ".claude"
                        | ".codex"
                        | ".dsh"
                        | ".olem-data"
                )
            )
        } else {
            name != Some(".git")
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
        .any(|seg| matches!(seg, ".codex" | ".claude" | ".dsh" | ".agents"))
    {
        return true;
    }
    matches!(
        trimmed,
        ".mcp.json" | "AGENTS.md" | "CLAUDE.md" | "GEMINI.md"
    )
}

pub fn is_aux_or_archive_rel(rel: &str) -> bool {
    rel.rsplit_once('/').is_some_and(|(dirs, _)| {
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
    if is_aux_or_archive_rel(rel) {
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
        if !is_mod_decl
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
    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let toolchain = detect_toolchain(&canon_root);
    let (scan_deadline, walk_deadline) = (
        started + Duration::from_millis(budget_ms),
        started + Duration::from_millis(budget_ms / 2),
    );

    let (mut files, mut redacted_paths, mut timed_out) = (Vec::new(), Vec::new(), false);
    collect_files_fast(
        &canon_root,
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
            let mut segs = rel.split('/');
            let Some((top, pkg)) = segs
                .next()
                .zip(segs.next())
                .filter(|(t, _)| matches!(*t, "crates" | "packages" | "apps" | "libs"))
            else {
                continue;
            };
            let pkg_key = format!("{top}/{pkg}");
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
    let cmp_scored = |a: &(i32, String, PathBuf, GrammarId),
                      b: &(i32, String, PathBuf, GrammarId)| {
        b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1))
    };
    let (base_header, partial_suffix) = (
        format!("[olem L0 map] toolchain={toolchain} files={total_files}"),
        format!(" ({budget_ms}ms-partial)"),
    );
    let has_primary = scored_files.iter().any(|(_, rel, _, g)| {
        !is_test_or_meta_rel(rel) && g.is_primary_code() && !is_aux_or_archive_rel(rel)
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
            && !(has_primary && is_aux_or_archive_rel(&rel))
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
    deadline: &Instant,
    out: &mut Vec<PathBuf>,
    redacted_out: &mut Vec<String>,
    timed_out: &mut bool,
) {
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
    let (saw_aux, mut visited) = (
        std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        0usize,
    );
    for aux_pass in [false, true] {
        if aux_pass && !saw_aux.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        let mut walker = WalkBuilder::new(root);
        configure_repo_walker(&mut walker, root, root);
        let (walk_root, saw_aux_c) = (root.to_path_buf(), std::sync::Arc::clone(&saw_aux));
        walker.max_depth(Some(5)).filter_entry(move |entry| {
            if skip_fast_dir(&entry.file_name().to_string_lossy()) {
                return false;
            }
            if !aux_pass && entry.file_type().is_some_and(|ft| ft.is_dir()) {
                let mut rel_dir = rel_slash_string(&walk_root, entry.path());
                rel_dir.push('/');
                if is_aux_or_archive_rel(&rel_dir) {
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
                if is_sensitive_path(&path) {
                    if !aux_pass {
                        redacted_out.push(rel);
                    }
                } else if aux_pass == is_aux_or_archive_rel(&rel) {
                    out.push(path);
                }
            }
        }
    }
}

fn skip_fast_dir(name: &str) -> bool {
    matches!(
        name,
        ".git"
            | "target"
            | "node_modules"
            | ".agents"
            | ".claude"
            | ".codex"
            | ".dsh"
            | ".olem-data"
            | "dist"
            | "build"
    )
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
    } else {
        "generic"
    }
    .into()
}

pub fn compute_worktree_l0_stamp(root: &Path, git_dir: &Path) -> Option<String> {
    let full_deadline = Instant::now() + Duration::from_millis(5);
    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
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
    let (mut full_hasher, mut file_budget) = (base.clone(), MAX_STAMP_ENTRIES);
    if stamp_walk_dir(
        &canon_root,
        &canon_root,
        0,
        &full_deadline,
        &mut file_budget,
        &mut full_hasher,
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
    );
    Some(format!("partial:{}", base.finalize().to_hex()))
}

fn stamp_walk_dirs_only(
    root: &Path,
    cur: &Path,
    depth: usize,
    dir_budget: &mut usize,
    entry_budget: &mut usize,
    hasher: &mut blake3::Hasher,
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
    for (sd, _) in bounded_stamp_entries(cur, None, entry_budget, *dir_budget, true).0 {
        if *dir_budget == 0 {
            break;
        }
        stamp_walk_dirs_only(root, &sd, depth + 1, dir_budget, entry_budget, hasher);
    }
}

fn bounded_stamp_entries(
    cur: &Path,
    deadline: Option<&Instant>,
    entry_budget: &mut usize,
    cap: usize,
    dirs_only: bool,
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
        if skip_fast_dir(&entry.file_name().to_string_lossy())
            || (dirs_only && !ft.is_dir())
            || !(ft.is_dir() || ft.is_file())
        {
            continue;
        }
        if entries.len() >= cap {
            complete = false;
        }
        retain_smallest(&mut entries, (entry.path(), ft.is_dir()), cap);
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

fn stamp_walk_dir(
    root: &Path,
    cur: &Path,
    depth: usize,
    deadline: &Instant,
    file_budget: &mut usize,
    hasher: &mut blake3::Hasher,
) -> bool {
    if depth > 5 {
        return true;
    }
    if Instant::now() >= *deadline {
        return false;
    }
    hash_meta_stamp(hasher, b"D:", cur);
    let cap = *file_budget;
    let (entries, complete) = bounded_stamp_entries(cur, Some(deadline), file_budget, cap, false);
    if !complete {
        return false;
    }
    for (path, is_dir) in entries {
        if Instant::now() >= *deadline {
            return false;
        }
        if is_dir {
            if !stamp_walk_dir(root, &path, depth + 1, deadline, file_budget, hasher) {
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
