use ignore::WalkBuilder;
use olem_proto::{DecodedFile, GrammarId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use crate::outline::extract_outline;
use crate::search::is_sensitive_path;

pub const DEFAULT_L0_MAX_BYTES: usize = 1050;
pub const DEFAULT_L0_BUDGET_MS: u64 = 200;
const MAX_L0_RANKED_OUTLINES: usize = 40;
const MAX_L0_FAST_OUTLINES: usize = 30;
// Floors that hold even past the deadline, so a slow cold start never yields an empty map.
const MIN_COLD_L0_FILES: usize = 512;
const MIN_COLD_L0_ENTRIES: usize = 2048;
const MIN_COLD_L0_OUTLINES: usize = 8;
const MAX_COLD_L0_OUTLINE_ATTEMPTS: usize = MIN_COLD_L0_OUTLINES * 3;
const MAX_L0_FAST_FILE_BYTES: u64 = 128 * 1024;
const MAX_L0_FAST_FILES: usize = 5000;
const MAX_STAMP_ENTRIES: usize = 2500;

/// Resolves the user's global gitignore path once via filesystem stat (zero `git config`
/// subprocess spawns!) so `WalkBuilder` never pays a 5-6 ms child-process penalty per walk.
pub fn cached_global_gitignore() -> Option<&'static Path> {
    static GLOBAL_IGNORE: OnceLock<Option<PathBuf>> = OnceLock::new();
    GLOBAL_IGNORE
        .get_or_init(|| {
            if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
                && !xdg.trim().is_empty()
            {
                let cand = PathBuf::from(xdg).join("git").join("ignore");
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

/// Configures a `WalkBuilder` scoped strictly to `canon_root` without spawning `git config`
/// (`git_global(false)`), while preserving repo `.gitignore`, `.ignore`, `.git/info/exclude`,
/// and global gitignore parity — including subdirectory searches anchored at `canon_root`.
pub fn configure_repo_walker(builder: &mut WalkBuilder, canon_root: &Path, search_root: &Path) {
    let is_subdir = search_root != canon_root;
    let has_git_boundary = canon_root.join(".git").exists();
    builder
        .hidden(false)
        .require_git(is_subdir && has_git_boundary)
        .parents(is_subdir)
        .git_global(false)
        .git_ignore(true)
        .git_exclude(true)
        .ignore(true);

    if let Some(global_ign) = cached_global_gitignore() {
        let _ = builder.add_ignore(global_ign);
    }
}

/// Returns true if `rel` lives under an archive, fixture, vendor, example, or benchmark directory.
/// Only inspects directory segments (never the final filename, so e.g. `src/legacy.rs` stays primary).
pub fn is_aux_or_archive_rel(rel: &str) -> bool {
    let Some((dirs, _)) = rel.rsplit_once('/') else {
        return false;
    };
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
}

fn is_module_entry_filename(file_name: &str) -> bool {
    matches!(
        file_name,
        "mod.rs" | "lib.rs" | "main.rs" | "index.ts" | "index.tsx" | "index.js" | "__init__.py"
    )
}

fn should_cap_nested_leaf(rel: &str, nested_leaf_counts: &mut HashMap<String, usize>) -> bool {
    let slash_count = rel.matches('/').count();
    if slash_count < 2 {
        return false;
    }
    let Some((par, file_name)) = rel.rsplit_once('/') else {
        return false;
    };
    // Never cap workspace crate roots such as `crates/core/src/*.rs`.
    if slash_count == 2 && par.ends_with("/src") {
        return false;
    }
    if is_module_entry_filename(file_name) {
        return false;
    }
    let cnt = nested_leaf_counts.entry(par.to_string()).or_insert(0);
    if *cnt >= 2 {
        true
    } else {
        *cnt += 1;
        false
    }
}

fn is_l0_landmark(rel: &str) -> bool {
    if is_aux_or_archive_rel(rel) {
        return false;
    }
    !rel.contains('/')
        || rel.starts_with("db/")
        || rel.starts_with("sql/")
        || rel.starts_with("migrations/")
        || rel.starts_with("schema/")
        || rel.starts_with("prisma/")
        || rel.starts_with("tests/")
        || rel.starts_with("test/")
        || rel.ends_with(".sql")
        || rel.ends_with(".prisma")
        || rel.ends_with(".proto")
        || rel.ends_with(".graphql")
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
    let last = name.rsplit("::").next().unwrap_or(name);
    GENERIC_SYMBOL_NAMES.contains(&last)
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
    if rel.contains('/') && MANIFESTS.contains(&name) {
        return true;
    }
    if LOCKFILES.contains(&name) || NAME_PREFIXES.iter().any(|p| name.starts_with(p)) {
        return true;
    }
    name.rsplit_once('.')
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
            .any(|seg| matches!(seg, "tests" | "test" | "__tests__" | "spec"))
    }
}

fn brace_or_count_token(dir: &str, list: &[&str], outlined: bool) -> (String, bool) {
    if list.len() == 1 {
        return (list[0].to_string(), false);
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
    if outlined {
        (format!("{dir}/ (+{} more)", list.len()), false)
    } else {
        (format!("{dir}/ ({} files)", list.len()), false)
    }
}

fn format_l0_other_line(
    tail_files: &[String],
    outlined_dirs: &HashSet<String>,
    budget: usize,
) -> Option<String> {
    format_l0_other_line_bounded(tail_files, outlined_dirs, budget, None, None)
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
    if deadline.is_some_and(|d| Instant::now() >= *d) {
        if let Some(flag) = timed_out_out {
            *flag = true;
        }
        return None;
    }
    const PREFIX: &str = "  other: ";
    let mut landmark_dirs: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut rest_dirs: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    let mut noise = 0usize;

    for rel in tail_files {
        if deadline.is_some_and(|d| Instant::now() >= *d) {
            if let Some(flag) = timed_out_out {
                *flag = true;
            }
            return None;
        }
        if is_meta_or_asset_rel(rel) {
            noise += 1;
        } else if is_l0_landmark(rel) {
            let par = rel.rsplit_once('/').map_or("", |(d, _)| d);
            landmark_dirs.entry(par).or_default().push(rel.as_str());
        } else {
            let bucket = if !rel.contains('/') {
                String::new()
            } else if is_aux_or_archive_rel(rel) && rel.matches('/').count() >= 3 {
                let mut segs = rel.split('/');
                let s0 = segs.next().unwrap_or("");
                let s1 = segs.next().unwrap_or("");
                format!("{s0}/{s1}")
            } else {
                rel.rsplit_once('/').map_or("", |(d, _)| d).to_string()
            };
            rest_dirs.entry(bucket).or_default().push(rel.as_str());
        }
    }

    let mut root_files: Vec<&str> = Vec::new();
    if let Some(list) = rest_dirs.remove("") {
        root_files.extend(list);
    }
    if let Some(list) = landmark_dirs.remove("") {
        root_files.extend(list);
    }

    let mut groups: Vec<OtherGroup> = Vec::new();
    for (dir, mut list) in rest_dirs {
        list.sort_unstable();
        let (rendered, collapsible) =
            brace_or_count_token(&dir, &list, outlined_dirs.contains(&dir));
        groups.push(OtherGroup {
            files: list.iter().map(|p| p.to_string()).collect(),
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
            let mut parts: Vec<String> = list.iter().take(3).map(|p| p.to_string()).collect();
            parts.push(format!("{dir}/ (+{} more)", list.len() - 3));
            parts.join(", ")
        };
        groups.push(OtherGroup {
            collapsible: list.len() > 1,
            files: list.iter().map(|p| p.to_string()).collect(),
            dir: dir.to_string(),
            rendered,
        });
    }

    root_files.sort_unstable();
    let mut tail_tokens: Vec<String> = root_files.into_iter().map(str::to_string).collect();
    if noise > 0 {
        tail_tokens.push(format!("+{noise} meta/asset files"));
    }

    let assemble =
        |groups: &[OtherGroup], tail: &[String], extra: Option<String>| -> Option<String> {
            let mut tokens: Vec<&str> = groups.iter().map(|g| g.rendered.as_str()).collect();
            tokens.extend(tail.iter().map(String::as_str));
            if let Some(e) = &extra {
                tokens.push(e.as_str());
            }
            (!tokens.is_empty()).then(|| format!("{PREFIX}{}", tokens.join(", ")))
        };

    let fits = |line: &Option<String>| line.as_ref().is_none_or(|l| l.len() <= budget);
    let mut line = assemble(&groups, &tail_tokens, None);
    while !fits(&line) {
        if deadline.is_some_and(|d| Instant::now() >= *d) {
            if let Some(flag) = timed_out_out {
                *flag = true;
            }
            return None;
        }
        let candidate = groups
            .iter()
            .enumerate()
            .filter(|(_, g)| g.collapsible && g.collapsed_token().len() < g.rendered.len())
            .max_by_key(|(_, g)| (g.is_test_dir(), g.rendered.len()))
            .map(|(i, _)| i);
        let Some(i) = candidate else {
            break;
        };
        groups[i].rendered = groups[i].collapsed_token();
        groups[i].collapsible = false;
        line = assemble(&groups, &tail_tokens, None);
    }
    if !fits(&line) {
        let mut tokens: Vec<String> = groups
            .iter()
            .map(|g| g.rendered.clone())
            .chain(tail_tokens.iter().cloned())
            .collect();
        let total = tokens.len();
        loop {
            if deadline.is_some_and(|d| Instant::now() >= *d) {
                if let Some(flag) = timed_out_out.as_deref_mut() {
                    *flag = true;
                }
                return None;
            }
            let dropped = total - tokens.len();
            let suffix = format!("+{dropped} more dirs");
            let mut parts: Vec<&str> = tokens.iter().map(String::as_str).collect();
            parts.push(&suffix);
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
    rel.starts_with("tests/")
        || rel.starts_with("test/")
        || rel.contains("/tests/")
        || rel.contains("/test/")
        || rel.contains("/__tests__/")
        || fname.ends_with("_test.rs")
        || fname.ends_with("_tests.rs")
        || fname.ends_with(".test.ts")
        || fname.ends_with(".test.tsx")
        || fname.ends_with(".test.js")
        || fname.ends_with(".spec.ts")
        || fname.ends_with(".spec.js")
        || rel.ends_with(".md")
        || rel.ends_with(".toml")
        || rel.ends_with(".json")
        || rel.ends_with(".lock")
        || rel.starts_with('.')
}

fn path_role_score(rel: &str) -> i32 {
    let file_name = rel.rsplit('/').next().unwrap_or(rel);
    let mut score = 0i32;
    if matches!(
        file_name,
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
        score += 30;
    } else if file_name == "build.rs" {
        score += 22;
    }
    if rel.starts_with("src/") || rel.starts_with("crates/") || rel.starts_with("lib/") {
        score += 10;
    }
    let depth = rel.matches('/').count() as i32;
    score += (5 - depth.min(5)).max(0);
    if is_aux_or_archive_rel(rel) {
        score -= 40;
    }
    score
}

fn module_stem_for_rel(rel: &str) -> Option<String> {
    let p = Path::new(rel);
    let file_name = p.file_name()?.to_str()?;
    let stem = p.file_stem()?.to_str()?;
    let candidate = if matches!(
        file_name,
        "mod.rs" | "index.ts" | "index.tsx" | "index.js" | "__init__.py"
    ) {
        p.parent()?.file_name()?.to_str()?
    } else if file_name == "lib.rs" {
        let parent = p.parent()?;
        if parent.file_name().and_then(|s| s.to_str()) == Some("src") {
            parent
                .parent()
                .and_then(|gp| gp.file_name())
                .and_then(|s| s.to_str())
                .unwrap_or("lib")
        } else {
            "lib"
        }
    } else {
        stem
    };
    if candidate.len() < 2 || matches!(candidate, "main" | "lib" | "src" | "mod" | "test" | "tests")
    {
        return None;
    }
    Some(candidate.replace('-', "_"))
}

fn collect_import_identifiers(text: &str, out: &mut HashSet<String>) {
    for line in text.lines().take(120) {
        let t = line.trim_start();
        let is_import_line = t.starts_with("use ")
            || t.starts_with("pub use ")
            || t.starts_with("mod ")
            || t.starts_with("pub mod ")
            || t.starts_with("import ")
            || t.starts_with("from ")
            || t.starts_with("#include");
        if !is_import_line {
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
                        | "core"
                        | "include"
                )
            {
                out.insert(tok.to_string());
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
    pub elapsed_ms: u64,
    pub rendered: String,
}

/// Builds a compact `< 1.5 KB` L0 repository topology & symbol map within a hard `200 ms` circuit breaker.
/// Eliminates blind Turn-1 directory discovery and reveals every module + symbol line range upfront.
pub fn build_l0_map(root: &Path, max_bytes: usize, budget_ms: u64) -> L0RepoMap {
    let started = Instant::now();
    let deadline = started + Duration::from_millis(budget_ms.max(10));
    let max_bytes = max_bytes.clamp(256, 4096);
    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());

    let toolchain = detect_toolchain(&canon_root);
    let mut files: Vec<PathBuf> = Vec::new();
    let mut timed_out = false;

    let mut walker = WalkBuilder::new(&canon_root);
    configure_repo_walker(&mut walker, &canon_root, &canon_root);
    walker.max_depth(Some(5)).filter_entry(|entry| {
        let name = entry.file_name().to_string_lossy();
        !matches!(
            name.as_ref(),
            ".git"
                | "target"
                | "node_modules"
                | ".agents"
                | ".claude"
                | ".olem-data"
                | "dist"
                | "build"
        )
    });

    for entry in walker.build().flatten() {
        if Instant::now() >= deadline {
            timed_out = true;
            break;
        }
        if entry.file_type().map(|ft| ft.is_file()).unwrap_or(false) {
            let p = entry.into_path();
            if !is_sensitive_path(&p) {
                files.push(p);
            }
        }
    }

    files.sort();
    let total_files = files.len();

    let mut header = format!(
        "[olem L0 map] toolchain={} files={}{}\n",
        toolchain,
        total_files,
        if timed_out { " (200ms-partial)" } else { "" }
    );

    struct SourceCandidate {
        rel: String,
        path: PathBuf,
        grammar: GrammarId,
        stem: Option<String>,
        cached_text: Option<String>,
        score: i32,
    }

    let mut source_candidates: Vec<SourceCandidate> = Vec::new();
    let mut compact_tail_files: Vec<String> = Vec::new();
    let outline_symbol_cap = if total_files <= 20 { 6 } else { 3 };

    let rels_and_grammars: Vec<(String, &PathBuf, GrammarId)> = files
        .iter()
        .map(|path| {
            let rel = path
                .strip_prefix(&canon_root)
                .unwrap_or(path)
                .to_string_lossy()
                .replace('\\', "/");
            let grammar = GrammarId::from_path(path);
            (rel, path, grammar)
        })
        .collect();
    let has_primary_sources = rels_and_grammars.iter().any(|(rel, _, grammar)| {
        !is_test_or_meta_rel(rel) && *grammar != GrammarId::PlainText && !is_aux_or_archive_rel(rel)
    });

    for (rel, path, grammar) in rels_and_grammars {
        if !is_test_or_meta_rel(&rel)
            && grammar != GrammarId::PlainText
            && !(has_primary_sources && is_aux_or_archive_rel(&rel))
        {
            source_candidates.push(SourceCandidate {
                score: path_role_score(&rel),
                stem: module_stem_for_rel(&rel),
                rel,
                path: path.clone(),
                grammar,
                cached_text: None,
            });
        } else {
            compact_tail_files.push(rel);
        }
    }

    // Compute intra-repo import/module reference in-degree (Aider RepoMap pattern)
    // within half the deadline so important hub files rank ahead of alphabetical noise.
    if source_candidates.len() <= 400 {
        let import_deadline = started + Duration::from_millis((budget_ms / 2).max(15));
        let mut stem_to_indices: HashMap<String, Vec<usize>> = HashMap::new();
        for (idx, c) in source_candidates.iter().enumerate() {
            if let Some(ref s) = c.stem {
                stem_to_indices.entry(s.clone()).or_default().push(idx);
            }
        }
        let mut in_degrees = vec![0i32; source_candidates.len()];
        let mut refs = HashSet::new();
        for (idx, cand) in source_candidates.iter_mut().enumerate() {
            if Instant::now() >= import_deadline {
                break;
            }
            let Ok(meta) = fs::metadata(&cand.path) else {
                continue;
            };
            if meta.len() > 64 * 1024 {
                continue;
            }
            let Ok(bytes) = fs::read(&cand.path) else {
                continue;
            };
            let decoded_text = DecodedFile::decode_text(&bytes);
            refs.clear();
            collect_import_identifiers(&decoded_text, &mut refs);
            for ident in &refs {
                if let Some(targets) = stem_to_indices.get(ident) {
                    for &t_idx in targets {
                        if t_idx != idx {
                            in_degrees[t_idx] += 1;
                        }
                    }
                }
            }
            cand.cached_text = Some(decoded_text);
        }
        for (idx, deg) in in_degrees.into_iter().enumerate() {
            source_candidates[idx].score += deg * 15;
        }
    }

    // Highest importance score first, deterministic alphabetical tie-break
    source_candidates.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.rel.cmp(&b.rel)));

    let mut body_lines: Vec<String> = Vec::new();
    let mut outlined = 0usize;
    let mut est_bytes = header.len();
    let other_reserve = (max_bytes / 5).min(300);
    let mut outlined_dirs: HashSet<String> = HashSet::new();
    let mut nested_leaf_counts: HashMap<String, usize> = HashMap::new();

    for cand in source_candidates {
        if outlined >= MAX_L0_RANKED_OUTLINES
            || est_bytes + other_reserve >= max_bytes
            || Instant::now() >= deadline
        {
            if Instant::now() >= deadline {
                timed_out = true;
            }
            compact_tail_files.push(cand.rel);
            continue;
        }
        if should_cap_nested_leaf(&cand.rel, &mut nested_leaf_counts) {
            compact_tail_files.push(cand.rel);
            continue;
        }

        let text_opt = if let Some(t) = cand.cached_text {
            Some(t)
        } else if let Ok(meta) = fs::metadata(&cand.path) {
            if meta.len() <= 64 * 1024 {
                fs::read(&cand.path)
                    .ok()
                    .map(|b| DecodedFile::decode_text(&b))
            } else {
                None
            }
        } else {
            None
        };

        if let Some(text) = text_opt {
            let outline = extract_outline(&cand.rel, cand.grammar, &text);
            let eligible: Vec<&olem_proto::SymbolEntry> = outline
                .symbols
                .iter()
                .filter(|s| {
                    s.kind != "impl"
                        && !is_generic_symbol_name(&s.name)
                        && !matches!(s.kind.as_str(), "imports" | "import")
                        && (s.kind != "mod" || s.start_line != s.end_line)
                })
                .collect();
            let is_public = |s: &&olem_proto::SymbolEntry| {
                let sig = s.signature.trim_start();
                sig.starts_with("pub") || sig.starts_with("export")
            };
            let mut chosen: Vec<&olem_proto::SymbolEntry> = eligible
                .iter()
                .filter(|s| is_public(s))
                .chain(eligible.iter().filter(|s| !is_public(s)))
                .take(outline_symbol_cap)
                .copied()
                .collect();
            chosen.sort_by_key(|s| s.start_line);
            let syms: Vec<String> = chosen
                .iter()
                .map(|s| format!("{}({} L{}-{})", s.name, s.kind, s.start_line, s.end_line))
                .collect();
            let line = if syms.is_empty() {
                format!("  {} ({}L)", cand.rel, outline.total_lines)
            } else {
                format!("  {}: {}", cand.rel, syms.join(", "))
            };
            if let Some((par, _)) = cand.rel.rsplit_once('/') {
                outlined_dirs.insert(par.to_string());
            }
            est_bytes += line.len() + 1;
            body_lines.push(line);
            outlined += 1;
        } else {
            compact_tail_files.push(cand.rel);
        }
    }

    let other_budget = max_bytes
        .saturating_sub(header.len() + body_lines.iter().map(|l| l.len() + 1).sum::<usize>());
    if let Some(other_line) =
        format_l0_other_line(&compact_tail_files, &outlined_dirs, other_budget)
    {
        body_lines.push(other_line);
    }

    let mut truncated = timed_out;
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
        walk_timed_out: timed_out,
        elapsed_ms: started.elapsed().as_millis() as u64,
        rendered: header.trim_end().to_string(),
    }
}

/// Ultra-fast (`< 6 ms` budget) synchronous L0 map builder for `SessionStart` CLI hooks.
/// Uses lightweight line-level symbol header scanning instead of spawning C tree-sitter parsers
/// per file, keeping cold Hook process startup-to-exit strictly `< 12 ms`.
pub fn build_l0_map_fast(root: &Path, max_bytes: usize, budget_ms: u64) -> L0RepoMap {
    let started = Instant::now();
    let max_bytes = max_bytes.clamp(256, 4096);
    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let toolchain = detect_toolchain(&canon_root);
    let scan_deadline = started + Duration::from_millis(budget_ms);
    let walk_deadline = started + Duration::from_millis(budget_ms / 2);

    let mut files = Vec::new();
    let mut timed_out = false;
    collect_files_fast(
        &canon_root,
        &canon_root,
        0,
        &walk_deadline,
        &mut files,
        &mut timed_out,
    );
    let walk_timed_out = timed_out;
    let total_files = files.len();

    let mut scored_files: Vec<(i32, String, PathBuf, GrammarId)> = files
        .into_iter()
        .map(|path| {
            let rel = path
                .strip_prefix(&canon_root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let grammar = GrammarId::from_path(&path);
            let score = if is_test_or_meta_rel(&rel) || grammar == GrammarId::PlainText {
                -10
            } else {
                path_role_score(&rel)
            };
            (score, rel, path, grammar)
        })
        .collect();
    let cmp_scored = |a: &(i32, String, PathBuf, GrammarId),
                      b: &(i32, String, PathBuf, GrammarId)| {
        b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1))
    };

    let base_header = format!("[olem L0 map] toolchain={} files={}", toolchain, total_files);
    let partial_suffix = format!(" ({budget_ms}ms-partial)");

    let has_primary_sources = scored_files.iter().any(|(_, rel, _, grammar)| {
        !is_test_or_meta_rel(rel)
            && *grammar != GrammarId::PlainText
            && !is_aux_or_archive_rel(rel)
    });

    let mut body_lines = Vec::new();
    let mut tail_files = Vec::new();
    let mut outlined_dirs: HashSet<String> = HashSet::new();
    let mut nested_leaf_counts: HashMap<String, usize> = HashMap::new();
    let sym_cap = if total_files <= 20 { 6 } else { 3 };
    let mut scanned = 0usize;
    let mut attempts = 0usize;
    let mut nested_skips = 0usize;
    let mut scan_timed_out = false;
    let mut est_bytes =
        base_header.len() + 1 + if walk_timed_out { partial_suffix.len() } else { 0 };
    let other_reserve = (max_bytes / 5).min(300);
    let mut partial = false;
    let total_scored = scored_files.len();
    let mut sorted_end = 0usize;
    let mut idx = 0usize;

    while idx < total_scored {
        if scanned >= MAX_L0_FAST_OUTLINES
            || est_bytes + other_reserve >= max_bytes
            || scan_timed_out
        {
            for (_, rel, _, _) in scored_files.drain(idx..) {
                tail_files.push(rel);
            }
            break;
        }
        if idx == sorted_end {
            let remaining = &mut scored_files[sorted_end..];
            let chunk = MAX_L0_FAST_OUTLINES.min(remaining.len());
            if chunk > 0 && chunk < remaining.len() {
                remaining.select_nth_unstable_by(chunk - 1, cmp_scored);
                remaining[..chunk].sort_by(cmp_scored);
            } else {
                remaining.sort_by(cmp_scored);
            }
            sorted_end += chunk;
        }

        let rel = std::mem::take(&mut scored_files[idx].1);
        let path = std::mem::take(&mut scored_files[idx].2);
        let grammar = scored_files[idx].3;
        idx += 1;

        if !is_test_or_meta_rel(&rel)
            && grammar != GrammarId::PlainText
            && !(has_primary_sources && is_aux_or_archive_rel(&rel))
        {
            let past_cold_floor = scanned >= MIN_COLD_L0_OUTLINES
                || attempts >= MAX_COLD_L0_OUTLINE_ATTEMPTS
                || nested_skips >= MAX_COLD_L0_OUTLINE_ATTEMPTS * 4;
            let limit = past_cold_floor.then_some(&scan_deadline);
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
                && let Some((line_count, syms)) = scan_top_symbols_fast(&content, sym_cap, limit)
            {
                let line = if syms.is_empty() {
                    format!("  {rel} ({line_count}L)")
                } else {
                    format!("  {rel} ({line_count}L): {}", syms.join(", "))
                };
                if let Some((par, _)) = rel.rsplit_once('/') {
                    outlined_dirs.insert(par.to_string());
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

    let header_len_for_other = base_header.len()
        + 1
        + if walk_timed_out || timed_out {
            partial_suffix.len()
        } else {
            0
        };
    let other_budget = max_bytes
        .saturating_sub(header_len_for_other + body_lines.iter().map(|l| l.len() + 1).sum::<usize>());
    let other_deadline = (tail_files.len() > MIN_COLD_L0_FILES).then_some(&scan_deadline);
    let mut other_timed_out = false;
    if let Some(other_line) = format_l0_other_line_bounded(
        &tail_files,
        &outlined_dirs,
        other_budget,
        other_deadline,
        Some(&mut other_timed_out),
    ) {
        body_lines.push(other_line);
    }
    if other_timed_out {
        timed_out = true;
    }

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
        elapsed_ms: started.elapsed().as_millis() as u64,
        rendered: header.trim_end().to_string(),
    }
}

fn collect_files_fast(
    root: &Path,
    _cur: &Path,
    _depth: usize,
    deadline: &Instant,
    out: &mut Vec<PathBuf>,
    timed_out: &mut bool,
) {
    let saw_aux = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut visited = 0usize;
    for aux_pass in [false, true] {
        if aux_pass && !saw_aux.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        let mut walker = WalkBuilder::new(root);
        configure_repo_walker(&mut walker, root, root);
        let walk_root = root.to_path_buf();
        let saw_aux = std::sync::Arc::clone(&saw_aux);
        walker.max_depth(Some(5)).filter_entry(move |entry| {
            if skip_fast_dir(&entry.file_name().to_string_lossy()) {
                return false;
            }
            if !aux_pass && entry.file_type().is_some_and(|ft| ft.is_dir()) {
                let rel = entry
                    .path()
                    .strip_prefix(&walk_root)
                    .unwrap_or(entry.path());
                if is_aux_or_archive_rel(&format!("{}/", rel.to_string_lossy().replace('\\', "/")))
                {
                    saw_aux.store(true, std::sync::atomic::Ordering::Relaxed);
                    return false;
                }
            }
            true
        });
        for entry in walker.build() {
            let past_floor = out.len() >= MIN_COLD_L0_FILES || visited >= MIN_COLD_L0_ENTRIES;
            if out.len() >= MAX_L0_FAST_FILES || (past_floor && Instant::now() >= *deadline) {
                *timed_out = true;
                return;
            }
            visited += 1;
            let Ok(entry) = entry else { continue };
            if entry.file_type().is_some_and(|ft| ft.is_file()) {
                let path = entry.into_path();
                let rel = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                if aux_pass == is_aux_or_archive_rel(&rel) && !is_sensitive_path(&path) {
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
    let mut line_count = 0usize;
    let mut candidates: BinaryHeap<(u8, usize, String)> = BinaryHeap::new();
    for (idx, raw_line) in content.lines().enumerate() {
        if idx & 255 == 255 && deadline.is_some_and(|d| Instant::now() >= *d) {
            return None;
        }
        line_count = idx + 1;
        let t = raw_line.trim_start();
        let at_column_zero = t.len() == raw_line.len();
        for (prefix, kind) in PREFIXES {
            let Some(rest) = t.strip_prefix(prefix) else {
                continue;
            };
            let name: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            let tier = if at_column_zero {
                if prefix.starts_with("pub ")
                    || prefix.starts_with("export ")
                    || matches!(*prefix, "def " | "class " | "func ")
                    || name == "main"
                {
                    0
                } else {
                    1
                }
            } else if matches!(*prefix, "pub fn " | "pub async fn ") {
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
    let mut candidates = candidates.into_vec();
    candidates.sort_by_key(|(_, idx, _)| *idx);
    Some((
        line_count,
        candidates.into_iter().map(|(_, _, s)| s).collect(),
    ))
}

fn detect_toolchain(root: &Path) -> String {
    if root.join("Cargo.toml").exists() {
        "cargo".to_string()
    } else if root.join("package.json").exists() {
        "node".to_string()
    } else if root.join("pyproject.toml").exists() || root.join("pytest.ini").exists() {
        "python".to_string()
    } else if root.join("go.mod").exists() {
        "go".to_string()
    } else {
        "generic".to_string()
    }
}

/// Computes a fast (`< 6 ms` bounded) deterministic fingerprint over Git HEAD/index and worktree
/// directory/file `(size, mtime)` metadata so `SessionStart` immediately detects editor saves,
/// file additions/deletions, and branch switches without running a full re-parse on cache hits.
/// When a very large repo exceeds the full leaf-file budget (`2,500` entries) or deadline, returns
/// a `"partial:<hash>"` directory-mtime + Git-state stamp so untracked file additions/deletions
/// STILL invalidate immediately while allowing asynchronous background revalidation.
pub fn compute_worktree_l0_stamp(root: &Path, git_dir: &Path) -> Option<String> {
    let full_deadline = Instant::now() + Duration::from_millis(5);
    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let mut base_hasher = blake3::Hasher::new();
    hash_meta_stamp(&mut base_hasher, b"ROOT:", &canon_root);

    // 1. Include HEAD & resolved ref / index / .gitignore metadata for branch switches, commits, and ignore changes
    let head_path = git_dir.join("HEAD");
    if let Ok(head_raw) = fs::read(&head_path) {
        base_hasher.update(b"HEAD:");
        base_hasher.update(&head_raw);
        if let Ok(s) = std::str::from_utf8(&head_raw)
            && let Some(ref_rel) = s.trim().strip_prefix("ref:")
        {
            let ref_path = git_dir.join(ref_rel.trim());
            if let Ok(ref_val) = fs::read(&ref_path) {
                base_hasher.update(&ref_val);
            }
        }
    }
    hash_meta_stamp(&mut base_hasher, b"INDEX:", &git_dir.join("index"));
    hash_meta_stamp(
        &mut base_hasher,
        b"GITIGNORE:",
        &canon_root.join(".gitignore"),
    );

    // 2. Full bounded deterministic directory & file metadata walk (depth <= 5, max 2,500 entries)
    let mut full_hasher = base_hasher.clone();
    let mut file_budget = MAX_STAMP_ENTRIES;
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

    // 3. Large-repo fallback bounded by counts, not time: a timing-dependent stamp could skip a
    //    directory and keep serving a stale map after files are added or removed.
    let mut dir_budget = 256usize;
    let mut entry_budget = MAX_STAMP_ENTRIES;
    stamp_walk_dirs_only(
        &canon_root,
        &canon_root,
        0,
        &mut dir_budget,
        &mut entry_budget,
        &mut base_hasher,
    );
    Some(format!("partial:{}", base_hasher.finalize().to_hex()))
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

    let (subdirs, _) = bounded_stamp_entries(cur, None, entry_budget, *dir_budget, true);
    for (sd, _) in subdirs {
        if *dir_budget == 0 {
            break;
        }
        stamp_walk_dirs_only(root, &sd, depth + 1, dir_budget, entry_budget, hasher);
    }
}

/// Returns up to `cap` entries sorted by path with an is-directory flag, and whether the listing is complete.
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
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if skip_fast_dir(&entry.file_name().to_string_lossy())
            || (dirs_only && !file_type.is_dir())
            || !(file_type.is_dir() || file_type.is_file())
        {
            continue;
        }
        if entries.len() >= cap {
            complete = false;
        }
        retain_smallest(&mut entries, (entry.path(), file_type.is_dir()), cap);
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
        if let Ok(m) = meta.modified() {
            if let Ok(d) = m.duration_since(std::time::UNIX_EPOCH) {
                hasher.update(&d.as_nanos().to_le_bytes());
            }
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

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn builds_l0_map_within_1500_bytes_and_excludes_secrets() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(root.join("Cargo.toml"), "[package]\nname = \"demo\"\n").unwrap();
        fs::write(
            root.join("src/money.rs"),
            "pub struct Money { pub cents: i64 }\npub fn round(x: i64) -> i64 { x }\n",
        )
        .unwrap();
        fs::write(root.join("tests/flow.rs"), "#[test]\nfn t() {}\n").unwrap();
        fs::write(root.join(".env"), "SECRET=123\n").unwrap();

        let map = build_l0_map(root, DEFAULT_L0_MAX_BYTES, DEFAULT_L0_BUDGET_MS);
        assert_eq!(map.toolchain, "cargo");
        assert!(map.rendered.len() <= DEFAULT_L0_MAX_BYTES);
        assert!(map.rendered.contains("src/money.rs:"));
        assert!(map.rendered.contains("Money(struct L1-1)"));
        assert!(map.rendered.contains("tests/flow.rs"));
        assert!(!map.rendered.contains(".env"));
    }

    #[test]
    fn l0_header_omits_absolute_root_and_is_path_independent() {
        let files = [
            ("Cargo.toml", "[package]\nname = \"demo\"\n"),
            ("src/money.rs", "pub struct Money { pub cents: i64 }\n"),
        ];
        let mut fast_rendered = Vec::new();
        for _ in 0..2 {
            let dir = tempdir().unwrap();
            let root = dir.path();
            fs::create_dir_all(root.join("src")).unwrap();
            for (rel, body) in files {
                fs::write(root.join(rel), body).unwrap();
            }
            let full = build_l0_map(root, DEFAULT_L0_MAX_BYTES, DEFAULT_L0_BUDGET_MS);
            let fast = build_l0_map_fast(root, DEFAULT_L0_MAX_BYTES, DEFAULT_L0_BUDGET_MS);
            let root_str = root.to_string_lossy().to_string();
            for map in [&full, &fast] {
                assert!(
                    map.rendered.starts_with("[olem L0 map] toolchain="),
                    "{}",
                    map.rendered
                );
                assert!(!map.rendered.contains(&root_str));
            }
            fast_rendered.push(fast.rendered);
        }
        assert_eq!(fast_rendered[0], fast_rendered[1]);
    }

    #[test]
    fn ranks_hub_modules_by_import_in_degree_even_above_60_files() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("Cargo.toml"), "[package]\nname = \"big\"\n").unwrap();
        fs::write(
            root.join("src/zzz_core_hub.rs"),
            "pub struct CoreHub { pub x: i64 }\npub fn hub_entry() -> i64 { 1 }\n",
        )
        .unwrap();
        // Create 65 alphabetically earlier leaf files that all import `zzz_core_hub`!
        for i in 0..65 {
            fs::write(
                root.join(format!("src/aaa_leaf_{i:02}.rs")),
                format!("use crate::zzz_core_hub::CoreHub;\npub fn leaf_{i}() {{}}\n"),
            )
            .unwrap();
        }
        let map = build_l0_map(root, DEFAULT_L0_MAX_BYTES, DEFAULT_L0_BUDGET_MS);
        assert!(map.total_files > 60);
        assert!(
            map.rendered.contains("src/zzz_core_hub.rs: CoreHub(struct"),
            "hub file with high import in-degree must rank at top of L0 map even with >60 files:\n{}",
            map.rendered
        );
    }

    #[test]
    fn cold_fast_l0_map_respects_gitignore_and_stamp_tracks_over_350_files() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(root)
            .status()
            .unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("generated")).unwrap();
        fs::write(root.join(".gitignore"), "generated/\n").unwrap();
        fs::write(
            root.join("generated/fixture.rs"),
            "pub fn ignored_gen() {}\n",
        )
        .unwrap();
        fs::write(root.join("src/lib.rs"), "pub fn real_api() {}\n").unwrap();

        let fast = build_l0_map_fast(root, DEFAULT_L0_MAX_BYTES, 25);
        assert!(
            !fast.rendered.contains("generated/fixture.rs"),
            "cold L0 map must exclude .gitignore entries:\n{}",
            fast.rendered
        );
        assert!(fast.rendered.contains("src/lib.rs"));

        // 365 -> 366 files: stamp must detect adding the 366th untracked file!
        for i in 0..363 {
            fs::write(
                root.join(format!("src/f_{i:03}.rs")),
                format!("pub fn f{i}() {{}}\n"),
            )
            .unwrap();
        }
        let s1 = compute_worktree_l0_stamp(root, &root.join(".git")).expect("stamp expected");
        fs::write(root.join("src/f_366_new.rs"), "pub fn f366() {}\n").unwrap();
        let s2 = compute_worktree_l0_stamp(root, &root.join(".git")).expect("stamp expected");
        assert_ne!(
            s1, s2,
            "adding 366th untracked file must change worktree L0 stamp!"
        );
    }

    #[test]
    fn cold_fast_l0_never_returns_zero_files_under_hidden_nested_ancestor_and_subdir_search_respects_gitignore()
     {
        let dir = tempdir().unwrap();
        let nested = dir.path().join(".hidden_parent/a/b/c/repo");
        fs::create_dir_all(nested.join("crates/core/src")).unwrap();
        fs::create_dir_all(nested.join("crates/ignored_gen")).unwrap();
        std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(&nested)
            .status()
            .unwrap();
        fs::write(nested.join(".gitignore"), "crates/ignored_gen/\n").unwrap();
        fs::write(
            nested.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/core\"]\n",
        )
        .unwrap();
        fs::write(
            nested.join("crates/core/src/lib.rs"),
            "pub const LIMIT: u32 = 4;\npub fn core_entry() -> u32 { LIMIT }\n",
        )
        .unwrap();
        fs::write(
            nested.join("crates/ignored_gen/decoy.rs"),
            "pub fn core_entry() -> u32 { 999 }\n",
        )
        .unwrap();

        // Even under a tight 4 ms budget on a deeply nested hidden path, fast L0 must NEVER emit files=0!
        let fast = build_l0_map_fast(&nested, DEFAULT_L0_MAX_BYTES, 4);
        assert!(
            fast.total_files >= 2,
            "cold fast L0 must never report files=0:\n{}",
            fast.rendered
        );
        assert!(fast.rendered.contains("crates/core/src/lib.rs"));
        assert!(!fast.rendered.contains("decoy.rs"));

        // Subdirectory search (`path: Some("crates")`) must STILL respect root `.gitignore`!
        let resp = crate::execute_explore(
            &nested,
            &olem_proto::ExploreRequest {
                queries: vec![olem_proto::ExploreQuery::Lexical {
                    pattern: "core_entry".into(),
                    path: Some("crates".into()),
                    glob: None,
                    case_sensitive: Some(true),
                    word: None,
                    output_mode: None,
                    max_results: None,
                }],
                ..Default::default()
            },
        )
        .unwrap();
        let olem_proto::ExploreResultItem::Matches { matches, .. } = &resp.results[0] else {
            panic!("expected matches")
        };
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].path, "crates/core/src/lib.rs");
    }

    #[test]
    fn l0_map_surfaces_schema_and_tests_while_collapsing_bulk_and_archive_dirs() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src/catalog")).unwrap();
        fs::create_dir_all(root.join("db")).unwrap();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::create_dir_all(root.join("legacy/v1/batch_00")).unwrap();
        fs::create_dir_all(root.join("legacy/sql")).unwrap();
        fs::create_dir_all(root.join("fixtures")).unwrap();

        fs::write(root.join("Cargo.toml"), "[package]\nname = \"order-svc\"\n").unwrap();
        fs::write(root.join("build.rs"), "fn main() {}\n").unwrap();
        fs::write(root.join("src/lib.rs"), "pub mod catalog;\npub mod dto;\n").unwrap();
        fs::write(
            root.join("src/dto.rs"),
            "pub struct OrderDto { pub id: String }\npub const ORDER_COLUMNS: &[&str] = &[\"id\"];\n",
        )
        .unwrap();
        fs::write(root.join("src/catalog/mod.rs"), "pub mod m_00;\n").unwrap();
        for i in 0..40 {
            fs::write(
                root.join(format!("src/catalog/m_{i:02}.rs")),
                format!("pub fn sku_{i:02}() -> u32 {{ {i} }}\n"),
            )
            .unwrap();
        }
        fs::write(
            root.join("db/schema.sql"),
            "CREATE TABLE orders (id TEXT);\n",
        )
        .unwrap();
        fs::write(root.join("tests/api.rs"), "#[test]\nfn api_ok() {}\n").unwrap();
        for i in 0..100 {
            fs::write(
                root.join(format!("legacy/v1/batch_00/order_{i:03}.rs")),
                format!("pub struct OrderDto {{ pub x: i32 }}\n// {i}\n"),
            )
            .unwrap();
        }
        for i in 0..50 {
            fs::write(
                root.join(format!("legacy/sql/archive_{i:03}.sql")),
                format!("CREATE TABLE orders (id TEXT);\n-- {i}\n"),
            )
            .unwrap();
            fs::write(
                root.join(format!("fixtures/sample_{i:03}.json")),
                format!("{{\"id\": {i}}}\n"),
            )
            .unwrap();
        }

        for (label, map) in [
            (
                "build_l0_map",
                build_l0_map(root, DEFAULT_L0_MAX_BYTES, DEFAULT_L0_BUDGET_MS),
            ),
            (
                "build_l0_map_fast",
                build_l0_map_fast(root, DEFAULT_L0_MAX_BYTES, 40),
            ),
        ] {
            assert!(
                map.rendered.len() <= DEFAULT_L0_MAX_BYTES,
                "{label} exceeded 1500B: {}",
                map.rendered.len()
            );
            assert!(
                map.rendered.contains("src/dto.rs"),
                "{label} missing src/dto.rs:\n{}",
                map.rendered
            );
            assert!(
                map.rendered.contains("Cargo.toml")
                    && map.rendered.contains("db/schema.sql")
                    && map.rendered.contains("tests/api.rs"),
                "{label} missing landmarks:\n{}",
                map.rendered
            );
            assert!(
                map.rendered.contains("src/catalog/ (+38 more)"),
                "{label} missing collapsed catalog:\n{}",
                map.rendered
            );
            assert!(
                map.rendered.contains("legacy/v1/ (100 files)")
                    && map.rendered.contains("legacy/sql/ (50 files)")
                    && map.rendered.contains("fixtures/ (50 files)"),
                "{label} missing collapsed archive/fixture dirs:\n{}",
                map.rendered
            );
            let catalog_leaf_lines = map
                .rendered
                .lines()
                .filter(|l| l.trim_start().starts_with("src/catalog/m_"))
                .count();
            assert!(
                catalog_leaf_lines <= 2,
                "{label} outlined too many catalog leaf files ({catalog_leaf_lines}):\n{}",
                map.rendered
            );
        }
    }

    #[test]
    fn l0_map_groups_small_sibling_sets_with_visible_brace_filenames() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("crates/sandbox/src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/sandbox\"]\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/sandbox/src/lib.rs"),
            "pub mod allocator;\npub mod worker;\n",
        )
        .unwrap();
        for name in ["allocator.rs", "supervisor.rs", "transpile.rs", "worker.rs"] {
            fs::write(
                root.join("crates/sandbox/src").join(name),
                "pub const LIMIT: usize = 64;\n",
            )
            .unwrap();
        }
        // Add 29 top-ranked crate entry files so `sandbox/src/lib.rs` is #30 and its 4 siblings land in `other:`
        for i in 0..29 {
            let cdir = root.join(format!("crates/c{i:02}/src"));
            fs::create_dir_all(&cdir).unwrap();
            fs::write(cdir.join("lib.rs"), format!("pub fn api_{i}() {{}}\n")).unwrap();
        }
        let fast = build_l0_map_fast(root, 4096, 40);
        assert!(
            fast.rendered
                .contains("crates/sandbox/src/{allocator.rs,supervisor.rs,transpile.rs,worker.rs}"),
            "expected brace-grouped sibling visibility in other:, got:\n{}",
            fast.rendered
        );
    }

    #[test]
    fn l0_other_line_prefers_source_groups_and_summarises_meta_files_without_generic_symbols() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        for f in [
            "Cargo.toml",
            "Cargo.lock",
            "README.md",
            "THIRD_PARTY_NOTICES.md",
            ".gitignore",
        ] {
            fs::write(root.join(f), "x\n").unwrap();
        }
        fs::create_dir_all(root.join("assets")).unwrap();
        fs::write(root.join("assets/olem-hero.jpg"), "jpg").unwrap();
        for i in 0..9 {
            let cdir = root.join(format!("crates/c{i:02}/src"));
            fs::create_dir_all(&cdir).unwrap();
            fs::write(
                cdir.join("lib.rs"),
                format!(
                    "pub struct S{i};\nimpl From<u8> for S{i} {{\n    fn from(v: u8) -> Self {{ S{i} }}\n}}\npub fn api_{i}() {{}}\n"
                ),
            )
            .unwrap();
        }
        for i in 0..32 {
            let cdir = root.join(format!("crates/filler{i:02}/src"));
            fs::create_dir_all(&cdir).unwrap();
            fs::write(cdir.join("lib.rs"), format!("pub fn filler_{i}() {{}}\n")).unwrap();
        }
        for name in ["alpha.rs", "beta.rs", "gamma.rs", "delta.rs"] {
            fs::write(
                root.join("crates/c00/src").join(name),
                "pub const LIMIT: usize = 64;\n",
            )
            .unwrap();
        }
        let map = build_l0_map(root, 4096, 2000);
        let other = map
            .rendered
            .lines()
            .find(|l| l.starts_with("  other: "))
            .unwrap_or_else(|| panic!("no other line:\n{}", map.rendered));
        assert!(
            !other.contains("Cargo.lock") && !other.contains(".jpg"),
            "{other}"
        );
        assert!(other.contains("meta/asset files"), "{other}");
        assert!(
            other.contains("crates/c00/src/{alpha.rs,beta.rs,delta.rs,gamma.rs}"),
            "{other}"
        );
        assert!(
            other.find("crates/").unwrap() < other.find("Cargo.toml").unwrap_or(usize::MAX),
            "source groups must precede root files: {other}"
        );
        assert!(!map.rendered.contains("from(fn"), "{}", map.rendered);

        let fast = build_l0_map_fast(root, 4096, 40);
        assert!(!fast.rendered.contains("from(fn"), "{}", fast.rendered);
    }

    #[test]
    fn l0_other_line_collapses_instead_of_cutting_for_benchmark_shaped_workspace() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join("Cargo.toml"), "[workspace]\n").unwrap();
        fs::write(root.join("Cargo.lock"), "x\n").unwrap();
        fs::write(root.join("README.md"), "x\n").unwrap();
        let crates = [
            "olem-cli",
            "olem-edit",
            "olem-firewall",
            "olem-graph",
            "olem-host",
            "olem-proto",
            "olem-sandbox",
            "olem-store",
            "olem-verify",
        ];
        for c in crates {
            let base = root.join("crates").join(c);
            fs::create_dir_all(base.join("src")).unwrap();
            fs::create_dir_all(base.join("tests")).unwrap();
            fs::write(base.join("Cargo.toml"), "[package]\n").unwrap();
            fs::write(base.join("src/lib.rs"), "pub fn entry() {}\n").unwrap();
            let extra: &[&str] = if c == "olem-sandbox" {
                &["allocator", "supervisor", "transpile", "worker"]
            } else {
                &[
                    "alpha_module",
                    "beta_module",
                    "gamma_module",
                    "delta_module",
                    "epsilon_module",
                    "zeta_module",
                ]
            };
            for name in extra {
                fs::write(
                    base.join("src").join(format!("{name}.rs")),
                    "pub const LIMIT: u8 = 1;\n",
                )
                .unwrap();
            }
            for t in ["it_one", "it_two", "it_three"] {
                fs::write(
                    base.join("tests").join(format!("{t}.rs")),
                    "#[test]\nfn t() {}\n",
                )
                .unwrap();
            }
        }
        let map = build_l0_map(root, 1500, 2000);
        assert!(map.rendered.len() <= 1500, "{}", map.rendered.len());
        let other = map
            .rendered
            .lines()
            .find(|l| l.starts_with("  other: "))
            .unwrap_or_else(|| panic!("no other line:\n{}", map.rendered));
        assert!(
            !other.contains("Cargo.toml") || !other.contains("crates/olem-cli/Cargo.toml"),
            "{other}"
        );
        assert!(!other.contains("..."), "{other}");
        for c in crates {
            assert!(
                map.rendered.contains(&format!("crates/{c}/")),
                "crate {c} missing from map:\n{}",
                map.rendered
            );
        }
        assert!(
            other.contains(
                "crates/olem-sandbox/src/{allocator.rs,supervisor.rs,transpile.rs,worker.rs}"
            ) || other.contains("crates/olem-sandbox/src/ (4 files)")
                || map.rendered.contains("crates/olem-sandbox/src/lib.rs"),
            "{}",
            map.rendered
        );
    }

    #[test]
    fn l0_other_line_tiny_budget_drops_whole_tokens_and_reports_more_dirs() {
        let files: Vec<String> = (0..12)
            .flat_map(|d| (0..3).map(move |f| format!("crates/pkg{d:02}/src/module_{f}.rs")))
            .collect();
        let line = format_l0_other_line(&files, &HashSet::new(), 120).unwrap();
        assert!(line.len() <= 120, "{line}");
        assert!(line.contains("more dirs"), "{line}");
        let body = line.strip_prefix("  other: ").unwrap();
        for tok in body.split(", ") {
            assert!(
                tok.starts_with("crates/") && (tok.ends_with('}') || tok.ends_with(" files)"))
                    || tok.ends_with("more dirs"),
                "partial token {tok:?} in {line}"
            );
        }
        let roomy = format_l0_other_line(&files, &HashSet::new(), 10_000).unwrap();
        assert!(
            roomy.contains("crates/pkg00/src/{module_0.rs,module_1.rs,module_2.rs}"),
            "{roomy}"
        );
    }

    #[test]
    fn build_l0_map_fast_caps_large_file_attempts_and_formats_partial_header() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join("Cargo.toml"), "[package]\nname = \"big_fast\"\n").unwrap();
        let big_body = format!("pub fn big() {{}}\n{}\n", "// x".repeat(40_000));
        assert!(big_body.len() as u64 > MAX_L0_FAST_FILE_BYTES);
        for i in 0..80 {
            let sub = root.join(format!("crates/p{i:02}/src"));
            fs::create_dir_all(&sub).unwrap();
            fs::write(sub.join("lib.rs"), &big_body).unwrap();
        }
        let fast = build_l0_map_fast(root, DEFAULT_L0_MAX_BYTES, 0);
        assert!(fast.truncated, "expected truncated map:\n{}", fast.rendered);
        let first_line = fast.rendered.lines().next().unwrap_or("");
        assert!(
            first_line.contains("(0ms-partial)"),
            "expected partial header suffix matching budget_ms, got: {first_line:?}"
        );
    }

    #[test]
    fn format_l0_other_line_bounded_flags_deadline_abort() {
        let files: Vec<String> = (0..10).map(|i| format!("src/mod_{i}.rs")).collect();
        let expired = Instant::now() - Duration::from_millis(1);
        let mut timed_out = false;
        let line = format_l0_other_line_bounded(
            &files,
            &HashSet::new(),
            512,
            Some(&expired),
            Some(&mut timed_out),
        );
        assert!(line.is_none());
        assert!(timed_out);
    }

    #[test]
    fn build_l0_map_fast_preserves_strict_score_order_across_skipped_top_chunk() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join("Cargo.toml"), "[package]\nname = \"chunk_order\"\n").unwrap();
        let big_body = format!("pub fn oversized() {{}}\n{}\n", "// y".repeat(40_000));
        assert!(big_body.len() as u64 > MAX_L0_FAST_FILE_BYTES);
        // 30 oversized `lib.rs` files fill chunk 0 (`..MAX_L0_FAST_OUTLINES`) and all get skipped
        for i in 0..MAX_L0_FAST_OUTLINES {
            let sub = root.join(format!("crates/a_big_{i:02}/src"));
            fs::create_dir_all(&sub).unwrap();
            fs::write(sub.join("lib.rs"), &big_body).unwrap();
        }
        // 5 small high-score `lib.rs` files sit in chunk 1 alongside 40 lower-score nested leaves
        for i in 0..5 {
            let sub = root.join(format!("crates/z_small_{i:02}/src"));
            fs::create_dir_all(&sub).unwrap();
            fs::write(sub.join("lib.rs"), format!("pub fn small_{i:02}() {{}}\n")).unwrap();
        }
        for i in 0..40 {
            let sub = root.join(format!("src/deep/sub/d{i:02}"));
            fs::create_dir_all(&sub).unwrap();
            fs::write(sub.join("leaf.rs"), format!("pub fn low_{i:02}() {{}}\n")).unwrap();
        }

        let fast = build_l0_map_fast(root, 4096, 500);
        let outlined: Vec<&str> = fast
            .rendered
            .lines()
            .skip(1)
            .filter(|l| !l.starts_with("  other: "))
            .collect();
        assert!(
            outlined.len() >= 5,
            "expected z_small files outlined, got:\n{}",
            fast.rendered
        );
        for (idx, line) in outlined.iter().take(5).enumerate() {
            let expected = format!("  crates/z_small_{idx:02}/src/lib.rs ");
            assert!(
                line.starts_with(&expected),
                "expected strict deterministic score+alpha order at pos {idx}: expected {expected:?}, got {line:?}\nfull:\n{}",
                fast.rendered
            );
        }
    }

    #[test]
    fn d1_l0_map_demotes_nested_tests_promotes_main_and_fits_1050_bytes() {
        assert_eq!(DEFAULT_L0_MAX_BYTES, 1050);
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join("Cargo.toml"), "[workspace]\nmembers = [\"crates/foo\"]\n").unwrap();
        fs::create_dir_all(root.join("crates/foo/src")).unwrap();
        fs::create_dir_all(root.join("crates/foo/tests")).unwrap();
        fs::write(
            root.join("crates/foo/src/main.rs"),
            "fn helper_internal() {}\nfn another_private() {}\nfn third_private() {}\nfn main() {}\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/foo/src/lib.rs"),
            "pub struct Engine {}\npub fn run_engine() {}\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/foo/tests/integration.rs"),
            "pub fn test_harness_helper() {}\n#[test]\nfn it_works() {}\n",
        )
        .unwrap();

        for (label, map) in [
            (
                "build_l0_map",
                build_l0_map(root, DEFAULT_L0_MAX_BYTES, DEFAULT_L0_BUDGET_MS),
            ),
            (
                "build_l0_map_fast",
                build_l0_map_fast(root, DEFAULT_L0_MAX_BYTES, DEFAULT_L0_BUDGET_MS),
            ),
        ] {
            assert!(
                map.rendered.len() <= DEFAULT_L0_MAX_BYTES,
                "{label} exceeded 1050 B: {}",
                map.rendered.len()
            );
            assert!(
                !map.rendered.contains("test_harness_helper"),
                "{label} should move nested crates/foo/tests/integration.rs out of outlined symbols:\n{}",
                map.rendered
            );
            assert!(
                map.rendered.contains("crates/foo/src/lib.rs"),
                "{label} missing lib.rs:\n{}",
                map.rendered
            );
        }
        let fast = build_l0_map_fast(root, DEFAULT_L0_MAX_BYTES, DEFAULT_L0_BUDGET_MS);
        assert!(
            fast.rendered.contains("main(fn L4)"),
            "fast L0 must promote fn main() to tier 0 ahead of private helpers:\n{}",
            fast.rendered
        );
    }
}
