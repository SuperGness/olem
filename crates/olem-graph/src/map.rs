use ignore::WalkBuilder;
use olem_proto::{DecodedFile, GrammarId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use crate::outline::extract_outline;
use crate::search::is_sensitive_path;

pub const DEFAULT_L0_MAX_BYTES: usize = 1500;
pub const DEFAULT_L0_BUDGET_MS: u64 = 200;
const MAX_L0_RANKED_OUTLINES: usize = 40;
const MAX_L0_FAST_OUTLINES: usize = 30;
const MIN_COLD_L0_FILES: usize = 512;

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

fn format_l0_other_line(tail_files: &[String], outlined_dirs: &HashSet<String>) -> Option<String> {
    if tail_files.is_empty() {
        return None;
    }
    let mut landmark_dirs: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut rest_dirs: BTreeMap<String, Vec<&str>> = BTreeMap::new();

    for rel in tail_files {
        if is_l0_landmark(rel) {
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

    let mut tokens: Vec<String> = Vec::new();
    for (dir, mut list) in landmark_dirs {
        list.sort_unstable();
        if dir.is_empty() || list.len() <= 6 {
            for p in list {
                tokens.push(p.to_string());
            }
        } else {
            for p in list.iter().take(3) {
                tokens.push((*p).to_string());
            }
            tokens.push(format!("{dir}/ (+{} more)", list.len() - 3));
        }
    }

    for (dir, mut list) in rest_dirs {
        list.sort_unstable();
        if dir.is_empty() || list.len() < 4 {
            for p in list {
                tokens.push(p.to_string());
            }
        } else if outlined_dirs.contains(&dir) {
            tokens.push(format!("{dir}/ (+{} more)", list.len()));
        } else {
            tokens.push(format!("{dir}/ ({} files)", list.len()));
        }
    }

    if tokens.is_empty() {
        None
    } else {
        Some(format!("  other: {}", tokens.join(", ")))
    }
}

fn is_test_or_meta_rel(rel: &str) -> bool {
    rel.starts_with("tests/")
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
        "[olem L0 map] root={} toolchain={} files={}{}\n",
        canon_root.display(),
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
            let decoded = DecodedFile::from_bytes(&bytes);
            refs.clear();
            collect_import_identifiers(&decoded.text, &mut refs);
            for ident in &refs {
                if let Some(targets) = stem_to_indices.get(ident) {
                    for &t_idx in targets {
                        if t_idx != idx {
                            in_degrees[t_idx] += 1;
                        }
                    }
                }
            }
            cand.cached_text = Some(decoded.text);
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
    let mut outlined_dirs: HashSet<String> = HashSet::new();
    let mut nested_leaf_counts: HashMap<String, usize> = HashMap::new();

    for cand in source_candidates {
        if outlined >= MAX_L0_RANKED_OUTLINES
            || est_bytes >= max_bytes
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
                    .map(|b| DecodedFile::from_bytes(&b).text)
            } else {
                None
            }
        } else {
            None
        };

        if let Some(text) = text_opt {
            let outline = extract_outline(&cand.rel, cand.grammar, &text);
            let syms: Vec<String> = outline
                .symbols
                .iter()
                .filter(|s| s.kind != "impl")
                .take(outline_symbol_cap)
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

    if let Some(other_line) = format_l0_other_line(&compact_tail_files, &outlined_dirs) {
        body_lines.push(other_line);
    }

    let mut truncated = timed_out;
    for line in body_lines {
        if header.len() + line.len() + 1 > max_bytes {
            if line.starts_with("  other: ") && max_bytes > header.len() + 20 {
                let avail = max_bytes - header.len() - 5;
                let mut cut = avail.min(line.len());
                while cut > 0 && !line.is_char_boundary(cut) {
                    cut -= 1;
                }
                header.push_str(&line[..cut]);
                header.push_str("...\n");
            }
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
    let walk_deadline = Instant::now() + Duration::from_millis(budget_ms.max(4));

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

    let mut scored_files: Vec<(i32, String, PathBuf)> = files
        .into_iter()
        .map(|path| {
            let rel = path
                .strip_prefix(&canon_root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let score = if is_test_or_meta_rel(&rel)
                || GrammarId::from_path(&path) == GrammarId::PlainText
            {
                -10
            } else {
                path_role_score(&rel)
            };
            (score, rel, path)
        })
        .collect();
    scored_files.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

    let mut header = format!(
        "[olem L0 map] root={} toolchain={} files={}\n",
        canon_root.display(),
        toolchain,
        total_files
    );

    let has_primary_sources = scored_files.iter().any(|(_, rel, path)| {
        !is_test_or_meta_rel(rel)
            && GrammarId::from_path(path) != GrammarId::PlainText
            && !is_aux_or_archive_rel(rel)
    });

    let mut body_lines = Vec::new();
    let mut tail_files = Vec::new();
    let mut outlined_dirs: HashSet<String> = HashSet::new();
    let mut nested_leaf_counts: HashMap<String, usize> = HashMap::new();
    let sym_cap = if total_files <= 20 { 6 } else { 3 };
    let mut scanned = 0usize;
    let mut est_bytes = header.len();
    // Always grant at least 2 ms for lightweight symbol-header scanning on top-ranked source files.
    let scan_deadline = walk_deadline.max(Instant::now() + Duration::from_millis(2));

    for (_, rel, path) in scored_files {
        let grammar = GrammarId::from_path(&path);
        if !is_test_or_meta_rel(&rel)
            && grammar != GrammarId::PlainText
            && !(has_primary_sources && is_aux_or_archive_rel(&rel))
            && scanned < MAX_L0_FAST_OUTLINES
            && est_bytes < max_bytes
            && (scanned < 8 || Instant::now() < scan_deadline)
        {
            if should_cap_nested_leaf(&rel, &mut nested_leaf_counts) {
                tail_files.push(rel);
                continue;
            }
            if let Ok(content) = fs::read_to_string(&path) {
                let (line_count, syms) = scan_top_symbols_fast(&content, sym_cap);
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
        } else if Instant::now() >= scan_deadline {
            timed_out = true;
        }
        tail_files.push(rel);
    }

    if let Some(other_line) = format_l0_other_line(&tail_files, &outlined_dirs) {
        body_lines.push(other_line);
    }

    let mut truncated = timed_out;
    for line in body_lines {
        if header.len() + line.len() + 1 > max_bytes {
            if line.starts_with("  other: ") && max_bytes > header.len() + 20 {
                let avail = max_bytes - header.len() - 5;
                let mut cut = avail.min(line.len());
                while cut > 0 && !line.is_char_boundary(cut) {
                    cut -= 1;
                }
                header.push_str(&line[..cut]);
                header.push_str("...\n");
            }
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
    let mut walker = WalkBuilder::new(root);
    configure_repo_walker(&mut walker, root, root);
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
                | "bench-runs"
        )
    });

    for entry in walker.build().flatten() {
        if out.len() >= 5000
            || (out.len() >= MIN_COLD_L0_FILES
                && (out.len() & 31) == 0
                && Instant::now() >= *deadline)
        {
            *timed_out = true;
            break;
        }
        if entry.file_type().map(|ft| ft.is_file()).unwrap_or(false) {
            let path = entry.into_path();
            if !is_sensitive_path(&path) {
                out.push(path);
            }
        }
    }
}

fn scan_top_symbols_fast(content: &str, max_syms: usize) -> (usize, Vec<String>) {
    let mut line_count = 0usize;
    let mut syms = Vec::new();
    for (idx, raw_line) in content.lines().enumerate() {
        line_count = idx + 1;
        if syms.len() >= max_syms {
            continue;
        }
        let t = raw_line.trim_start();
        for (prefix, kind) in [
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
        ] {
            if let Some(rest) = t.strip_prefix(prefix) {
                let name: String = rest
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect();
                if !name.is_empty() {
                    syms.push(format!("{name}({kind} L{})", idx + 1));
                }
                break;
            }
        }
    }
    (line_count, syms)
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
    let deadline = Instant::now() + Duration::from_millis(6);
    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let mut base_hasher = blake3::Hasher::new();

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
    let mut file_budget = 2500usize;
    if stamp_walk_dir(
        &canon_root,
        &canon_root,
        0,
        &deadline,
        &mut file_budget,
        &mut full_hasher,
    ) {
        return Some(full_hasher.finalize().to_hex().to_string());
    }

    // 3. Large-repo fallback: hash directory mtimes (depth <= 3, max 256 dirs, <0.5ms)
    //    so adding/removing ANY untracked file still invalidates the L0 map immediately!
    let mut dir_budget = 256usize;
    stamp_walk_dirs_only(
        &canon_root,
        &canon_root,
        0,
        &mut dir_budget,
        &mut base_hasher,
    );
    Some(format!("partial:{}", base_hasher.finalize().to_hex()))
}

fn stamp_walk_dirs_only(
    root: &Path,
    cur: &Path,
    depth: usize,
    dir_budget: &mut usize,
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

    let Ok(rd) = fs::read_dir(cur) else {
        return;
    };
    let mut subdirs = Vec::new();
    for entry in rd.flatten() {
        let name = entry.file_name();
        let name_s = name.to_string_lossy();
        if matches!(
            name_s.as_ref(),
            ".git"
                | "target"
                | "node_modules"
                | ".agents"
                | ".claude"
                | ".olem-data"
                | "dist"
                | "build"
                | "bench-runs"
        ) {
            continue;
        }
        if entry.file_type().map(|ft| ft.is_dir()).unwrap_or(false) {
            subdirs.push(entry.path());
        }
    }
    subdirs.sort();
    for sd in subdirs {
        if *dir_budget == 0 {
            break;
        }
        stamp_walk_dirs_only(root, &sd, depth + 1, dir_budget, hasher);
    }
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

    let Ok(rd) = fs::read_dir(cur) else {
        return true;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        if *file_budget == 0 || Instant::now() >= *deadline {
            return false;
        }
        let name = entry.file_name();
        let name_s = name.to_string_lossy();
        if matches!(
            name_s.as_ref(),
            ".git"
                | "target"
                | "node_modules"
                | ".agents"
                | ".claude"
                | ".olem-data"
                | "dist"
                | "build"
                | "bench-runs"
        ) {
            continue;
        }
        let path = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_dir() {
            if !stamp_walk_dir(root, &path, depth + 1, deadline, file_budget, hasher) {
                return false;
            }
        } else if ft.is_file() && !is_sensitive_path(&path) {
            *file_budget -= 1;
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
}
