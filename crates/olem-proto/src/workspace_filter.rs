use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

/// VCS repository kind detected from metadata markers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VcsKind {
    Git,
    Svn,
    Hg,
    Jj,
    Bzr,
    Darcs,
    Pijul,
}

impl VcsKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Git => "git",
            Self::Svn => "svn",
            Self::Hg => "hg",
            Self::Jj => "jj",
            Self::Bzr => "bzr",
            Self::Darcs => "darcs",
            Self::Pijul => "pijul",
        }
    }
}

/// Unambiguous VCS metadata directories that must never be walked, indexed, watched, snapshotted, or edited.
pub const VCS_METADATA_DIRS: &[&str] = &[
    ".git", ".svn", ".hg", ".jj", ".bzr", "CVS", "_darcs", ".pijul", ".sl", ".repo", ".fossil",
];

/// Returns `true` if `name` is a VCS metadata directory name.
pub fn is_vcs_metadata_dir_name(name: &str) -> bool {
    VCS_METADATA_DIRS.contains(&name)
}

/// Returns `true` if `name` is an Olem internal state directory name.
pub fn is_olem_internal_dir_name(name: &str) -> bool {
    name == ".olem-data"
}

/// Returns `true` if `name` is a known AI-agent host configuration directory.
pub fn is_agent_host_dir_name(name: &str) -> bool {
    matches!(
        name,
        ".codex"
            | ".claude"
            | ".dsh"
            | ".pi"
            | ".agents"
            | ".cursor"
            | ".windsurf"
            | ".continue"
            | ".cline"
    )
}

/// Returns `true` if `name` is an editor workspace config directory that is skipped during default
/// walks (so it never pollutes search/L0/verify), while still allowing explicit `olem_apply` edits
/// when a user deliberately asks to modify editor settings.
pub fn is_editor_config_dir_name(name: &str) -> bool {
    matches!(name, ".vscode" | ".zed")
}

/// Detects the primary VCS marker directly inside `dir` (O(1) stat probes, zero recursion).
pub fn detect_vcs_kind(dir: &Path) -> Option<VcsKind> {
    if dir.join(".git").exists() {
        return Some(VcsKind::Git);
    }
    if dir.join(".svn").is_dir() {
        return Some(VcsKind::Svn);
    }
    if dir.join(".hg").is_dir() {
        return Some(VcsKind::Hg);
    }
    if dir.join(".jj").is_dir() {
        return Some(VcsKind::Jj);
    }
    if dir.join(".bzr").is_dir() {
        return Some(VcsKind::Bzr);
    }
    if dir.join("_darcs").is_dir() {
        return Some(VcsKind::Darcs);
    }
    if dir.join(".pijul").is_dir() {
        return Some(VcsKind::Pijul);
    }
    None
}

/// Returns `true` if `dir` directly contains any recognized VCS root marker.
pub fn has_any_vcs_marker(dir: &Path) -> bool {
    detect_vcs_kind(dir).is_some()
}

/// Returns `true` if `name` is an unambiguous tool/cache/venv/IDE-state/OS-metadata directory name
/// that never holds user-authored source code across standard ecosystems, and should also be
/// protected from accidental `olem_apply` edits.
pub fn is_unambiguous_non_editable_dir_name(name: &str) -> bool {
    matches!(
        name,
        // Python caches & virtualenvs
        "__pycache__"
            | ".venv"
            | ".pytest_cache"
            | ".mypy_cache"
            | ".ruff_cache"
            | ".tox"
            | ".nox"
            | ".hypothesis"
            | ".eggs"
            | ".uv"
            | ".pixi"
            | ".conda"
            | "htmlcov"
            | "__pypackages__"
            | ".pytype"
            | ".pyre"
            // JS / Frontend caches & generated output
            | ".next"
            | ".nuxt"
            | ".svelte-kit"
            | ".turbo"
            | ".parcel-cache"
            | ".angular"
            | ".vite"
            | ".pnpm-store"
            | ".nyc_output"
            // Build / JVM / Infra / Systems caches
            | ".gradle"
            | ".m2"
            | ".sbt"
            | ".nuget"
            | ".terraform"
            | ".terragrunt-cache"
            | ".serverless"
            | ".dart_tool"
            | ".stack-work"
            | ".cache"
            | "CMakeFiles"
            | "DerivedData"
            | "DerivedDataCache"
            // IDE state / local history metadata
            | ".vs"
            | ".vscode-test"
            | ".settings"
            | ".fleet"
            | ".obsidian"
            | ".history"
            // OS volume / archive metadata
            | "System Volume Information"
            | "$RECYCLE.BIN"
            | ".Spotlight-V100"
            | ".Trashes"
            | ".fseventsd"
            | "__MACOSX"
    ) || name.starts_with("cmake-build-")
        || name.starts_with(".aider.tags.cache")
        || name.ends_with(".egg-info")
}

/// Returns `true` if `name` is an unambiguous tool/cache/IDE directory name that must be pruned
/// during default repository walking (unless explicitly entered by `search_root`).
pub fn is_unambiguous_noise_dir_name(name: &str) -> bool {
    is_unambiguous_non_editable_dir_name(name) || is_editor_config_dir_name(name) || name == ".idea"
}

/// Returns `true` if `dir` contains a `CACHEDIR.TAG` marker file per the Cache Directory Tagging
/// Specification (<https://bford.info/cachedir/>).
#[inline]
pub fn has_cachedir_tag(dir: &Path) -> bool {
    dir.join("CACHEDIR.TAG").is_file()
}

#[inline]
fn ends_with_ignore_ascii_case(s: &str, suffix: &str) -> bool {
    s.len() >= suffix.len()
        && s.is_char_boundary(s.len() - suffix.len())
        && s[s.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
}

/// Returns `true` if `name` is an OS metadata file or live editor swap/autosave/lock/tilde
/// transient artifact that should be excluded from both search walks and verify snapshots.
pub fn is_os_or_editor_transient_file_name(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    // macOS AppleDouble resource fork (`._foo.rs`)
    if name.starts_with("._") && name.len() > 2 {
        return true;
    }
    // Emacs lockfile (`.#foo.rs`) and autosave (`#foo.rs#`)
    if (name.starts_with(".#") && name.len() > 2)
        || (name.starts_with('#') && name.ends_with('#') && name.len() > 2)
    {
        return true;
    }
    // Live editor swap / tilde backup suffixes
    if name.ends_with('~')
        || ends_with_ignore_ascii_case(name, ".swp")
        || ends_with_ignore_ascii_case(name, ".swo")
        || ends_with_ignore_ascii_case(name, ".swn")
    {
        return true;
    }
    // OS metadata files
    name.eq_ignore_ascii_case(".DS_Store")
        || name.eq_ignore_ascii_case("Thumbs.db")
        || name.eq_ignore_ascii_case("ehthumbs.db")
        || name.eq_ignore_ascii_case("desktop.ini")
        || name == "Icon\r"
}

/// Returns `true` if `name` is an OS metadata file or editor swap/autosave/backup artifact
/// that should never be indexed as source code during workspace walks.
pub fn is_junk_file_name(name: &str) -> bool {
    is_os_or_editor_transient_file_name(name)
        || ends_with_ignore_ascii_case(name, ".orig")
        || ends_with_ignore_ascii_case(name, ".bak")
}

/// Returns `true` if `name` is one of the ambiguous directory names that require O(1) fingerprint
/// probes (so normal source dirs incur zero ancestor-ignore lookups).
#[inline]
pub fn is_fingerprint_candidate_dir_name(name: &str) -> bool {
    matches!(
        name,
        "venv"
            | "virtualenv"
            | "env"
            | ".env"
            | "target"
            | "Pods"
            | "Library"
            | "Temp"
            | "Binaries"
            | "Intermediate"
            | "Saved"
            | "build"
            | "_build"
            | "dist"
            | "out"
            | "obj"
            | "bin"
            | "coverage"
    )
}

fn has_python_venv_markers(dir: &Path) -> bool {
    dir.join("pyvenv.cfg").is_file()
        || dir.join("bin").join("activate").is_file()
        || dir.join("Scripts").join("activate").is_file()
        || dir.join("Lib").join("site-packages").is_dir()
}

fn is_cargo_maven_or_sbt_target_dir(dir: &Path) -> bool {
    dir.parent().is_some_and(|p| {
        p.join("Cargo.toml").is_file()
            || p.join("pom.xml").is_file()
            || p.join("build.sbt").is_file()
    }) || dir.join(".rustc_info.json").is_file()
        || dir.join("maven-status").is_dir()
        || dir.join("maven-archiver").is_dir()
}

fn is_high_confidence_underscore_build_dir(dir: &Path) -> bool {
    dir.parent().is_some_and(|p| {
        p.join("mix.exs").is_file()
            || p.join("dune-project").is_file()
            || p.join("dune-workspace").is_file()
            || p.join("dune").is_file()
            || p.join("rebar.config").is_file()
            || p.join("conf.py").is_file()
    }) || dir.join("meson-private").is_dir()
        || dir.join("build.ninja").is_file()
        || dir.join("CMakeCache.txt").is_file()
        || dir.join("doctrees").is_dir()
}

fn is_js_ts_project_dir(p: &Path) -> bool {
    p.join("package.json").is_file()
        || p.join("tsconfig.json").is_file()
        || p.join("vite.config.ts").is_file()
        || p.join("vite.config.js").is_file()
        || p.join("vite.config.mts").is_file()
        || p.join("vite.config.mjs").is_file()
}

fn has_any_project_manifest(p: &Path) -> bool {
    is_js_ts_project_dir(p)
        || p.join("Cargo.toml").is_file()
        || p.join("CMakeLists.txt").is_file()
        || p.join("Makefile").is_file()
        || p.join("GNUmakefile").is_file()
        || p.join("meson.build").is_file()
        || p.join("build.zig").is_file()
        || p.join("Package.swift").is_file()
        || p.join("binding.gyp").is_file()
        || p.join("go.mod").is_file()
        || p.join("pom.xml").is_file()
        || p.join("build.gradle").is_file()
        || p.join("build.gradle.kts").is_file()
        || p.join("pyproject.toml").is_file()
        || p.join("setup.py").is_file()
        || p.join("setup.cfg").is_file()
        || p.join("pubspec.yaml").is_file()
        || p.join("composer.json").is_file()
        || p.join("Trunk.toml").is_file()
}

fn dir_has_js_ts_build_output_layout(dir: &Path) -> bool {
    // A lone `index.js` / `assets/` / `server/` is just as typical for a tracked build-script
    // dir, so only unambiguous bundler/tsc layouts count here; everything else needs compiled
    // artifacts (maps, declarations, build info) from the peek below.
    let output_format_dirs = ["esm", "cjs", "umd", "types"]
        .iter()
        .filter(|d| dir.join(d).is_dir())
        .count();
    if dir.join("index.html").is_file()
        || dir.join("static").is_dir()
        || dir.join("chunks").is_dir()
        || dir.join("index.d.ts").is_file()
        || (dir.join("server").is_dir() && dir.join("client").is_dir())
        || output_format_dirs >= 2
    {
        return true;
    }
    // Bounded O(1) peek (<=32 direct entries) to recognize tsc/bundler outputs such as
    // `build/app.d.ts`, `build/app.js.map`, or `build/pkgNNN/index.{ts,js,d.ts}`, while
    // leaving Electron packaging dirs (`build/entitlements.mac.plist`) and custom build
    // scripts (`build/webpack.config.js`, `build/scripts/`) untouched.
    let Ok(rd) = fs::read_dir(dir) else {
        return false;
    };
    let mut has_compiled_artifact = false;
    let (mut compiled_entry_subdirs, mut plain_entry_subdirs) = (0usize, 0usize);
    for entry in rd.flatten().take(32) {
        let fname_os = entry.file_name();
        let fname = fname_os.to_string_lossy();
        let is_dir = entry.file_type().is_ok_and(|ft| ft.is_dir());
        if !is_dir {
            if fname.starts_with("entitlements")
                || ends_with_ignore_ascii_case(&fname, ".plist")
                || ends_with_ignore_ascii_case(&fname, ".icns")
                || ends_with_ignore_ascii_case(&fname, ".ico")
                || ends_with_ignore_ascii_case(&fname, ".nsh")
            {
                return false;
            }
            if ends_with_ignore_ascii_case(&fname, ".d.ts")
                || ends_with_ignore_ascii_case(&fname, ".d.mts")
                || ends_with_ignore_ascii_case(&fname, ".d.cts")
                || ends_with_ignore_ascii_case(&fname, ".js.map")
                || ends_with_ignore_ascii_case(&fname, ".mjs.map")
                || ends_with_ignore_ascii_case(&fname, ".cjs.map")
                || ends_with_ignore_ascii_case(&fname, ".css.map")
                || ends_with_ignore_ascii_case(&fname, ".tsbuildinfo")
                || ends_with_ignore_ascii_case(&fname, ".min.js")
                || ends_with_ignore_ascii_case(&fname, ".min.css")
                || ends_with_ignore_ascii_case(&fname, ".bundle.js")
            {
                has_compiled_artifact = true;
            }
        } else if !matches!(
            fname.as_ref(),
            "scripts"
                | "config"
                | "configs"
                | "docker"
                | "ci"
                | "tools"
                | "icons"
                | "resources"
                | "dmg"
                | "nsis"
        ) {
            let sub = entry.path();
            if sub.join("index.d.ts").is_file()
                || sub.join("index.js.map").is_file()
                || sub.join("index.mjs.map").is_file()
            {
                compiled_entry_subdirs += 1;
            } else if [
                "index.js",
                "index.mjs",
                "index.cjs",
                "index.ts",
                "index.tsx",
            ]
            .iter()
            .any(|f| sub.join(f).is_file())
            {
                plain_entry_subdirs += 1;
            }
        }
    }
    // Plain `index.*` entry subdirs only count in bulk (generated per-package outputs), so a
    // handful of hand-written `build/<tool>/index.js` scripts stays editable.
    has_compiled_artifact || compiled_entry_subdirs >= 2 || plain_entry_subdirs >= 8
}

fn is_high_confidence_unreal_dir(dir: &Path) -> bool {
    dir.parent()
        .is_some_and(|p| p.join("Config").join("DefaultEngine.ini").is_file())
}

fn is_high_confidence_build_dir(dir: &Path) -> bool {
    dir.join("CMakeCache.txt").is_file()
        || dir.join("CMakeFiles").is_dir()
        || dir.join("build.ninja").is_file()
        || dir.join("compile_commands.json").is_file()
        || dir.join("meson-private").is_dir()
        || dir.join("classes").is_dir()
        || dir.join("libs").is_dir()
        || dir.join("generated").is_dir()
        || dir.join("intermediates").is_dir()
        || dir.join("outputs").is_dir()
        || dir.join("tmp").is_dir()
        || dir.join("asset-manifest.json").is_file()
        || ((dir.join("debug").is_dir()
            || dir.join("release").is_dir()
            || dir.join("Debug").is_dir()
            || dir.join("Release").is_dir())
            && !dir.join("mod.rs").is_file()
            && !dir.join("__init__.py").is_file()
            && dir
                .parent()
                .is_some_and(|p| has_any_project_manifest(p) || has_any_vcs_marker(p)))
        || dir.parent().is_some_and(|p| {
            p.join("build.gradle").is_file()
                || p.join("build.gradle.kts").is_file()
                || p.join("pubspec.yaml").is_file()
        })
        || (dir.parent().is_some_and(is_js_ts_project_dir) && dir_has_js_ts_build_output_layout(dir))
        || (dir
            .parent()
            .is_some_and(|p| p.join("pyproject.toml").is_file() || p.join("setup.py").is_file())
            && (dir.join("lib").is_dir()
                || dir.join("bdist").is_dir()
                || dir.join("temp").is_dir()))
}

/// Bounded (<=32 direct entries) peek for release/bundle artifacts (archives, installers,
/// compiled web bundles, goreleaser `artifacts.json`/`metadata.json`), so `dist/` dirs holding
/// only tracked packaging scripts (`dist/debian/`, `dist/install.sh`) are not misclassified.
fn dir_has_dist_artifacts(dir: &Path) -> bool {
    const ARTIFACT_SUFFIXES: &[&str] = &[
        ".tar.gz",
        ".tgz",
        ".tar.xz",
        ".tar.zst",
        ".zip",
        ".whl",
        ".deb",
        ".rpm",
        ".apk",
        ".dmg",
        ".pkg",
        ".msi",
        ".exe",
        ".appimage",
        ".jar",
        ".war",
        ".wasm",
        ".js",
        ".mjs",
        ".cjs",
        ".css",
        ".map",
        ".html",
        ".sha256",
        ".sha256sum",
    ];
    let Ok(rd) = fs::read_dir(dir) else {
        return false;
    };
    rd.flatten().take(32).any(|entry| {
        let fname_os = entry.file_name();
        let fname = fname_os.to_string_lossy();
        matches!(
            fname.as_ref(),
            "artifacts.json" | "metadata.json" | "checksums.txt" | "SHA256SUMS"
        ) || (entry.file_type().is_ok_and(|ft| ft.is_file())
            && ARTIFACT_SUFFIXES
                .iter()
                .any(|sfx| ends_with_ignore_ascii_case(&fname, sfx)))
    })
}

fn is_high_confidence_dist_dir(dir: &Path) -> bool {
    if dir.join("index.html").is_file() || dir.join("asset-manifest.json").is_file() {
        return true;
    }
    let Some(p) = dir.parent() else {
        return false;
    };
    // Ecosystems where `dist/` is the canonical build/packaging output.
    if is_js_ts_project_dir(p)
        || p.join("pyproject.toml").is_file()
        || p.join("setup.py").is_file()
        || p.join("setup.cfg").is_file()
        || p.join("Trunk.toml").is_file()
    {
        return true;
    }
    // Elsewhere `dist/` is a common output (goreleaser, CPack, ...) but also a common home for
    // tracked packaging scripts, so additionally require artifact evidence inside it.
    (p.join("Cargo.toml").is_file()
        || p.join("go.mod").is_file()
        || p.join("CMakeLists.txt").is_file()
        || p.join("pom.xml").is_file()
        || p.join("build.gradle").is_file()
        || p.join("build.gradle.kts").is_file()
        || p.join("composer.json").is_file()
        || p.join("pubspec.yaml").is_file())
        && dir_has_dist_artifacts(dir)
}

fn is_high_confidence_out_dir(dir: &Path) -> bool {
    dir.join("production").is_dir()
        || dir.join("build.ninja").is_file()
        || dir.join("args.gn").is_file()
        || ((dir.join("Debug").is_dir()
            || dir.join("Release").is_dir()
            || dir.join("Default").is_dir())
            && dir
                .parent()
                .is_some_and(|p| has_any_project_manifest(p) || has_any_vcs_marker(p)))
        || dir.parent().is_some_and(|p| {
            is_js_ts_project_dir(p)
                || p.join("pom.xml").is_file()
                || p.join("build.gradle").is_file()
                || p.join("build.gradle.kts").is_file()
                || p.join("foundry.toml").is_file()
                || p.join("next.config.js").is_file()
                || p.join("next.config.mjs").is_file()
                || p.join("next.config.ts").is_file()
        })
}

fn is_high_confidence_obj_dir(dir: &Path) -> bool {
    dir.join("Debug").is_dir()
        || dir.join("Release").is_dir()
        || dir.join("debug").is_dir()
        || dir.join("release").is_dir()
        || dir.join("project.assets.json").is_file()
}

fn is_high_confidence_dotnet_bin_dir(dir: &Path) -> bool {
    (dir.join("Debug").is_dir() || dir.join("Release").is_dir())
        && dir.parent().is_some_and(|p| p.join("obj").is_dir())
}

fn is_high_confidence_coverage_dir(dir: &Path) -> bool {
    dir.join("lcov.info").is_file()
        || dir.join("coverage-final.json").is_file()
        || dir.join("index.html").is_file()
        || dir.join("clover.xml").is_file()
        || dir.join("cobertura-coverage.xml").is_file()
        || dir.join("lcov-report").is_dir()
}

/// Returns `true` if `dir` (with basename `name`) matches a high-confidence generated/cache/venv/
/// build artifact fingerprint (or contains `CACHEDIR.TAG`).
///
/// High-confidence fingerprints ALWAYS apply regardless of whether `.gitignore` contains unrelated
/// rules, and are shared by both walk pruning and `olem_apply` edit protection.
pub fn is_high_confidence_fingerprint_noise_dir(dir: &Path, name: &str) -> bool {
    if has_cachedir_tag(dir) {
        return true;
    }
    match name {
        "venv" | "virtualenv" | "env" | ".env" => has_python_venv_markers(dir),
        "target" => is_cargo_maven_or_sbt_target_dir(dir),
        "Pods" => {
            dir.join("Manifest.lock").is_file()
                || dir.parent().is_some_and(|p| p.join("Podfile").is_file())
        }
        "Library" | "Temp" => dir
            .parent()
            .is_some_and(|p| p.join("ProjectSettings").is_dir()),
        "Binaries" | "Intermediate" | "Saved" => is_high_confidence_unreal_dir(dir),
        "build" => is_high_confidence_build_dir(dir),
        "_build" => is_high_confidence_underscore_build_dir(dir),
        "dist" => is_high_confidence_dist_dir(dir),
        "out" => is_high_confidence_out_dir(dir),
        "obj" => is_high_confidence_obj_dir(dir),
        "bin" => is_high_confidence_dotnet_bin_dir(dir),
        "coverage" => is_high_confidence_coverage_dir(dir),
        _ => false,
    }
}

/// Returns `true` if `dir` (with basename `name`) matches a verified generated/cache/venv/build
/// artifact fingerprint (or contains `CACHEDIR.TAG`).
///
/// High-confidence fingerprints always apply regardless of `has_gitignore_coverage`; only weak
/// fallback heuristics (such as `venv/` without `pyvenv.cfg` or `_build/dev` without `mix.exs`)
/// are gated on `!has_gitignore_coverage`.
///
/// Legitimate tracked source directories (such as `src/target/`, `src/bin/`, `build/scripts/`,
/// `electron_app/build/`, `env/config.rs`, or `Lib/venv/__init__.py`) are never pruned.
pub fn is_fingerprint_noise_dir(dir: &Path, name: &str, has_gitignore_coverage: bool) -> bool {
    if is_high_confidence_fingerprint_noise_dir(dir, name) {
        return true;
    }
    if has_gitignore_coverage {
        return false;
    }
    match name {
        "venv" | "virtualenv" => {
            !dir.join("__init__.py").is_file()
                && (dir.join("lib").is_dir()
                    || dir.join("bin").is_dir()
                    || dir.join("Scripts").is_dir())
        }
        "Binaries" | "Intermediate" | "Saved" => dir
            .parent()
            .is_some_and(|p| p.join("Source").is_dir() && p.join("Content").is_dir()),
        "_build" => {
            dir.join("default").is_dir()
                || dir.join("dev").is_dir()
                || dir.join("prod").is_dir()
                || dir.join("html").is_dir()
        }
        _ => false,
    }
}

/// Returns `true` if `path` is a regular file containing at least one non-empty, non-comment rule.
fn file_has_ignore_rules(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() || meta.len() == 0 {
        return false;
    }
    let Ok(mut f) = fs::File::open(path) else {
        return false;
    };
    let mut buf = [0u8; 8192];
    let Ok(n) = f.read(&mut buf) else {
        return false;
    };
    let text = String::from_utf8_lossy(&buf[..n]);
    text.lines().any(|line| {
        let trimmed = line.trim();
        !trimmed.is_empty() && !trimmed.starts_with('#')
    })
}

fn dir_has_active_ignore_file(dir: &Path) -> bool {
    file_has_ignore_rules(&dir.join(".gitignore"))
        || file_has_ignore_rules(&dir.join(".ignore"))
        || (dir.join(".git").is_dir() && file_has_ignore_rules(&dir.join(".git/info/exclude")))
}

/// Returns `true` if `canon_root` directly contains a non-empty `.gitignore`, `.ignore`, or
/// `.git/info/exclude` with at least one active (non-comment) rule.
pub fn root_has_gitignore_coverage(canon_root: &Path) -> bool {
    dir_has_active_ignore_file(canon_root)
}

/// Returns `true` if `dir` or any of its ancestors up to `stop_root` (inclusive) contains an
/// active (non-empty, non-comment) `.gitignore`, `.ignore`, or `.git/info/exclude` file.
pub fn subtree_has_gitignore_coverage(dir: &Path, stop_root: &Path) -> bool {
    let mut cur = Some(dir);
    while let Some(d) = cur {
        if dir_has_active_ignore_file(d) {
            return true;
        }
        if d == stop_root {
            break;
        }
        cur = d.parent();
    }
    false
}

/// Candidate user-level global gitignore paths, highest priority first.
pub fn resolve_global_gitignore_candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.trim().is_empty()
    {
        out.push(PathBuf::from(xdg).join("git/ignore"));
    }
    if let Some(h) = crate::git::user_home_dir() {
        for rel in [".config/git/ignore", ".gitignore_global"] {
            let cand = h.join(rel);
            if !out.contains(&cand) {
                out.push(cand);
            }
        }
    }
    out
}

/// Resolves the first existing user-level global gitignore file (if any).
pub fn resolve_global_gitignore() -> Option<PathBuf> {
    resolve_global_gitignore_candidates()
        .into_iter()
        .find(|p| p.is_file())
}

/// Merged `[ignore]` configuration loaded from user-level `~/.config/olem/config.toml` and
/// project-level `<repo>/.olem/config.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkspaceIgnoreConfig {
    /// Directory names (e.g. `"generated"`) or repo-relative directory paths (e.g. `"vendor/sdk"`).
    pub extra_dirs: Vec<String>,
    /// Gitignore-style patterns (e.g. `"*.pb.go"`, `"docs/generated/**"`).
    pub extra_patterns: Vec<String>,
    /// Candidate config paths checked while loading (for walk-cache invalidation).
    pub watched_config_paths: Vec<PathBuf>,
}

impl WorkspaceIgnoreConfig {
    pub fn is_empty(&self) -> bool {
        self.extra_dirs.is_empty() && self.extra_patterns.is_empty()
    }

    /// Returns `true` if `dir` (with basename `name`) matches an entry in `extra_dirs`.
    pub fn matches_dir(&self, canon_root: &Path, dir: &Path, name: &str) -> bool {
        if self.extra_dirs.is_empty() {
            return false;
        }
        let mut rel_cached: Option<String> = None;
        for entry in &self.extra_dirs {
            if !entry.contains('/') {
                if entry == name {
                    return true;
                }
            } else {
                let rel = rel_cached.get_or_insert_with(|| {
                    dir.strip_prefix(canon_root)
                        .ok()
                        .map(|p| p.to_string_lossy().replace('\\', "/"))
                        .unwrap_or_default()
                });
                if !rel.is_empty() && rel == entry {
                    return true;
                }
            }
        }
        false
    }

    fn explicitly_enters_extra_dir(
        &self,
        canon_root: &Path,
        search_root: &Path,
        dir: &Path,
        name: &str,
    ) -> bool {
        if rel_path_explicitly_enters(canon_root, search_root, name) {
            return true;
        }
        if let (Some(s_rel), Some(d_rel)) = (
            crate::git::strip_prefix_platform(search_root, canon_root),
            crate::git::strip_prefix_platform(dir, canon_root),
        ) {
            return !s_rel.as_os_str().is_empty() && s_rel.starts_with(&d_rel);
        }
        false
    }
}

fn normalize_extra_dir_entry(raw: &str) -> Option<String> {
    let mut s = raw.trim().replace('\\', "/");
    while let Some(stripped) = s.strip_prefix("./") {
        s = stripped.to_string();
    }
    let s = s.trim_matches('/');
    if s.is_empty() || s == "." || s == ".." {
        None
    } else {
        Some(s.to_string())
    }
}

fn strip_toml_line_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '#' => return &line[..idx],
                _ => {}
            }
        }
    }
    line
}

fn parse_toml_string_array_items(buf: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = buf.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                let mut item = String::new();
                while let Some(c) = chars.next() {
                    if c == '\\' {
                        if let Some(esc) = chars.next() {
                            match esc {
                                'n' => item.push('\n'),
                                'r' => item.push('\r'),
                                't' => item.push('\t'),
                                '\\' => item.push('\\'),
                                '"' => item.push('"'),
                                other => {
                                    item.push('\\');
                                    item.push(other);
                                }
                            }
                        }
                    } else if c == '"' {
                        break;
                    } else {
                        item.push(c);
                    }
                }
                out.push(item);
            }
            '\'' => {
                let mut item = String::new();
                for c in chars.by_ref() {
                    if c == '\'' {
                        break;
                    }
                    item.push(c);
                }
                out.push(item);
            }
            _ => {}
        }
    }
    out
}

fn array_has_closing_bracket(segment: &str) -> bool {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for ch in segment.chars() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                ']' => return true,
                _ => {}
            }
        }
    }
    false
}

fn parse_ignore_section(raw: &str, out: &mut WorkspaceIgnoreConfig) {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum PendingKey {
        ExtraDirs,
        ExtraPatterns,
    }

    let mut in_ignore = false;
    let mut pending: Option<(PendingKey, String)> = None;

    let push_items = |key: PendingKey, buf: &str, cfg: &mut WorkspaceIgnoreConfig| {
        for item in parse_toml_string_array_items(buf) {
            match key {
                PendingKey::ExtraDirs => {
                    if let Some(norm) = normalize_extra_dir_entry(&item)
                        && !cfg.extra_dirs.contains(&norm)
                    {
                        cfg.extra_dirs.push(norm);
                    }
                }
                PendingKey::ExtraPatterns => {
                    let trimmed = item.trim();
                    if !trimmed.is_empty() && !cfg.extra_patterns.iter().any(|p| p == trimmed) {
                        cfg.extra_patterns.push(trimmed.to_string());
                    }
                }
            }
        }
    };

    for line in raw.lines() {
        let cleaned = strip_toml_line_comment(line).trim();
        if cleaned.is_empty() {
            continue;
        }
        if let Some((key, mut buf)) = pending.take() {
            buf.push('\n');
            buf.push_str(cleaned);
            if array_has_closing_bracket(cleaned) {
                push_items(key, &buf, out);
            } else {
                pending = Some((key, buf));
            }
            continue;
        }
        if cleaned.starts_with('[') && cleaned.ends_with(']') {
            in_ignore = cleaned[1..cleaned.len() - 1].trim() == "ignore";
            continue;
        }
        if !in_ignore {
            continue;
        }
        let Some((k, v)) = cleaned.split_once('=') else {
            continue;
        };
        let key = match k.trim() {
            "extra_dirs" => PendingKey::ExtraDirs,
            "extra_patterns" => PendingKey::ExtraPatterns,
            _ => continue,
        };
        let val = v.trim();
        if let Some(after_open) = val.strip_prefix('[') {
            if array_has_closing_bracket(after_open) {
                push_items(key, after_open, out);
            } else {
                pending = Some((key, after_open.to_string()));
            }
        }
    }
}

/// Loads merged `[ignore]` rules from an explicit list of config file paths.
pub fn load_workspace_ignore_config_from_paths(paths: &[PathBuf]) -> WorkspaceIgnoreConfig {
    let mut cfg = WorkspaceIgnoreConfig {
        watched_config_paths: paths.to_vec(),
        ..Default::default()
    };
    for p in paths {
        if let Ok(raw) = fs::read_to_string(p) {
            parse_ignore_section(&raw, &mut cfg);
        }
    }
    cfg
}

/// Loads merged `[ignore]` rules from user-level `~/.config/olem/config.toml` candidates and
/// project-level `<canon_root>/.olem/config.toml`.
pub fn load_workspace_ignore_config(canon_root: &Path) -> WorkspaceIgnoreConfig {
    let mut paths = crate::user_config_candidates();
    let repo_cfg = canon_root.join(".olem/config.toml");
    if !paths.contains(&repo_cfg) {
        paths.push(repo_cfg);
    }
    load_workspace_ignore_config_from_paths(&paths)
}

/// Returns `true` if `search_root` explicitly enters a path component named `dir_name`.
pub fn path_explicitly_enters(search_root: &Path, dir_name: &str) -> bool {
    search_root
        .components()
        .any(|c| c.as_os_str() == dir_name)
}

/// Returns `true` if the workspace-relative portion of `search_root` inside `canon_root`
/// explicitly enters a component named `dir_name` (ignoring ancestor directories outside
/// `canon_root`, such as `~/.cursor/worktrees/<repo>`).
pub fn rel_path_explicitly_enters(canon_root: &Path, search_root: &Path, dir_name: &str) -> bool {
    let Some(rel) = crate::git::strip_prefix_platform(search_root, canon_root) else {
        return false;
    };
    rel.components().any(|c| c.as_os_str() == dir_name)
}

/// Returns `true` if `dir` (with basename `name`) should be pruned during repository walking.
///
/// - VCS metadata directories (`.git`, `.svn`, `.hg`, `.jj`, `CVS`, ...) and `.olem-data` are ALWAYS pruned.
/// - `node_modules`, agent host dirs, unambiguous tool/IDE caches, `CACHEDIR.TAG` directories,
///   and fingerprint-verified build/venv dirs are pruned unless `search_root` explicitly targets
///   a path inside that component.
pub fn should_prune_walk_dir(
    dir: &Path,
    name: &str,
    search_root: &Path,
    has_gitignore_coverage: bool,
) -> bool {
    if is_vcs_metadata_dir_name(name) || is_olem_internal_dir_name(name) {
        return true;
    }
    if name == "node_modules"
        || is_agent_host_dir_name(name)
        || is_unambiguous_noise_dir_name(name)
    {
        return !path_explicitly_enters(search_root, name);
    }
    if has_cachedir_tag(dir) {
        return !path_explicitly_enters(search_root, name);
    }
    if is_fingerprint_candidate_dir_name(name)
        && is_fingerprint_noise_dir(dir, name, has_gitignore_coverage)
    {
        return !path_explicitly_enters(search_root, name);
    }
    false
}

/// Unified directory pruning predicate shared across explore, L0 map, verify snapshot, test
/// discovery, and subrepo walkers.
///
/// Defers ancestor `.gitignore` probing until `name` matches the small fingerprint-candidate set,
/// so normal source directories incur zero ancestor-stat overhead.
pub fn should_prune_walk_dir_with_config(
    canon_root: &Path,
    dir: &Path,
    name: &str,
    search_root: &Path,
    has_root_gi: bool,
    extra_ignore: Option<&WorkspaceIgnoreConfig>,
) -> bool {
    if is_vcs_metadata_dir_name(name) || is_olem_internal_dir_name(name) {
        return true;
    }
    if name == "node_modules"
        || is_agent_host_dir_name(name)
        || is_unambiguous_noise_dir_name(name)
    {
        return !rel_path_explicitly_enters(canon_root, search_root, name);
    }
    if let Some(cfg) = extra_ignore
        && cfg.matches_dir(canon_root, dir, name)
    {
        return !cfg.explicitly_enters_extra_dir(canon_root, search_root, dir, name);
    }
    if has_cachedir_tag(dir) {
        return !rel_path_explicitly_enters(canon_root, search_root, name);
    }
    if is_fingerprint_candidate_dir_name(name) {
        let has_gi = has_root_gi
            || dir
                .parent()
                .is_some_and(|p| subtree_has_gitignore_coverage(p, canon_root));
        if is_fingerprint_noise_dir(dir, name, has_gi) {
            return !rel_path_explicitly_enters(canon_root, search_root, name);
        }
    }
    false
}

/// Unified entry pruning predicate for both directories and files during workspace walks.
///
/// Non-directory OS/editor junk files (`.DS_Store`, `Thumbs.db`, `*~`, `*.swp`, `*.orig`, `*.bak`,
/// `.#*`, `#*#`) are pruned unless they are sensitive credential files (so `.env.bak` is still
/// routed to redaction accounting).
pub fn should_prune_walk_entry(
    canon_root: &Path,
    path: &Path,
    name: &str,
    is_dir: bool,
    search_root: &Path,
    has_root_gi: bool,
    extra_ignore: Option<&WorkspaceIgnoreConfig>,
) -> bool {
    if is_dir {
        should_prune_walk_dir_with_config(
            canon_root,
            path,
            name,
            search_root,
            has_root_gi,
            extra_ignore,
        )
    } else {
        is_junk_file_name(name) && !crate::sensitive::is_sensitive_path(path)
    }
}

/// Entry pruning predicate for `olem_verify` snapshots: shares the exact same directory pruning
/// as `should_prune_walk_entry`, while only excluding OS/editor transient files (preserving
/// non-Git `*.orig` / `*.bak` test fixtures unless ignored by `.gitignore`/`.ignore`).
pub fn should_prune_verify_snapshot_entry(
    canon_root: &Path,
    path: &Path,
    name: &str,
    is_dir: bool,
    search_root: &Path,
    has_root_gi: bool,
    extra_ignore: Option<&WorkspaceIgnoreConfig>,
) -> bool {
    if is_dir {
        should_prune_walk_dir_with_config(
            canon_root,
            path,
            name,
            search_root,
            has_root_gi,
            extra_ignore,
        )
    } else {
        is_os_or_editor_transient_file_name(name) && !crate::sensitive::is_sensitive_path(path)
    }
}

/// Returns the workspace-relative directory path of the first protected non-source ancestor
/// directory inside `canon_root` that `olem_apply` must refuse to modify (e.g. `.git`, `.svn`,
/// `.olem`, `.idea/workspace.xml`, `.venv`, `node_modules`, `<Cargo.toml>/target`, any
/// `CACHEDIR.TAG` dir, or `[ignore] extra_dirs`), or `None` if `abs_path` is editable.
pub fn protected_edit_ancestor_dir(
    canon_root: &Path,
    abs_path: &Path,
    extra_ignore: Option<&WorkspaceIgnoreConfig>,
) -> Option<String> {
    let rel = abs_path.strip_prefix(canon_root).ok()?;
    let rel_parent = rel.parent()?;
    let comps: Vec<&std::ffi::OsStr> = rel_parent
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s),
            _ => None,
        })
        .collect();
    let mut cur = canon_root.to_path_buf();
    let mut rel_parts: Vec<String> = Vec::new();
    for (idx, os_name) in comps.iter().enumerate() {
        let name = os_name.to_string_lossy();
        cur.push(os_name);
        rel_parts.push(name.as_ref().to_string());

        let blocked = is_vcs_metadata_dir_name(name.as_ref())
            || is_olem_internal_dir_name(name.as_ref())
            || name.as_ref() == ".olem"
            || name.as_ref() == "node_modules"
            || is_unambiguous_non_editable_dir_name(name.as_ref())
            || extra_ignore.is_some_and(|cfg| cfg.matches_dir(canon_root, &cur, name.as_ref()))
            || has_cachedir_tag(&cur)
            || if name.as_ref() == ".idea" {
                !matches!(
                    comps.get(idx + 1).and_then(|s| s.to_str()),
                    Some("runConfigurations" | "codeStyles" | "inspectionProfiles" | "scopes")
                )
            } else {
                is_fingerprint_candidate_dir_name(name.as_ref())
                    && is_high_confidence_fingerprint_noise_dir(&cur, name.as_ref())
            };

        if blocked {
            return Some(rel_parts.join("/"));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vcs_and_unambiguous_noise_dirs_are_pruned() {
        let tmp = tempfile::tempdir().unwrap();
        for name in [
            ".git", ".svn", ".hg", ".jj", ".bzr", "CVS", "_darcs", ".pijul", ".sl", ".repo",
        ] {
            let d = tmp.path().join(name);
            fs::create_dir_all(&d).unwrap();
            assert!(should_prune_walk_dir(&d, name, tmp.path(), true));
        }
        for name in [
            "__pycache__",
            ".venv",
            ".pytest_cache",
            ".mypy_cache",
            ".ruff_cache",
            ".eggs",
            ".uv",
            ".pixi",
            ".conda",
            "htmlcov",
            ".gradle",
            ".m2",
            ".sbt",
            ".nuget",
            ".terraform",
            ".terragrunt-cache",
            ".next",
            ".nuxt",
            ".angular",
            ".cache",
            ".stack-work",
            "CMakeFiles",
            "DerivedData",
            "cmake-build-debug",
            "foo.egg-info",
            ".idea",
            ".vscode",
            ".vs",
            ".settings",
            ".fleet",
            ".zed",
            ".obsidian",
            ".history",
            ".cursor",
            ".windsurf",
            ".aider.tags.cache.v4",
        ] {
            let d = tmp.path().join(name);
            fs::create_dir_all(&d).unwrap();
            assert!(
                should_prune_walk_dir(&d, name, tmp.path(), false),
                "expected {name} to be pruned"
            );
            // Explicit search path targeting the directory must be allowed.
            assert!(
                !should_prune_walk_dir(&d, name, &d, false),
                "explicit search into {name} should be allowed"
            );
        }
    }

    #[test]
    fn cachedir_tag_prunes_any_directory_name() {
        let tmp = tempfile::tempdir().unwrap();
        let custom = tmp.path().join("my_custom_cache");
        fs::create_dir_all(&custom).unwrap();
        assert!(!should_prune_walk_dir_with_config(
            tmp.path(),
            &custom,
            "my_custom_cache",
            tmp.path(),
            true,
            None,
        ));
        fs::write(
            custom.join("CACHEDIR.TAG"),
            "Signature: 8a477f597d28d172789f06886806bc55\n",
        )
        .unwrap();
        assert!(should_prune_walk_dir_with_config(
            tmp.path(),
            &custom,
            "my_custom_cache",
            tmp.path(),
            true,
            None,
        ));
    }

    #[test]
    fn fingerprint_pruning_avoids_false_positives_on_source_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();

        // Legitimate source dirs named `build/`, `_build/`, `env/`, `src/target/debug/`, `src/bin/`, `Library/`
        let build_scripts = root.join("build");
        fs::create_dir_all(&build_scripts).unwrap();
        fs::write(build_scripts.join("deploy.sh"), "#!/bin/sh\n").unwrap();
        assert!(!is_fingerprint_noise_dir(&build_scripts, "build", false));

        // Electron-style `package.json` + `build/entitlements.mac.plist` must NOT be pruned
        let electron_root = root.join("electron_app");
        fs::create_dir_all(electron_root.join("build")).unwrap();
        fs::write(electron_root.join("package.json"), "{}").unwrap();
        fs::write(
            electron_root.join("build/entitlements.mac.plist"),
            "<plist/>",
        )
        .unwrap();
        assert!(!is_fingerprint_noise_dir(
            &electron_root.join("build"),
            "build",
            false
        ));
        // Frontend output `build/index.html` next to `package.json` IS pruned
        fs::write(electron_root.join("build/index.html"), "<html></html>").unwrap();
        assert!(is_fingerprint_noise_dir(
            &electron_root.join("build"),
            "build",
            false
        ));

        // Custom `_build/deploy.sh` is NOT pruned; Elixir `mix.exs` + `_build/dev` IS pruned
        let custom_ubuild = root.join("custom_proj/_build");
        fs::create_dir_all(&custom_ubuild).unwrap();
        fs::write(custom_ubuild.join("deploy.sh"), "#!/bin/sh\n").unwrap();
        assert!(!is_fingerprint_noise_dir(&custom_ubuild, "_build", false));
        let mix_root = root.join("mix_proj");
        fs::create_dir_all(mix_root.join("_build/dev")).unwrap();
        fs::write(mix_root.join("mix.exs"), "defmodule M do end\n").unwrap();
        assert!(is_fingerprint_noise_dir(
            &mix_root.join("_build"),
            "_build",
            true
        ));

        let env_src = root.join("env");
        fs::create_dir_all(&env_src).unwrap();
        fs::write(env_src.join("config.rs"), "pub fn load() {}\n").unwrap();
        assert!(!is_fingerprint_noise_dir(&env_src, "env", false));

        // Compiler source module `src/target/debug/mod.rs` (no Cargo.toml / .rustc_info.json) must NOT be pruned
        let src_target = root.join("src").join("target");
        fs::create_dir_all(src_target.join("debug")).unwrap();
        fs::write(src_target.join("mod.rs"), "pub fn x() {}\n").unwrap();
        fs::write(src_target.join("debug/mod.rs"), "pub fn dbg() {}\n").unwrap();
        assert!(!is_fingerprint_noise_dir(&src_target, "target", false));

        // Standalone Cargo target dir with `.rustc_info.json` IS pruned
        let standalone_target = root.join("standalone/target");
        fs::create_dir_all(&standalone_target).unwrap();
        fs::write(standalone_target.join(".rustc_info.json"), "{}").unwrap();
        assert!(is_fingerprint_noise_dir(&standalone_target, "target", true));

        let src_bin = root.join("src").join("bin");
        fs::create_dir_all(&src_bin).unwrap();
        fs::write(src_bin.join("cli.rs"), "fn main() {}\n").unwrap();
        assert!(!is_fingerprint_noise_dir(&src_bin, "bin", false));

        let lib_src = root.join("Library");
        fs::create_dir_all(&lib_src).unwrap();
        assert!(!is_fingerprint_noise_dir(&lib_src, "Library", false));

        // Real virtualenv with pyvenv.cfg IS pruned even under gitignore coverage
        let venv = root.join("venv");
        fs::create_dir_all(&venv).unwrap();
        fs::write(venv.join("pyvenv.cfg"), "home = /usr/bin\n").unwrap();
        assert!(is_fingerprint_noise_dir(&venv, "venv", true));

        // Real CMake build dir IS pruned both with and without gitignore coverage
        fs::write(
            build_scripts.join("CMakeCache.txt"),
            "CMAKE_BUILD_TYPE:STRING=Debug\n",
        )
        .unwrap();
        assert!(is_fingerprint_noise_dir(&build_scripts, "build", false));
        assert!(is_fingerprint_noise_dir(&build_scripts, "build", true));

        // Unity Library dir (sibling ProjectSettings/) IS pruned
        fs::create_dir_all(root.join("ProjectSettings")).unwrap();
        assert!(is_fingerprint_noise_dir(&lib_src, "Library", false));

        // Cargo target next to Cargo.toml IS pruned even when gitignore coverage is true
        let rust_sub = root.join("rust_sub");
        fs::create_dir_all(rust_sub.join("target")).unwrap();
        fs::write(rust_sub.join("Cargo.toml"), "[package]\nname=\"a\"\n").unwrap();
        assert!(is_fingerprint_noise_dir(
            &rust_sub.join("target"),
            "target",
            false
        ));
        assert!(is_fingerprint_noise_dir(
            &rust_sub.join("target"),
            "target",
            true
        ));
    }

    #[test]
    fn empty_gitignore_does_not_count_as_gitignore_coverage() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::create_dir_all(root.join(".git/info")).unwrap();
        fs::write(root.join(".git/info/exclude"), "# default comments only\n\n").unwrap();
        fs::write(root.join(".gitignore"), "# empty\n   \n").unwrap();
        assert!(!root_has_gitignore_coverage(root));

        fs::write(root.join(".gitignore"), "dist/\n").unwrap();
        assert!(root_has_gitignore_coverage(root));
    }

    #[test]
    fn junk_files_pruned_while_sensitive_backups_preserved_for_redaction() {
        let tmp = tempfile::tempdir().unwrap();
        for name in [
            ".DS_Store",
            "Thumbs.db",
            "desktop.ini",
            "._foo.rs",
            "src.rs~",
            "src.rs.orig",
            "src.rs.bak",
            "src.rs.swp",
            ".#src.rs",
            "#src.rs#",
        ] {
            let p = tmp.path().join(name);
            assert!(
                should_prune_walk_entry(tmp.path(), &p, name, false, tmp.path(), false, None),
                "expected junk file {name} to be pruned"
            );
        }
        // Verify snapshot keeps `.orig` and `.bak` test fixtures while pruning OS/editor transients
        for keep_in_verify in ["fixture.orig", "fixture.bak"] {
            let p = tmp.path().join(keep_in_verify);
            assert!(
                !should_prune_verify_snapshot_entry(
                    tmp.path(),
                    &p,
                    keep_in_verify,
                    false,
                    tmp.path(),
                    false,
                    None
                ),
                "verify snapshot should keep {keep_in_verify}"
            );
        }
        for drop_in_verify in [".DS_Store", "src.rs~", "src.rs.swp"] {
            let p = tmp.path().join(drop_in_verify);
            assert!(should_prune_verify_snapshot_entry(
                tmp.path(),
                &p,
                drop_in_verify,
                false,
                tmp.path(),
                false,
                None
            ));
        }
        // `.env.bak` must NOT be silently dropped before redaction tracking
        let env_bak = tmp.path().join(".env.bak");
        assert!(!should_prune_walk_entry(
            tmp.path(),
            &env_bak,
            ".env.bak",
            false,
            tmp.path(),
            false,
            None,
        ));
        // Normal source files & dotfiles kept
        for name in ["lib.rs", ".gitignore", ".editorconfig", ".env.example"] {
            let p = tmp.path().join(name);
            assert!(!should_prune_walk_entry(
                tmp.path(),
                &p,
                name,
                false,
                tmp.path(),
                false,
                None,
            ));
        }
    }

    #[test]
    fn ignore_config_parses_single_and_multiline_arrays_and_merges() {
        let tmp = tempfile::tempdir().unwrap();
        let user_cfg = tmp.path().join("user.toml");
        let repo_cfg = tmp.path().join("repo.toml");
        fs::write(
            &user_cfg,
            r#"
[verify]
allow_network = false

[ignore]
extra_dirs = ["global_junk", 'vendor/sdk/']
extra_patterns = ["*.pb.go"]
"#,
        )
        .unwrap();
        fs::write(
            &repo_cfg,
            r#"
[ignore]
extra_dirs = [
    "generated", # inline comment
    "./assets/raw/",
    "global_junk",
]
extra_patterns = [
    "tmp_*",
    "*.gen.ts",
]

[sidecar]
url = "http://127.0.0.1:8000"
"#,
        )
        .unwrap();

        let cfg = load_workspace_ignore_config_from_paths(&[user_cfg, repo_cfg]);
        assert_eq!(
            cfg.extra_dirs,
            vec!["global_junk", "vendor/sdk", "generated", "assets/raw"]
        );
        assert_eq!(cfg.extra_patterns, vec!["*.pb.go", "tmp_*", "*.gen.ts"]);

        let root = tmp.path();
        assert!(cfg.matches_dir(root, &root.join("generated"), "generated"));
        assert!(cfg.matches_dir(root, &root.join("sub/generated"), "generated"));
        assert!(cfg.matches_dir(root, &root.join("assets/raw"), "raw"));
        assert!(!cfg.matches_dir(root, &root.join("other/raw"), "raw"));
    }

    #[test]
    fn protected_edit_ancestor_blocks_vcs_ide_cache_and_allows_legit_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::write(root.join("Cargo.toml"), "[package]\nname=\"demo\"\n").unwrap();
        fs::create_dir_all(root.join("my_cache")).unwrap();
        fs::write(
            root.join("my_cache/CACHEDIR.TAG"),
            "Signature: 8a477f597d28d172789f06886806bc55\n",
        )
        .unwrap();
        fs::create_dir_all(root.join("src/target/debug")).unwrap();
        fs::create_dir_all(root.join("_build")).unwrap();
        fs::create_dir_all(root.join("elixir_pkg/_build/dev")).unwrap();
        fs::write(root.join("elixir_pkg/mix.exs"), "defmodule E do end\n").unwrap();

        let cfg = WorkspaceIgnoreConfig {
            extra_dirs: vec!["generated".into()],
            ..Default::default()
        };

        assert_eq!(
            protected_edit_ancestor_dir(root, &root.join(".idea/workspace.xml"), Some(&cfg))
                .as_deref(),
            Some(".idea")
        );
        assert_eq!(
            protected_edit_ancestor_dir(root, &root.join(".olem/config.toml"), Some(&cfg))
                .as_deref(),
            Some(".olem")
        );
        assert_eq!(
            protected_edit_ancestor_dir(root, &root.join(".svn/pristine/a.svn-base"), Some(&cfg))
                .as_deref(),
            Some(".svn")
        );
        assert_eq!(
            protected_edit_ancestor_dir(root, &root.join(".git/config"), Some(&cfg)).as_deref(),
            Some(".git")
        );
        assert_eq!(
            protected_edit_ancestor_dir(root, &root.join(".venv/lib/site.py"), Some(&cfg))
                .as_deref(),
            Some(".venv")
        );
        assert_eq!(
            protected_edit_ancestor_dir(root, &root.join("target/out.txt"), Some(&cfg)).as_deref(),
            Some("target")
        );
        assert_eq!(
            protected_edit_ancestor_dir(root, &root.join("my_cache/data.json"), Some(&cfg))
                .as_deref(),
            Some("my_cache")
        );
        assert_eq!(
            protected_edit_ancestor_dir(root, &root.join("generated/foo.rs"), Some(&cfg))
                .as_deref(),
            Some("generated")
        );
        assert_eq!(
            protected_edit_ancestor_dir(
                root,
                &root.join("elixir_pkg/_build/dev/app.beam"),
                Some(&cfg)
            )
            .as_deref(),
            Some("elixir_pkg/_build")
        );

        // Allowed legitimate targets
        for ok in [
            "src/lib.rs",
            "src/target/mod.rs",
            "src/target/debug/mod.rs",
            "src/bin/cli.rs",
            "build/scripts/deploy.sh",
            "_build/deploy.sh",
            ".github/workflows/ci.yml",
            ".cargo/config.toml",
            ".vscode/settings.json",
            ".idea/runConfigurations/Server.xml",
            ".idea/codeStyles/Project.xml",
        ] {
            assert!(
                protected_edit_ancestor_dir(root, &root.join(ok), Some(&cfg)).is_none(),
                "expected {ok} to be editable"
            );
        }
    }

    #[test]
    fn rel_path_explicitly_enters_ignores_outer_ancestor_names() {
        let tmp = tempfile::tempdir().unwrap();
        let canon_root = tmp.path().join(".cursor/worktrees/my_app");
        let inner_cursor = canon_root.join(".cursor");
        fs::create_dir_all(&inner_cursor).unwrap();
        fs::write(inner_cursor.join("rules.md"), "rule").unwrap();

        // Root walk inside `~/.cursor/worktrees/my_app` must still prune inner `.cursor/`!
        assert!(should_prune_walk_dir_with_config(
            &canon_root,
            &inner_cursor,
            ".cursor",
            &canon_root,
            false,
            None,
        ));
        // Explicit sub-path targeting `my_app/.cursor` is allowed.
        assert!(!should_prune_walk_dir_with_config(
            &canon_root,
            &inner_cursor,
            ".cursor",
            &inner_cursor,
            false,
            None,
        ));
    }

    #[test]
    fn issue4_high_confidence_build_dist_out_obj_bin_coverage_pruned_and_edit_protected_under_gitignore() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();

        // 1. Cargo repo with active `.gitignore` (`node_modules/`), `build/debug/`, `dist/app.js`
        let cargo_repo = root.join("cargo_repo");
        fs::create_dir_all(cargo_repo.join("src/build/debug")).unwrap();
        fs::create_dir_all(cargo_repo.join("src/dist")).unwrap();
        fs::create_dir_all(cargo_repo.join("build/debug")).unwrap();
        fs::create_dir_all(cargo_repo.join("dist")).unwrap();
        fs::write(cargo_repo.join("Cargo.toml"), "[package]\nname=\"bd\"\n").unwrap();
        fs::write(cargo_repo.join(".gitignore"), "node_modules/\n").unwrap();
        fs::write(cargo_repo.join("build/debug/gen.rs"), "pub fn junk() {}\n").unwrap();
        fs::write(cargo_repo.join("dist/app.js"), "junk\n").unwrap();
        fs::write(cargo_repo.join("src/build/debug/mod.rs"), "pub fn ok() {}\n").unwrap();
        fs::write(cargo_repo.join("src/dist/mod.rs"), "pub fn ok() {}\n").unwrap();

        assert!(is_fingerprint_noise_dir(&cargo_repo.join("build"), "build", true));
        assert!(is_fingerprint_noise_dir(&cargo_repo.join("dist"), "dist", true));
        assert!(!is_fingerprint_noise_dir(&cargo_repo.join("src/build"), "build", true));
        assert!(!is_fingerprint_noise_dir(&cargo_repo.join("src/dist"), "dist", true));
        assert_eq!(
            protected_edit_ancestor_dir(&cargo_repo, &cargo_repo.join("build/debug/gen.rs"), None)
                .as_deref(),
            Some("build")
        );
        assert_eq!(
            protected_edit_ancestor_dir(&cargo_repo, &cargo_repo.join("dist/app.js"), None)
                .as_deref(),
            Some("dist")
        );
        assert!(
            protected_edit_ancestor_dir(
                &cargo_repo,
                &cargo_repo.join("src/build/debug/mod.rs"),
                None
            )
            .is_none()
        );
        assert!(
            protected_edit_ancestor_dir(&cargo_repo, &cargo_repo.join("src/dist/mod.rs"), None)
                .is_none()
        );

        // 1b. Tracked packaging scripts under `dist/` (no artifacts) stay editable in non-JS repos
        let pkg_repo = root.join("pkg_repo");
        fs::create_dir_all(pkg_repo.join("dist/debian")).unwrap();
        fs::write(pkg_repo.join("go.mod"), "module example.com/pkg\n").unwrap();
        fs::write(pkg_repo.join("dist/install.sh"), "#!/bin/sh\n").unwrap();
        fs::write(pkg_repo.join("dist/debian/control"), "Package: pkg\n").unwrap();
        assert!(!is_fingerprint_noise_dir(&pkg_repo.join("dist"), "dist", true));
        assert!(
            protected_edit_ancestor_dir(&pkg_repo, &pkg_repo.join("dist/install.sh"), None)
                .is_none()
        );
        fs::write(pkg_repo.join("dist/artifacts.json"), "[]\n").unwrap();
        assert!(is_fingerprint_noise_dir(&pkg_repo.join("dist"), "dist", true));

        // 2. JS/TS bundler `build/pkgNNN/index.ts`, `out/`, `obj/Debug/`, `bin/Debug/`, `coverage/`
        let ts_repo = root.join("ts_repo");
        fs::create_dir_all(ts_repo.join("build/pkg000")).unwrap();
        fs::create_dir_all(ts_repo.join("build/pkg001")).unwrap();
        fs::create_dir_all(ts_repo.join("out")).unwrap();
        fs::create_dir_all(ts_repo.join("obj/Debug")).unwrap();
        fs::create_dir_all(ts_repo.join("bin/Debug")).unwrap();
        fs::create_dir_all(ts_repo.join("coverage")).unwrap();
        fs::write(ts_repo.join("package.json"), "{}\n").unwrap();
        fs::write(ts_repo.join(".gitignore"), "node_modules/\n").unwrap();
        fs::write(ts_repo.join("build/pkg000/index.ts"), "export const a = 1;\n").unwrap();
        fs::write(ts_repo.join("build/pkg001/index.ts"), "export const b = 2;\n").unwrap();
        fs::write(ts_repo.join("build/pkg000/index.d.ts"), "export {};\n").unwrap();
        fs::write(ts_repo.join("build/pkg001/index.d.ts"), "export {};\n").unwrap();
        fs::write(ts_repo.join("out/x.js"), "export {};\n").unwrap();
        fs::write(ts_repo.join("obj/Debug/x.cs"), "// gen\n").unwrap();
        fs::write(ts_repo.join("bin/Debug/app.dll"), "bin\n").unwrap();
        fs::write(ts_repo.join("coverage/index.html"), "<html/>\n").unwrap();

        for (dir_name, sample_rel) in [
            ("build", "build/pkg000/index.ts"),
            ("out", "out/x.js"),
            ("obj", "obj/Debug/x.cs"),
            ("bin", "bin/Debug/app.dll"),
            ("coverage", "coverage/index.html"),
        ] {
            assert!(
                is_fingerprint_noise_dir(&ts_repo.join(dir_name), dir_name, true),
                "expected {dir_name} to be pruned under active .gitignore"
            );
            assert_eq!(
                protected_edit_ancestor_dir(&ts_repo, &ts_repo.join(sample_rel), None).as_deref(),
                Some(dir_name),
                "expected {sample_rel} to be edit-protected"
            );
        }

        // 3. Legitimate JS build script / Electron packaging dirs remain unpruned & editable
        let vue_repo = root.join("vue_repo");
        fs::create_dir_all(vue_repo.join("build")).unwrap();
        fs::write(vue_repo.join("package.json"), "{}\n").unwrap();
        fs::write(vue_repo.join("build/webpack.config.js"), "module.exports = {};\n").unwrap();
        assert!(!is_fingerprint_noise_dir(&vue_repo.join("build"), "build", true));
        assert!(
            protected_edit_ancestor_dir(
                &vue_repo,
                &vue_repo.join("build/webpack.config.js"),
                None
            )
            .is_none()
        );

        // `build/index.js` as a tracked build-script entry (plus helper subdirs) stays editable.
        let script_repo = root.join("script_repo");
        fs::create_dir_all(script_repo.join("build/webpack")).unwrap();
        fs::create_dir_all(script_repo.join("build/rollup")).unwrap();
        fs::create_dir_all(script_repo.join("build/assets")).unwrap();
        fs::write(script_repo.join("package.json"), "{}\n").unwrap();
        fs::write(script_repo.join("build/index.js"), "require('./webpack');\n").unwrap();
        fs::write(script_repo.join("build/webpack/index.js"), "module.exports = {};\n").unwrap();
        fs::write(script_repo.join("build/rollup/index.js"), "module.exports = {};\n").unwrap();
        assert!(!is_fingerprint_noise_dir(&script_repo.join("build"), "build", true));
        assert!(
            protected_edit_ancestor_dir(&script_repo, &script_repo.join("build/index.js"), None)
                .is_none()
        );

        let electron_repo = root.join("electron_repo");
        fs::create_dir_all(electron_repo.join("build")).unwrap();
        fs::write(electron_repo.join("package.json"), "{}\n").unwrap();
        fs::write(electron_repo.join("build/entitlements.mac.plist"), "<plist/>\n").unwrap();
        assert!(!is_fingerprint_noise_dir(&electron_repo.join("build"), "build", true));
        assert!(
            protected_edit_ancestor_dir(
                &electron_repo,
                &electron_repo.join("build/entitlements.mac.plist"),
                None
            )
            .is_none()
        );

        // 4. Unreal `Config/DefaultEngine.ini` is high-confidence even under gitignore;
        //    weak fallbacks (`venv/lib` without pyvenv.cfg, `_build/dev` without mix.exs) remain gated.
        let unreal_repo = root.join("unreal_repo");
        fs::create_dir_all(unreal_repo.join("Config")).unwrap();
        fs::create_dir_all(unreal_repo.join("Binaries/Win64")).unwrap();
        fs::write(unreal_repo.join("Config/DefaultEngine.ini"), "[Core]\n").unwrap();
        assert!(is_fingerprint_noise_dir(
            &unreal_repo.join("Binaries"),
            "Binaries",
            true
        ));
        assert_eq!(
            protected_edit_ancestor_dir(
                &unreal_repo,
                &unreal_repo.join("Binaries/Win64/game.exe"),
                None
            )
            .as_deref(),
            Some("Binaries")
        );

        let weak_venv = root.join("weak_ws/venv");
        fs::create_dir_all(weak_venv.join("lib")).unwrap();
        assert!(is_fingerprint_noise_dir(&weak_venv, "venv", false));
        assert!(!is_fingerprint_noise_dir(&weak_venv, "venv", true));

        let weak_ubuild = root.join("weak_ws/_build");
        fs::create_dir_all(weak_ubuild.join("dev")).unwrap();
        assert!(is_fingerprint_noise_dir(&weak_ubuild, "_build", false));
        assert!(!is_fingerprint_noise_dir(&weak_ubuild, "_build", true));
    }
}
