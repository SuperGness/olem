use anyhow::{Context, Result};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use crate::git::normalize_canon_path;
use crate::sync_id::Lock;
use crate::workspace_filter::{
    VcsKind, detect_vcs_kind, has_any_vcs_marker, load_workspace_ignore_config,
    should_prune_walk_dir_with_config,
};

const MAX_TOP_ENTRIES: usize = 256;
const MAX_TOTAL_SUBDIRS: usize = 512;
const DISCOVERY_BUDGET_MS: u64 = 15;
const TOPOLOGY_CACHE_MAX_ENTRIES: usize = 32;
const TOPOLOGY_CACHE_TTL: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredSubrepo {
    /// Workspace-relative slash-normalized prefix, e.g. `"backend"` or `"services/auth"`.
    pub rel_prefix: String,
    pub abs_root: PathBuf,
    pub vcs: VcsKind,
    /// Detected primary toolchain label (`"cargo"`, `"node"`, `"python"`, `"go"`, `"maven"`, `"gradle"`, `"cpp"`, etc., or `"generic"`).
    pub toolchain: &'static str,
}

#[derive(Debug, Clone, Default)]
pub struct ContainerTopology {
    pub subrepos: Vec<DiscoveredSubrepo>,
    /// Top-level sibling directories alongside discovered subrepos that have no VCS marker,
    /// no project manifest, no `.gitignore`/`.ignore`, and are not standard source directory names.
    pub unmanaged_top_dirs: Vec<String>,
    pub scan_capped: bool,
}

impl ContainerTopology {
    pub fn is_empty(&self) -> bool {
        self.subrepos.is_empty() && self.unmanaged_top_dirs.is_empty()
    }

    pub fn git_subrepos(&self) -> impl Iterator<Item = &DiscoveredSubrepo> {
        self.subrepos.iter().filter(|s| s.vcs == VcsKind::Git)
    }

    pub fn is_unmanaged_top_dir(&self, name: &str) -> bool {
        self.unmanaged_top_dirs.iter().any(|d| d == name)
    }

    /// Finds the deepest discovered subrepo enclosing `rel` (slash or backslash separated) and
    /// returns `(&subrepo, path_relative_to_subrepo)`.
    pub fn subrepo_for_rel_path(&self, rel: &str) -> Option<(&DiscoveredSubrepo, String)> {
        let path = crate::arena_csr::normalized_path(rel);
        let path = path.trim_end_matches('/');
        self.subrepos
            .iter()
            .rev()
            .filter_map(|sub| {
                let suffix = path.strip_prefix(&sub.rel_prefix)?;
                let inner = if suffix.is_empty() {
                    suffix
                } else {
                    suffix.strip_prefix('/')?
                };
                Some((sub, inner))
            })
            .max_by_key(|(sub, _)| sub.rel_prefix.len())
            .map(|(sub, inner)| (sub, inner.to_owned()))
    }
}

/// Detects a known project manifest directly inside `dir` (O(1) stat probes).
pub fn detect_manifest_toolchain(dir: &Path) -> Option<&'static str> {
    if dir.join("Cargo.toml").is_file() {
        Some("cargo")
    } else if dir.join("package.json").is_file() {
        Some("node")
    } else if dir.join("pyproject.toml").is_file()
        || dir.join("pytest.ini").is_file()
        || dir.join("setup.py").is_file()
    {
        Some("python")
    } else if dir.join("go.mod").is_file() {
        Some("go")
    } else if let Some(name) = crate::proc_exec::java_manifest(dir) {
        Some(if name == "pom.xml" { "maven" } else { "gradle" })
    } else if dir.join("CMakeLists.txt").is_file() {
        Some("cpp")
    } else if dir.join("composer.json").is_file()
        || dir.join("phpunit.xml").is_file()
        || dir.join("phpunit.xml.dist").is_file()
    {
        Some("php")
    } else if dir.join("Gemfile").is_file() {
        Some("ruby")
    } else if dir.join("Package.swift").is_file() {
        Some("swift")
    } else if dir.join("pubspec.yaml").is_file() {
        Some("dart")
    } else if dir.join("mix.exs").is_file() {
        Some("elixir")
    } else if dir.join("deno.json").is_file() || dir.join("deno.jsonc").is_file() {
        Some("deno")
    } else if dir.join("WORKSPACE").is_file() || dir.join("MODULE.bazel").is_file() {
        Some("bazel")
    } else if dir.join("Makefile").is_file() {
        Some("make")
    } else {
        None
    }
}

fn is_standard_code_dir_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "src"
            | "lib"
            | "libs"
            | "pkg"
            | "pkgs"
            | "cmd"
            | "app"
            | "apps"
            | "crates"
            | "packages"
            | "modules"
            | "services"
            | "internal"
            | "include"
            | "tests"
            | "test"
            | "scripts"
            | "docs"
            | "config"
            | "configs"
            | "assets"
            | "web"
            | "api"
            | "cli"
            | "core"
            | "common"
            | "shared"
            | "proto"
            | "tools"
    )
}

#[derive(Clone)]
struct CachedTopologyEntry {
    root_mtime: Option<SystemTime>,
    cached_at: Instant,
    topology: Arc<ContainerTopology>,
}

fn topology_cache() -> &'static Lock<HashMap<PathBuf, CachedTopologyEntry>> {
    static CACHE: OnceLock<Lock<HashMap<PathBuf, CachedTopologyEntry>>> = OnceLock::new();
    CACHE.get_or_init(|| Lock::new(HashMap::new()))
}

fn empty_topology() -> Arc<ContainerTopology> {
    static EMPTY: OnceLock<Arc<ContainerTopology>> = OnceLock::new();
    Arc::clone(EMPTY.get_or_init(|| Arc::new(ContainerTopology::default())))
}

/// Invalidates cached container topology for `root` (useful in tests after mutating subrepos).
pub fn invalidate_container_topology_cache(root: &Path) {
    let canon = normalize_canon_path(root);
    topology_cache().lock().remove(&canon);
}

/// Lazily discovers nested VCS subrepos (depth 1–2) inside a non-VCS container workspace.
///
/// - Returns immediately with an empty topology if `root` itself has a VCS marker (O(1) fast path).
/// - Strictly bounded by `MAX_TOP_ENTRIES = 256`, `MAX_TOTAL_SUBDIRS = 512`, and `15ms` wall clock.
/// - Cached per canonical root with 5s TTL + root directory `mtime` check.
pub fn discover_container_topology(root: &Path) -> Arc<ContainerTopology> {
    let canon = normalize_canon_path(root);
    if has_any_vcs_marker(&canon) {
        return empty_topology();
    }
    let root_mtime = fs::metadata(&canon).and_then(|m| m.modified()).ok();
    {
        let cache = topology_cache().lock();
        if let Some(entry) = cache.get(&canon)
            && entry.root_mtime == root_mtime
            && entry.cached_at.elapsed() < TOPOLOGY_CACHE_TTL
        {
            return Arc::clone(&entry.topology);
        }
    }

    let topology = Arc::new(scan_container_topology_uncached(&canon));
    {
        let mut cache = topology_cache().lock();
        if cache.len() >= TOPOLOGY_CACHE_MAX_ENTRIES
            && let Some(oldest_key) = cache
                .iter()
                .min_by_key(|(_, v)| v.cached_at)
                .map(|(k, _)| k.clone())
        {
            cache.remove(&oldest_key);
        }
        cache.insert(
            canon,
            CachedTopologyEntry {
                root_mtime,
                cached_at: Instant::now(),
                topology: Arc::clone(&topology),
            },
        );
    }
    topology
}

fn scan_container_topology_uncached(root: &Path) -> ContainerTopology {
    let deadline = Instant::now() + Duration::from_millis(DISCOVERY_BUDGET_MS);
    let mut topology = ContainerTopology::default();
    let result = visit_projects(root, Some(deadline), |name, path, vcs, nested| {
        if let Some(vcs) = vcs {
            topology.subrepos.push(DiscoveredSubrepo {
                rel_prefix: name,
                toolchain: detect_manifest_toolchain(&path).unwrap_or("generic"),
                abs_root: path,
                vcs,
            });
        } else if !nested
            && detect_manifest_toolchain(&path).is_none()
            && !path.join(".gitignore").is_file()
            && !path.join(".ignore").is_file()
            && !is_standard_code_dir_name(&name)
        {
            topology.unmanaged_top_dirs.push(name);
        }
        Ok(())
    });
    topology.scan_capped = result.unwrap_or_else(|error| {
        eprintln!("stage=project_discovery root={root:?} error={error:#}");
        true
    });
    if topology.subrepos.is_empty() {
        topology.unmanaged_top_dirs.clear();
    }
    topology
}

/// Discovers direct manifest-bearing project roots (depth 1–2) under `root`, deduplicated and sorted.
pub fn discover_nested_manifest_roots(root: &Path) -> Vec<(String, &'static str)> {
    try_discover_nested_manifest_roots(root).unwrap_or_else(|error| {
        eprintln!("stage=discover_projects root={root:?} error={error:#}");
        Vec::new()
    })
}

/// Full verification requires a complete list, including any projects beyond
/// the time and entry limits used by the interactive topology scan.
pub fn try_discover_nested_manifest_roots(root: &Path) -> Result<Vec<(String, &'static str)>> {
    let mut found = Vec::new();
    visit_projects(root, None, |name, path, _, _| {
        if let Some(toolchain) = detect_manifest_toolchain(&path) {
            found.push((name, toolchain));
        }
        Ok(())
    })?;
    found.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(found)
}

// Full verification and the interactive map use the same project boundaries.
// Only an interactive scan may return a partial result.
pub(crate) fn visit_projects(
    root: &Path,
    deadline: Option<Instant>,
    mut visit: impl FnMut(String, PathBuf, Option<VcsKind>, bool) -> Result<()>,
) -> Result<bool> {
    let ignored = load_workspace_ignore_config(root);
    let expired = || deadline.is_some_and(|end| Instant::now() >= end);
    let mut capped = false;
    let mut list = |path: &Path, remaining: &mut usize| -> Result<_> {
        let mut dirs = Vec::new();
        let entries =
            fs::read_dir(path).with_context(|| format!("stage=project_list path={path:?}"))?;
        for entry in entries {
            if deadline.is_some() && (*remaining == 0 || expired()) {
                capped = true;
                break;
            }
            *remaining = remaining.saturating_sub(1);
            let entry = entry.with_context(|| format!("stage=project_list path={path:?}"))?;
            if !entry
                .file_type()
                .with_context(|| format!("stage=project_stat path={:?}", entry.path()))?
                .is_dir()
            {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let dir = entry.path();
            if !should_prune_walk_dir_with_config(root, &dir, &name, root, false, Some(&ignored)) {
                dirs.push((name, dir));
            }
        }
        dirs.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(dirs)
    };
    let container = !has_any_vcs_marker(root);
    let mut remaining = MAX_TOP_ENTRIES;
    let top = list(root, &mut remaining)?;
    remaining = MAX_TOTAL_SUBDIRS.saturating_sub(top.len());
    for (name, path) in top {
        if expired() {
            return Ok(true);
        }
        let vcs = detect_vcs_kind(&path);
        let mut nested = false;
        if container && vcs.is_none() {
            for (child, sub) in list(&path, &mut remaining)? {
                if let Some(kind) = detect_vcs_kind(&sub) {
                    visit(format!("{name}/{child}"), sub, Some(kind), false)?;
                    nested = true;
                }
            }
        }
        visit(name, path, vcs, nested)?;
    }
    Ok(capped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_manifest_discovery_reports_the_unreadable_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("unavailable");
        let err = try_discover_nested_manifest_roots(&path).unwrap_err();
        assert!(err.to_string().contains("stage=project_list"));
        assert!(err.to_string().contains("unavailable"));
    }

    #[test]
    fn discovers_nested_git_and_svn_subrepos_and_unmanaged_siblings() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();

        // Subrepo 1: git + cargo
        fs::create_dir_all(root.join("backend/.git")).unwrap();
        fs::write(root.join("backend/Cargo.toml"), "[package]\nname=\"b\"\n").unwrap();

        // Subrepo 2: depth-2 svn + node
        fs::create_dir_all(root.join("services/web/.svn")).unwrap();
        fs::write(root.join("services/web/package.json"), "{}").unwrap();

        // Managed non-VCS project dir (has Cargo.toml) -> NOT unmanaged
        fs::create_dir_all(root.join("shared-lib")).unwrap();
        fs::write(
            root.join("shared-lib/Cargo.toml"),
            "[package]\nname=\"s\"\n",
        )
        .unwrap();

        // Standard code dir -> NOT unmanaged
        fs::create_dir_all(root.join("scripts")).unwrap();

        // Unmanaged dump & backup siblings -> classified as unmanaged
        fs::create_dir_all(root.join("db-dumps")).unwrap();
        fs::create_dir_all(root.join("old-backend-bak")).unwrap();

        let topo = discover_container_topology(root);
        assert_eq!(topo.subrepos.len(), 2);
        assert_eq!(topo.subrepos[0].rel_prefix, "backend");
        assert_eq!(topo.subrepos[0].vcs, VcsKind::Git);
        assert_eq!(topo.subrepos[0].toolchain, "cargo");
        assert_eq!(topo.subrepos[1].rel_prefix, "services/web");
        assert_eq!(topo.subrepos[1].vcs, VcsKind::Svn);
        assert_eq!(topo.subrepos[1].toolchain, "node");

        assert_eq!(
            topo.unmanaged_top_dirs,
            vec!["db-dumps".to_string(), "old-backend-bak".to_string()]
        );

        let (sub, inner) = topo.subrepo_for_rel_path("backend/src/main.rs").unwrap();
        assert_eq!(sub.rel_prefix, "backend");
        assert_eq!(inner, "src/main.rs");

        let (sub2, inner2) = topo.subrepo_for_rel_path("services/web/index.ts").unwrap();
        assert_eq!(sub2.rel_prefix, "services/web");
        assert_eq!(inner2, "index.ts");
    }

    #[test]
    fn plain_non_git_folder_without_subrepos_has_no_unmanaged_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir_all(tmp.path().join("notes")).unwrap();
        fs::write(tmp.path().join("notes/todo.txt"), "hi\n").unwrap();
        let topo = discover_container_topology(tmp.path());
        assert!(topo.subrepos.is_empty());
        assert!(topo.unmanaged_top_dirs.is_empty());
    }

    #[test]
    fn root_git_repo_fast_exits_with_empty_topology() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir_all(tmp.path().join(".git")).unwrap();
        fs::create_dir_all(tmp.path().join("nested/.git")).unwrap();
        let topo = discover_container_topology(tmp.path());
        assert!(topo.is_empty());
    }
}
