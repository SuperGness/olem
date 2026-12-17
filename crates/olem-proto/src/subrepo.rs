use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use crate::git::normalize_canon_path;
use crate::sync_id::Lock;
use crate::workspace_filter::{
    VcsKind, WorkspaceIgnoreConfig, detect_vcs_kind, has_any_vcs_marker,
    load_workspace_ignore_config, should_prune_walk_dir_with_config,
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
        let norm = rel.replace('\\', "/");
        let trimmed = norm.trim_start_matches("./").trim_end_matches('/');
        let mut best: Option<(&DiscoveredSubrepo, String)> = None;
        for sub in &self.subrepos {
            if trimmed == sub.rel_prefix {
                if best
                    .as_ref()
                    .is_none_or(|(b, _)| sub.rel_prefix.len() > b.rel_prefix.len())
                {
                    best = Some((sub, String::new()));
                }
            } else if let Some(rest) = trimmed.strip_prefix(&sub.rel_prefix)
                && let Some(inner) = rest.strip_prefix('/')
                && best
                    .as_ref()
                    .is_none_or(|(b, _)| sub.rel_prefix.len() > b.rel_prefix.len())
            {
                best = Some((sub, inner.to_string()));
            }
        }
        best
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
    } else if dir.join("pom.xml").is_file() {
        Some("maven")
    } else if dir.join("build.gradle").is_file() || dir.join("build.gradle.kts").is_file() {
        Some("gradle")
    } else if dir.join("CMakeLists.txt").is_file() {
        Some("cpp")
    } else if dir.join("composer.json").is_file() {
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

fn should_skip_probe_dir(
    canon_root: &Path,
    dir: &Path,
    name: &str,
    extra_ignore: &WorkspaceIgnoreConfig,
) -> bool {
    should_prune_walk_dir_with_config(canon_root, dir, name, canon_root, false, Some(extra_ignore))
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

fn scan_container_topology_uncached(canon_root: &Path) -> ContainerTopology {
    let deadline = Instant::now() + Duration::from_millis(DISCOVERY_BUDGET_MS);
    let extra_ignore = load_workspace_ignore_config(canon_root);
    let Ok(rd) = fs::read_dir(canon_root) else {
        return ContainerTopology::default();
    };

    let mut top_dirs: Vec<(String, PathBuf)> = Vec::new();
    let mut scan_capped = false;
    let mut seen_entries = 0usize;
    for entry in rd.flatten() {
        seen_entries += 1;
        if seen_entries > MAX_TOP_ENTRIES || Instant::now() >= deadline {
            scan_capped = true;
            break;
        }
        let Ok(ft) = entry.file_type() else { continue };
        if !ft.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = entry.path();
        if should_skip_probe_dir(canon_root, &path, &name, &extra_ignore) {
            continue;
        }
        top_dirs.push((name, path));
    }
    top_dirs.sort_by(|a, b| a.0.cmp(&b.0));

    let mut subrepos: Vec<DiscoveredSubrepo> = Vec::new();
    let mut candidate_unmanaged: Vec<String> = Vec::new();
    let mut total_subdirs_probed = top_dirs.len();

    for (top_name, top_path) in top_dirs {
        if Instant::now() >= deadline {
            scan_capped = true;
            break;
        }
        if let Some(vcs) = detect_vcs_kind(&top_path) {
            subrepos.push(DiscoveredSubrepo {
                rel_prefix: top_name,
                abs_root: top_path.clone(),
                vcs,
                toolchain: detect_manifest_toolchain(&top_path).unwrap_or("generic"),
            });
            continue;
        }

        // Probe depth-2 for nested subrepos (e.g. `services/auth/.git` or `apps/web/.git`).
        let mut found_nested = false;
        if total_subdirs_probed < MAX_TOTAL_SUBDIRS
            && let Ok(sub_rd) = fs::read_dir(&top_path)
        {
            let mut children: Vec<(String, PathBuf)> = Vec::new();
            for child in sub_rd.flatten() {
                total_subdirs_probed += 1;
                if total_subdirs_probed > MAX_TOTAL_SUBDIRS || Instant::now() >= deadline {
                    scan_capped = true;
                    break;
                }
                let Ok(ft) = child.file_type() else { continue };
                if !ft.is_dir() {
                    continue;
                }
                let cname = child.file_name().to_string_lossy().into_owned();
                let cpath = child.path();
                if should_skip_probe_dir(canon_root, &cpath, &cname, &extra_ignore) {
                    continue;
                }
                children.push((cname, cpath));
            }
            children.sort_by(|a, b| a.0.cmp(&b.0));
            for (cname, cpath) in children {
                if let Some(vcs) = detect_vcs_kind(&cpath) {
                    found_nested = true;
                    subrepos.push(DiscoveredSubrepo {
                        rel_prefix: format!("{top_name}/{cname}"),
                        abs_root: cpath.clone(),
                        vcs,
                        toolchain: detect_manifest_toolchain(&cpath).unwrap_or("generic"),
                    });
                }
            }
        }

        if !found_nested
            && detect_manifest_toolchain(&top_path).is_none()
            && !top_path.join(".gitignore").is_file()
            && !top_path.join(".ignore").is_file()
            && !is_standard_code_dir_name(&top_name)
        {
            candidate_unmanaged.push(top_name);
        }
    }

    // Only classify sibling directories as unmanaged misc noise when this root actually acts as
    // a multi-repo container (has at least one discovered VCS subrepo).
    let unmanaged_top_dirs = if subrepos.is_empty() {
        Vec::new()
    } else {
        candidate_unmanaged
    };

    ContainerTopology {
        subrepos,
        unmanaged_top_dirs,
        scan_capped,
    }
}

/// Discovers direct manifest-bearing project roots (depth 1–2) under `root`, deduplicated and sorted.
pub fn discover_nested_manifest_roots(root: &Path) -> Vec<(String, &'static str)> {
    let mut found: Vec<(String, &'static str)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let topo = discover_container_topology(root);
    for sub in &topo.subrepos {
        if sub.toolchain != "generic" && seen.insert(sub.rel_prefix.clone()) {
            found.push((sub.rel_prefix.clone(), sub.toolchain));
        }
    }
    let extra_ignore = load_workspace_ignore_config(root);
    let Ok(rd) = fs::read_dir(root) else {
        return found;
    };
    let mut top_entries: Vec<(String, PathBuf)> = rd
        .flatten()
        .take(MAX_TOP_ENTRIES)
        .filter_map(|e| {
            let ft = e.file_type().ok()?;
            if !ft.is_dir() {
                return None;
            }
            let name = e.file_name().to_string_lossy().into_owned();
            let path = e.path();
            if should_skip_probe_dir(root, &path, &name, &extra_ignore) {
                return None;
            }
            Some((name, path))
        })
        .collect();
    top_entries.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, path) in top_entries {
        if let Some(tc) = detect_manifest_toolchain(&path)
            && seen.insert(name.clone())
        {
            found.push((name, tc));
        }
    }
    found.sort_by(|a, b| a.0.cmp(&b.0));
    found
}

#[cfg(test)]
mod tests {
    use super::*;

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
        fs::write(root.join("shared-lib/Cargo.toml"), "[package]\nname=\"s\"\n").unwrap();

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
