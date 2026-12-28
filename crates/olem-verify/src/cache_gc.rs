#[cfg(test)]
mod tests;

use super::{
    CacheArea, CacheLease, current_epoch_secs, olem_cache_root, read_cache_entry_meta,
    remove_leased_dir, remove_snapshot_tree, try_cache_lease,
};
use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_VERIFY_CACHE_MAX_BYTES: u64 = 6 * 1024 * 1024 * 1024;
const MAX_IDLE_SECS: u64 = 14 * 24 * 60 * 60;
const SCAN_BUDGET: usize = 5_000_000;

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct VerifyCacheGcReport {
    pub cache_root: PathBuf,
    pub removed_dirs: usize,
    #[serde(default)]
    pub removed_incremental_dirs: usize,
    pub reclaimed_bytes: u64,
    pub remaining_dirs: usize,
    pub remaining_bytes: u64,
    pub legacy_tmp_removed: bool,
    /// A scan hit its budget, could not read a path, or encountered a busy entry.
    #[serde(default)]
    pub size_scan_incomplete: bool,
}

struct Entry {
    path: PathBuf,
    area: CacheArea,
    last_used: u64,
    dead: bool,
    bytes: u64,
    // Do not retry every crate or evict the whole entry after a concurrent build.
    skip: bool,
}

impl Entry {
    fn lease(&mut self, force: bool) -> Result<Option<CacheLease>> {
        if self.skip {
            return Ok(None);
        }
        let Some(lease) = try_cache_lease(&self.path, self.area, true)? else {
            self.skip = true;
            return Ok(None);
        };
        if !force
            && read_cache_entry_meta(&self.path).is_some_and(|meta| {
                meta.last_used_epoch_secs > self.last_used
                    || (self.dead && meta.worktree_root.exists())
            })
        {
            self.skip = true;
            return Ok(None);
        }
        Ok(Some(lease))
    }

    fn remove(&mut self, report: &mut VerifyCacheGcReport, force: bool) -> Result<()> {
        if let Some(lease) = self.lease(force)?
            && remove_leased_dir(&self.path, lease)
        {
            report.remaining_bytes -= self.bytes;
            report.reclaimed_bytes += self.bytes;
            report.removed_dirs += 1;
            report.remaining_dirs -= 1;
        } else {
            report.size_scan_incomplete = true;
        }
        Ok(())
    }
}

struct Incremental {
    owner: usize,
    path: PathBuf,
    modified: SystemTime,
    bytes: u64,
}

impl Incremental {
    // Recheck the path under the target lease. A build may have moved the
    // directory or replaced a parent with a link since the size scan.
    fn unchanged(&self, root: &Path) -> Result<bool> {
        let mut path = root.to_path_buf();
        for component in self.path.strip_prefix(root)?.components() {
            path.push(component);
            let meta = match fs::symlink_metadata(&path) {
                Ok(meta) if meta.is_dir() => meta,
                Ok(_) => return Ok(false),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
                Err(err) => return Err(err).with_context(|| format!("inspect {}", path.display())),
            };
            if path == self.path && meta.modified()? != self.modified {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

struct Scan {
    budget: usize,
    incomplete: bool,
    incremental: Vec<Incremental>,
}

impl Scan {
    fn new() -> Self {
        Self {
            budget: SCAN_BUDGET,
            incomplete: false,
            incremental: Vec::new(),
        }
    }

    // Count each file once. Only Cargo's <profile>/incremental/<crate> and
    // <triple>/<profile>/incremental/<crate> trees can be evicted separately.
    fn size(&mut self, root: &Path, target: Option<usize>) -> u64 {
        let mut total = 0u64;
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            if self.budget == 0 {
                self.incomplete = true;
                break;
            }
            self.budget -= 1;
            let Ok(children) = fs::read_dir(&dir) else {
                self.incomplete = true;
                continue;
            };
            let owner = target.filter(|_| {
                dir.ends_with("incremental")
                    && matches!(dir.strip_prefix(root).unwrap().components().count(), 2 | 3)
            });
            for child in children {
                if self.budget == 0 {
                    self.incomplete = true;
                    return total;
                }
                self.budget -= 1;
                let Ok(child) = child else {
                    self.incomplete = true;
                    continue;
                };
                let Ok(kind) = child.file_type() else {
                    self.incomplete = true;
                    continue;
                };
                if kind.is_file() {
                    match child.metadata() {
                        Ok(meta) => total = total.saturating_add(meta.len()),
                        Err(_) => self.incomplete = true,
                    }
                } else if kind.is_dir() {
                    let path = child.path();
                    if let Some(owner) = owner {
                        // Windows directory enumeration can return a stale timestamp.
                        // Use the same lookup as unchanged(), before walking the unit.
                        let modified = fs::symlink_metadata(&path).and_then(|m| m.modified());
                        let bytes = self.size(&path, None);
                        total = total.saturating_add(bytes);
                        if bytes > 0
                            && let Ok(modified) = modified
                        {
                            self.incremental.push(Incremental {
                                owner,
                                path,
                                modified,
                                bytes,
                            });
                        }
                    } else {
                        stack.push(path);
                    }
                }
            }
        }
        total
    }
}

fn entries(cache_base: &Path) -> Result<Vec<Entry>> {
    let mut entries = Vec::new();
    for area in [CacheArea::Target, CacheArea::Snapshot, CacheArea::NodeDeps] {
        let pool = cache_base.join(area.pool());
        let children = match fs::read_dir(&pool) {
            Ok(children) => children,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err).with_context(|| format!("scan {}", pool.display())),
        };
        for child in children {
            let child = match child {
                Ok(child) => child,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err.into()),
            };
            let name = child.file_name();
            if name == ".leases" || name == ".trash" {
                continue;
            }
            let file_type = match child.file_type() {
                Ok(ft) => ft,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err.into()),
            };
            if !file_type.is_dir() {
                continue;
            }
            let path = child.path();
            let meta = read_cache_entry_meta(&path);
            let last_used = match &meta {
                Some(meta) => meta.last_used_epoch_secs,
                None => match child.metadata().and_then(|m| m.modified()) {
                    Ok(modified) => modified
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs(),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(err) => return Err(err.into()),
                },
            };
            let dead = meta.is_some_and(|m| matches!(m.worktree_root.try_exists(), Ok(false)));
            entries.push(Entry {
                path,
                area,
                last_used,
                dead,
                bytes: 0,
                skip: false,
            });
        }
    }
    entries.sort_by_key(|e| (!e.dead, e.last_used));
    Ok(entries)
}

fn trim_incremental(
    mut units: Vec<Incremental>,
    entries: &mut [Entry],
    goal: u64,
    report: &mut VerifyCacheGcReport,
) -> Result<()> {
    units.sort_by_key(|unit| unit.modified);
    for unit in units {
        if report.remaining_bytes <= goal {
            break;
        }
        let entry = &mut entries[unit.owner];
        let Some(_lease) = entry.lease(false)? else {
            report.size_scan_incomplete = true;
            continue;
        };
        if !unit.unchanged(&entry.path)? {
            entry.skip = true;
            report.size_scan_incomplete = true;
            continue;
        }
        if let Err(err) = remove_snapshot_tree(&unit.path) {
            olem_proto::log_daemon_event(
                "warn",
                "verify_cache_gc_incremental",
                &format!("path={} error={err:#}", unit.path.display()),
            );
            report.size_scan_incomplete = true;
            continue;
        }
        entry.bytes -= unit.bytes;
        report.remaining_bytes -= unit.bytes;
        report.reclaimed_bytes += unit.bytes;
        report.removed_incremental_dirs += 1;
    }
    Ok(())
}

fn gc_verify_cache_in(
    cache_base: &Path,
    max_bytes: u64,
    remove_all: bool,
) -> Result<VerifyCacheGcReport> {
    let now = current_epoch_secs();
    let mut entries = entries(cache_base)?;
    let mut report = VerifyCacheGcReport {
        cache_root: cache_base.join(CacheArea::Target.pool()),
        remaining_dirs: entries.len(),
        ..Default::default()
    };
    let first_live = entries.partition_point(|entry| {
        remove_all || entry.dead || now.saturating_sub(entry.last_used) >= MAX_IDLE_SECS
    });
    let (stale, live) = entries.split_at_mut(first_live);
    let mut scan = Scan::new();
    for entry in stale.iter_mut() {
        entry.bytes = scan.size(&entry.path, None);
        report.remaining_bytes += entry.bytes;
    }
    for (index, entry) in live.iter_mut().enumerate() {
        let target = (entry.area == CacheArea::Target).then_some(index);
        entry.bytes = scan.size(&entry.path, target);
        report.remaining_bytes += entry.bytes;
    }
    report.size_scan_incomplete = scan.incomplete;
    let over_limit = report.remaining_bytes > max_bytes;
    for entry in stale {
        entry.remove(&mut report, remove_all)?;
    }
    // Once over the cap, leave 25% free for subsequent builds.
    let goal = max_bytes - max_bytes.div_ceil(4);
    if over_limit && report.remaining_bytes > goal && !remove_all {
        trim_incremental(scan.incremental, live, goal, &mut report)?;
        for entry in live {
            if report.remaining_bytes <= goal {
                break;
            }
            if entry.bytes > 0 {
                entry.remove(&mut report, false)?;
            }
        }
    }
    Ok(report)
}

pub fn gc_verify_cache(max_bytes: u64, remove_all: bool) -> Result<VerifyCacheGcReport> {
    let mut report = gc_verify_cache_in(&olem_cache_root(), max_bytes, remove_all)?;
    let legacy_tmp = std::env::temp_dir().join("olem-verify-cache");
    if fs::symlink_metadata(&legacy_tmp).is_ok_and(|m| m.is_dir()) {
        let mut scan = Scan::new();
        let bytes = scan.size(&legacy_tmp, None);
        report.size_scan_incomplete |= scan.incomplete;
        if fs::remove_dir_all(&legacy_tmp).is_ok() {
            report.legacy_tmp_removed = true;
            report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(bytes);
        }
    }
    Ok(report)
}

pub fn gc_verify_cache_default() -> Result<VerifyCacheGcReport> {
    let cap = std::env::var("OLEM_VERIFY_CACHE_MAX_BYTES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_VERIFY_CACHE_MAX_BYTES);
    gc_verify_cache(cap, false)
}
