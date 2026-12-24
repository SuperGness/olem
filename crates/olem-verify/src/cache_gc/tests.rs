use super::*;
use crate::{VerifyCacheEntryMeta, write_cache_entry_meta};
use tempfile::tempdir;

fn artifact(root: &Path, relative: &str, bytes: usize) -> PathBuf {
    let dir = root.join(relative);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("data"), vec![1u8; bytes]).unwrap();
    dir
}

fn record_use(dir: &Path, root: &Path, age_secs: u64) {
    write_cache_entry_meta(
        dir,
        &VerifyCacheEntryMeta {
            worktree_root: root.to_owned(),
            repo_id: "r1".into(),
            worktree_id: "w1".into(),
            last_used_epoch_secs: current_epoch_secs() - age_secs,
        },
    );
}

#[test]
fn gc_verify_cache_evicts_unleased_entries() {
    let cache = tempdir().unwrap();
    let root = cache.path();
    let dead_entry = artifact(root, "verify/dead-entry", 4096);
    record_use(&dead_entry, &root.join("missing-wt"), 0);
    let report = gc_verify_cache_in(root, DEFAULT_VERIFY_CACHE_MAX_BYTES, false).unwrap();
    assert_eq!(report.removed_dirs, 1);
    assert!(!dead_entry.exists());
}

#[test]
fn idle_entries_expire_below_the_cap_but_leased_entries_survive() {
    let cache = tempdir().unwrap();
    let root = cache.path();
    let old = artifact(root, "snapshots/old", 10);
    let busy = artifact(root, "node_deps/busy", 10);
    let recent = artifact(root, "verify/recent", 10);
    record_use(&old, root, MAX_IDLE_SECS);
    record_use(&busy, root, MAX_IDLE_SECS);
    record_use(&recent, root, MAX_IDLE_SECS - 3600);
    let lease = try_cache_lease(&busy, CacheArea::NodeDeps, false)
        .unwrap()
        .unwrap();
    let report = gc_verify_cache_in(root, DEFAULT_VERIFY_CACHE_MAX_BYTES, false).unwrap();
    assert_eq!((report.removed_dirs, report.remaining_dirs), (1, 2));
    assert!(!old.exists());
    assert!(busy.exists() && recent.exists());
    drop(lease);
    let report = gc_verify_cache_in(root, DEFAULT_VERIFY_CACHE_MAX_BYTES, false).unwrap();
    assert_eq!((report.removed_dirs, report.remaining_dirs), (1, 1));
    assert!(!busy.exists() && recent.exists());
}

#[cfg(unix)]
#[test]
fn only_above_the_cap_trim_oldest_crates_across_targets_to_three_quarters() {
    let cache = tempdir().unwrap();
    let root = cache.path();
    let deps = artifact(root, "verify/a/debug/deps", 55);
    let newest = artifact(root, "verify/a/debug/incremental/newest", 20);
    let old = artifact(root, "verify/a/debug/incremental/old", 25);
    let oldest = artifact(
        root,
        "verify/b/wasm32-unknown-unknown/release/incremental/lib",
        10,
    );
    for (dir, secs) in [(&old, 100), (&oldest, 200)] {
        fs::File::open(dir)
            .unwrap()
            .set_modified(SystemTime::now() - std::time::Duration::from_secs(secs))
            .unwrap();
    }
    let at_cap = gc_verify_cache_in(root, 110, false).unwrap();
    assert_eq!(at_cap.remaining_bytes, 110);
    assert_eq!(at_cap.reclaimed_bytes, 0);
    let report = gc_verify_cache_in(root, 100, false).unwrap();
    assert_eq!(report.removed_incremental_dirs, 2);
    assert_eq!((report.removed_dirs, report.remaining_dirs), (0, 2));
    assert_eq!((report.reclaimed_bytes, report.remaining_bytes), (35, 75));
    assert!(!report.size_scan_incomplete);
    assert!(!old.exists() && !oldest.exists());
    assert!(newest.exists() && deps.exists());
}

#[test]
fn whole_entry_fallback_uses_lru_without_counting_incremental_bytes_twice() {
    let cache = tempdir().unwrap();
    let root = cache.path();
    let target = root.join("verify/old");
    artifact(&target, "debug/incremental/lib", 10);
    artifact(&target, "debug/deps", 20);
    record_use(&target, root, 7200);
    let meta_bytes = fs::metadata(target.join(".olem-cache-meta.json"))
        .unwrap()
        .len();
    let snapshot = artifact(root, "snapshots/current/worktree/incremental/src", 50);
    let deps = artifact(root, "node_deps/current/baseline/incremental/lib", 25);
    let report = gc_verify_cache_in(root, 100, false).unwrap();
    assert_eq!(report.removed_incremental_dirs, 1);
    assert_eq!((report.removed_dirs, report.remaining_dirs), (1, 2));
    assert_eq!(report.reclaimed_bytes, meta_bytes + 30);
    assert_eq!(report.remaining_bytes, 75);
    assert!(!target.exists());
    assert!(snapshot.exists() && deps.exists());
}

#[test]
fn shared_build_lease_blocks_both_partial_and_full_eviction() {
    let cache = tempdir().unwrap();
    let root = cache.path();
    let target = root.join("verify/active");
    let unit = artifact(&target, "debug/incremental/lib", 20);
    let lease = try_cache_lease(&target, CacheArea::Target, false)
        .unwrap()
        .unwrap();
    for all in [false, true] {
        let report = gc_verify_cache_in(root, 1, all).unwrap();
        assert_eq!(report.remaining_bytes, 20);
        assert_eq!(report.reclaimed_bytes, 0);
        assert!(report.size_scan_incomplete);
        assert!(unit.exists());
    }
    drop(lease);
    let report = gc_verify_cache_in(root, u64::MAX, true).unwrap();
    assert_eq!(report.reclaimed_bytes, 20);
    assert_eq!(report.removed_incremental_dirs, 0);
    assert_eq!(report.removed_dirs, 1);
    assert!(!target.exists());
}

#[test]
fn a_build_that_refreshed_an_expired_entry_during_the_scan_keeps_it() {
    let cache = tempdir().unwrap();
    let root = cache.path();
    let target = artifact(root, "verify/active", 20);
    record_use(&target, root, MAX_IDLE_SECS);
    let mut entry = entries(root).unwrap().pop().unwrap();
    record_use(&target, root, 0);
    assert!(entry.lease(false).unwrap().is_none());
}

#[test]
fn incremental_recheck_requires_the_scanned_directory_timestamp() {
    let cache = tempdir().unwrap();
    let target = cache.path().join("verify/demo");
    artifact(&target, "debug/incremental/lib", 20);
    let mut scan = Scan::new();
    assert_eq!(scan.size(&target, Some(0)), 20);
    let mut unit = scan.incremental.pop().unwrap();
    assert!(unit.unchanged(&target).unwrap());
    unit.modified -= std::time::Duration::from_secs(60);
    assert!(!unit.unchanged(&target).unwrap());
}

#[cfg(unix)]
#[test]
fn replacing_incremental_parent_with_link_after_scan_preserves_moved_files() {
    let cache = tempdir().unwrap();
    let root = cache.path();
    let target = root.join("verify/demo");
    artifact(&target, "debug/incremental/lib", 20);
    let mut entries = entries(root).unwrap();
    let mut scan = Scan::new();
    entries[0].bytes = scan.size(&target, Some(0));
    let mut report = VerifyCacheGcReport {
        remaining_bytes: entries[0].bytes,
        remaining_dirs: 1,
        ..Default::default()
    };
    let moved = root.join("moved");
    fs::rename(target.join("debug"), &moved).unwrap();
    std::os::unix::fs::symlink(&moved, target.join("debug")).unwrap();
    trim_incremental(scan.incremental, &mut entries, 0, &mut report).unwrap();
    entries[0].remove(&mut report, false).unwrap();
    assert!(report.size_scan_incomplete);
    assert_eq!(report.reclaimed_bytes, 0);
    assert!(target.exists());
    assert!(moved.join("incremental/lib/data").exists());
}
