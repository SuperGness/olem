#[path = "../../test-support/cache.rs"]
mod test_cache;

#[path = "../../test-support/process.rs"]
mod isolated;
use isolated::rerun_with_env;

use olem_graph::execute_explore;
use olem_graph::trigram::{
    clear_trigram_memory_cache_for_tests, trigram_index_counters,
    wait_for_trigram_persist_for_tests,
};
use olem_proto::{ExploreQuery, ExploreRequest, ExploreResultItem};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};
use tempfile::tempdir;

static SERIAL: Mutex<()> = Mutex::new(());

fn make_old(path: &Path) {
    let f = fs::OpenOptions::new().write(true).open(path).unwrap();
    f.set_modified(SystemTime::now() - Duration::from_secs(3600))
        .unwrap();
}

fn write_old(path: &Path, content: &str) {
    fs::write(path, content).unwrap();
    make_old(path);
}

fn file_path(root: &Path, i: usize) -> PathBuf {
    root.join(format!("pkg_{:02}/f_{i:04}.txt", i / 20))
}

fn make_fixture(n: usize) -> (tempfile::TempDir, PathBuf) {
    let dir = tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    for i in 0..n {
        fs::create_dir_all(root.join(format!("pkg_{:02}", i / 20))).unwrap();
        write_old(
            &file_path(&root, i),
            &format!("line alpha_{i} tokfile_{i:04} common shared text\n"),
        );
    }
    (dir, root)
}

fn count(root: &Path, query: ExploreQuery) -> usize {
    let req = ExploreRequest {
        queries: vec![query],
        ..Default::default()
    };
    match &execute_explore(root, &req).unwrap().results[0] {
        ExploreResultItem::Matches { total_matches, .. } => *total_matches,
        other => panic!("unexpected: {other:?}"),
    }
}

fn lexical(pattern: &str) -> ExploreQuery {
    ExploreQuery::Lexical {
        pattern: pattern.into(),
        path: None,
        glob: None,
        case_sensitive: Some(true),
        word: None,
        output_mode: None,
        max_results: None,
    }
}

fn regex(pattern: &str) -> ExploreQuery {
    ExploreQuery::Regex {
        pattern: pattern.into(),
        path: None,
        glob: None,
        case_sensitive: Some(true),
        word: None,
        output_mode: None,
        max_results: None,
    }
}

fn query_set(root: &Path) -> Vec<usize> {
    vec![
        count(root, lexical("tokfile_0042")),
        count(root, regex("tokfile_00(1|2)[0-9]")),
        count(root, lexical("common shared text")),
        count(root, lexical("no_such_token_zzz")),
    ]
}

fn poll_count(root: &Path, pattern: &str, want: usize) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if count(root, lexical(pattern)) == want {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn persisted_path(root: &Path) -> PathBuf {
    olem_proto::discover_repo(root).trigram_index_path()
}

fn lock() -> std::sync::MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

fn build_and_save(root: &Path) -> Vec<usize> {
    clear_trigram_memory_cache_for_tests();
    let results = query_set(root);
    wait_for_trigram_persist_for_tests();
    results
}

#[test]
fn persisted_index_round_trips_and_reloads_without_full_build() {
    let _g = lock();
    let (_dir, root) = make_fixture(640);
    let baseline = build_and_save(&root);
    assert_eq!((baseline[0], baseline[1], baseline[3]), (1, 20, 0));
    assert!(
        persisted_path(&root).is_file(),
        "index file must be written"
    );

    let (builds0, loads0) = trigram_index_counters();
    clear_trigram_memory_cache_for_tests();
    assert_eq!(query_set(&root), baseline);
    let (builds1, loads1) = trigram_index_counters();
    assert_eq!(loads1 - loads0, 1);
    assert_eq!(builds1, builds0);
}

#[test]
fn test_discovery_preserves_skipped_files_after_disk_reload_and_path_remapping() {
    let _g = lock();
    let (_dir, root) = make_fixture(640);
    write_old(&root.join("billing.py"), "def charge(): pass\n");
    let blob = root.join("test_binary.py");
    write_old(&blob, "\0\u{1}\0");
    let large = root.join("test_large.py");
    fs::File::create(&large)
        .unwrap()
        .set_len(33 * 1024 * 1024)
        .unwrap();
    make_old(&large);
    build_and_save(&root);
    let inspect = || {
        let response = olem_graph::analyze_impact_shared(
            &root,
            &[],
            &[],
            &[],
            &["billing.py".into()],
            None,
            None,
        )
        .unwrap();
        response.test_search.unwrap().incomplete_files
    };
    assert_eq!(inspect(), 2);
    clear_trigram_memory_cache_for_tests();
    let (builds, loads) = trigram_index_counters();
    write_old(&root.join("a_new.txt"), "file added before both tests\n");
    assert_eq!(inspect(), 2);
    assert_eq!(trigram_index_counters(), (builds, loads + 1));
    fs::remove_file(blob).unwrap();
    olem_graph::invalidate_walk_cache_for_root(&root);
    assert_eq!(inspect(), 1);
    write_old(&large, "def test_ready(): pass\n");
    olem_graph::invalidate_walk_cache_for_root(&root);
    assert_eq!(inspect(), 0);
}

#[cfg(unix)]
#[test]
fn search_paths_still_identify_the_matched_file_after_reload() {
    let _g = lock();
    let (_dir, root) = make_fixture(640);
    fs::create_dir(root.join("src")).unwrap();
    write_old(&root.join(r"src\data.rs"), "marker_literal_path");
    write_old(&root.join("src/data.rs"), "marker_nested_path");
    let request = ExploreRequest {
        queries: vec![lexical("marker_")],
        ..Default::default()
    };
    for _ in 0..2 {
        clear_trigram_memory_cache_for_tests();
        let response = execute_explore(&root, &request).unwrap();
        wait_for_trigram_persist_for_tests();
        let ExploreResultItem::Matches { matches, .. } = &response.results[0] else {
            panic!("expected both marker matches");
        };
        assert_eq!(matches.len(), 2);
        for hit in matches {
            assert_eq!(fs::read_to_string(root.join(&hit.path)).unwrap(), hit.text);
        }
    }
}

#[test]
fn reload_reconciles_edits_adds_and_deletes_without_full_build() {
    let _g = lock();
    let (_dir, root) = make_fixture(640);
    build_and_save(&root);

    for i in [5usize, 100, 300] {
        write_old(&file_path(&root, i), &format!("rewritten NEWMARK_{i}\n"));
    }
    write_old(&root.join("pkg_00/added_a.txt"), "ADDED_ONE_MARK\n");
    write_old(&root.join("pkg_01/added_b.txt"), "ADDED_TWO_MARK\n");
    fs::remove_file(file_path(&root, 400)).unwrap();

    let (builds0, loads0) = trigram_index_counters();
    clear_trigram_memory_cache_for_tests();
    assert!(poll_count(&root, "ADDED_TWO_MARK", 1));
    assert!(poll_count(&root, "ADDED_ONE_MARK", 1));
    assert!(poll_count(&root, "NEWMARK_100", 1));
    assert_eq!(count(&root, lexical("NEWMARK_5")), 1);
    assert_eq!(count(&root, lexical("NEWMARK_300")), 1);
    assert_eq!(count(&root, lexical("tokfile_0005")), 0);
    assert_eq!(count(&root, lexical("tokfile_0100")), 0);
    assert_eq!(count(&root, lexical("tokfile_0400")), 0);
    assert_eq!(count(&root, lexical("tokfile_0401")), 1);
    let (builds1, loads1) = trigram_index_counters();
    assert_eq!(
        builds1, builds0,
        "small drift must not trigger a full build"
    );
    assert_eq!(loads1 - loads0, 1);
}

#[test]
fn too_many_changed_files_fall_back_to_full_build_with_correct_results() {
    let _g = lock();
    let (_dir, root) = make_fixture(720);
    build_and_save(&root);

    for i in 0..600usize {
        fs::write(
            file_path(&root, i),
            format!("bulk rewrite BULKMARK_{i:04}\n"),
        )
        .unwrap();
    }

    let (builds0, loads0) = trigram_index_counters();
    clear_trigram_memory_cache_for_tests();
    assert!(poll_count(&root, "BULKMARK_0599", 1));
    assert_eq!(count(&root, lexical("tokfile_0010")), 0);
    assert_eq!(count(&root, lexical("tokfile_0650")), 1);
    let (builds1, loads1) = trigram_index_counters();
    assert!(builds1 > builds0, "expected a full rebuild");
    assert_eq!(
        loads1, loads0,
        "oversized drift must not count as a disk load"
    );
}

#[test]
fn corrupted_truncated_or_wrong_version_files_are_ignored_and_rebuilt() {
    let _g = lock();
    let (_dir, root) = make_fixture(600);
    let baseline = build_and_save(&root);
    let path = persisted_path(&root);
    let good = fs::read(&path).unwrap();

    let mut flipped = good.clone();
    let mid = flipped.len() / 2;
    flipped[mid] ^= 0xFF;
    let truncated = good[..good.len() / 2].to_vec();
    let mut wrong_version = good.clone();
    wrong_version[8] = wrong_version[8].wrapping_add(7);

    for bad in [flipped, truncated, wrong_version] {
        fs::write(&path, &bad).unwrap();
        let (builds0, loads0) = trigram_index_counters();
        clear_trigram_memory_cache_for_tests();
        assert_eq!(query_set(&root), baseline);
        wait_for_trigram_persist_for_tests();
        let (builds1, loads1) = trigram_index_counters();
        assert_eq!(builds1 - builds0, 1, "bad file must force a full build");
        assert_eq!(loads1, loads0);
        let after = fs::read(&path).unwrap();
        assert_ne!(after, bad, "bad file must have been replaced");
        assert_eq!(&after[..8], b"OLEMTRI1");
    }
}

#[test]
fn racy_window_files_are_reextracted_after_reload() {
    let _g = lock();
    let (_dir, root) = make_fixture(620);
    let racy = file_path(&root, 77);
    fs::write(&racy, "recent write RACY_AAAA\n").unwrap();
    build_and_save(&root);
    assert_eq!(count(&root, lexical("RACY_AAAA")), 1);

    let orig_mtime = fs::metadata(&racy).unwrap().modified().unwrap();
    fs::write(&racy, "recent write RACY_BBBB\n").unwrap();
    let f = fs::OpenOptions::new().write(true).open(&racy).unwrap();
    f.set_modified(orig_mtime).unwrap();
    drop(f);

    clear_trigram_memory_cache_for_tests();
    assert!(poll_count(&root, "RACY_BBBB", 1));
    assert_eq!(count(&root, lexical("RACY_AAAA")), 0);
}

#[tokio::test]
async fn persistence_can_be_disabled_by_env() {
    if rerun_with_env(
        persistence_can_be_disabled_by_env,
        &[("OLEM_DISABLE_TRIGRAM_PERSIST", Some("1"))],
    )
    .await
    {
        return;
    }
    let _g = lock();
    let (_dir, root) = make_fixture(600);
    clear_trigram_memory_cache_for_tests();
    let res = query_set(&root);
    wait_for_trigram_persist_for_tests();
    let exists = persisted_path(&root).exists();
    assert_eq!(res[0], 1);
    assert!(
        !exists,
        "no file may be written when persistence is disabled"
    );
}

#[tokio::test]
async fn search_sees_immediate_edits_and_creates_without_a_native_watcher() {
    if rerun_with_env(
        search_sees_immediate_edits_and_creates_without_a_native_watcher,
        &[
            ("OLEM_DISABLE_FSWATCH", Some("1")),
            ("OLEM_DISABLE_TRIGRAM_PERSIST", Some("1")),
        ],
    )
    .await
    {
        return;
    }
    let _g = lock();
    let (_dir, root) = make_fixture(4096);
    for i in 0..320 {
        fs::create_dir(root.join(format!("extra_{i}"))).unwrap();
    }
    assert_eq!(count(&root, lexical("freshly_written")), 0);
    assert_eq!(count(&root, lexical("tokfile_0042")), 1);
    fs::write(file_path(&root, 42), "freshly_written").unwrap();
    assert_eq!(count(&root, lexical("freshly_written")), 1);
    fs::write(root.join("extra_2/new.txt"), "freshly_written").unwrap();
    assert_eq!(count(&root, lexical("freshly_written")), 2);
    assert_eq!(count(&root, lexical("tokfile_0042")), 0);
}
