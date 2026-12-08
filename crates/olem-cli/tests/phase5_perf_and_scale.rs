use olem_edit::apply_edits_with_tx;
use olem_graph::{execute_explore, index_rust_worktree, index_typescript_worktree};
use olem_proto::{
    ApplyRequest, EditStatus, ExploreQuery, ExploreRequest, ExploreResultItem, FileEdit,
    VerifyRequest, VerifyScope,
};
use olem_store::StoreHandle;
use olem_verify::run_verify;
use std::collections::BTreeMap;
use std::fs;
use tempfile::tempdir;

#[test]
fn search_preserves_nested_src_target_while_skipping_cargo_cachedir_and_caches_over_512_dirs() {
    let dir = tempdir().unwrap();
    let root = dir.path();

    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();

    // Nested source directory named `target` MUST NOT be skipped!
    fs::create_dir_all(root.join("src/target")).unwrap();
    fs::write(
        root.join("src/target/codegen.rs"),
        "pub fn emit_target_ir() -> i32 {\n    42\n}\n",
    )
    .unwrap();

    // Root Cargo build directory with CACHEDIR.TAG MUST be skipped!
    fs::create_dir_all(root.join("target/debug")).unwrap();
    fs::write(
        root.join("target/CACHEDIR.TAG"),
        "Signature: 8a477f597d28d172789f06886806bc55\n",
    )
    .unwrap();
    fs::write(
        root.join("target/debug/generated.rs"),
        "pub fn emit_target_ir() -> i32 {\n    999\n}\n",
    )
    .unwrap();

    // Create 560 subdirectories (> old 512 cliff) to exercise large-repo walk caching & in-memory glob
    for d in 0..560 {
        let sub = root.join(format!("crates/mod_{d:03}/src"));
        fs::create_dir_all(&sub).unwrap();
        if d % 80 == 0 {
            fs::write(
                sub.join("lib.rs"),
                format!("pub fn helper_{d}() -> usize {{ {d} }}\n"),
            )
            .unwrap();
        }
    }

    let req = ExploreRequest {
        worktree_root: None,
        queries: vec![
            ExploreQuery::Lexical {
                pattern: "emit_target_ir".into(),
                path: None,
                glob: Some("**/*.rs".into()),
                case_sensitive: Some(true),
                word: None,
                output_mode: None,
                max_results: None,
            },
            ExploreQuery::Ast {
                pattern: "pub fn emit_target_ir() -> i32 { $$$BODY }".into(),
                lang: Some("rust".into()),
                path: None,
                glob: None,
                max_results: None,
            },
        ],
        ..Default::default()
    };

    let resp = execute_explore(root, &req).unwrap();
    for idx in [0, 1] {
        match &resp.results[idx] {
            ExploreResultItem::Matches { matches, .. } => {
                assert_eq!(matches.len(), 1, "query {idx} matches: {matches:?}");
                assert_eq!(matches[0].path, "src/target/codegen.rs");
            }
            other => panic!("unexpected result[{idx}]: {other:?}"),
        }
    }

    // Second run exercises warm walk cache (>560 watched dirs) + in-memory glob filter
    let resp2 = execute_explore(root, &req).unwrap();
    match &resp2.results[0] {
        ExploreResultItem::Matches { matches, .. } => {
            assert_eq!(matches.len(), 1);
            assert_eq!(matches[0].path, "src/target/codegen.rs");
        }
        other => panic!("unexpected warm result: {other:?}"),
    }
}

#[test]
fn incremental_rust_and_ts_file_semantic_caches_update_on_single_file_edit() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("web")).unwrap();

    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"sem-inc\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(
        root.join("src/lib.rs"),
        "pub mod math;\npub fn run() -> i32 { math::compute(2) }\n",
    )
    .unwrap();
    fs::write(
        root.join("src/math.rs"),
        "pub fn compute(x: i32) -> i32 { x + 1 }\n",
    )
    .unwrap();

    fs::write(
        root.join("web/util.ts"),
        "export function formatPrice(n: number): string { return `$${n}`; }\n",
    )
    .unwrap();
    fs::write(
        root.join("web/app.ts"),
        "import { formatPrice } from './util';\nexport function render(): string { return formatPrice(10); }\n",
    )
    .unwrap();

    let rs1 = index_rust_worktree(root, "wt-test").unwrap();
    assert!(
        rs1.edges
            .iter()
            .any(|e| e.to_file == "src/math.rs" && e.to_symbol.contains("compute"))
    );

    let ts1 = index_typescript_worktree(root, "wt-test").unwrap();
    assert!(
        ts1.edges
            .iter()
            .any(|e| e.to_file == "web/util.ts" && e.to_symbol == "formatPrice")
    );

    // Modify only `src/math.rs` and `web/util.ts`; `src/lib.rs` and `web/app.ts` stay untouched in cache!
    fs::write(
        root.join("src/math.rs"),
        "pub fn compute(x: i32) -> i32 { x * 10 }\npub fn extra_api() -> bool { true }\n",
    )
    .unwrap();
    fs::write(
        root.join("web/util.ts"),
        "export function formatPrice(n: number): string { return `USD ${n}`; }\nexport function extraTs(): number { return 1; }\n",
    )
    .unwrap();

    let rs2 = index_rust_worktree(root, "wt-test").unwrap();
    assert_ne!(rs1.tree_stamp, rs2.tree_stamp);
    assert!(rs2.exports.iter().any(|ex| ex.symbol.contains("extra_api")));
    assert!(
        rs2.edges
            .iter()
            .any(|e| e.from_file == "src/lib.rs" && e.to_file == "src/math.rs")
    );

    let ts2 = index_typescript_worktree(root, "wt-test").unwrap();
    assert_ne!(ts1.tree_stamp, ts2.tree_stamp);
    assert!(ts2.exports.iter().any(|ex| ex.symbol == "extraTs"));
    assert!(
        ts2.edges
            .iter()
            .any(|e| e.from_file == "web/app.ts" && e.to_file == "web/util.ts")
    );
}

#[tokio::test]
async fn store_readonly_pool_serves_concurrent_reads_and_closes_cleanly_on_shutdown() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("pool.sqlite3");
    let store = StoreHandle::open(&db_path).unwrap();

    for i in 0..20 {
        store
            .kv_put(format!("k:{i}"), format!("val-{i}"))
            .await
            .unwrap();
    }
    let spill = store
        .spill_put("unit-test", "alpha error beta\ngamma delta\n".repeat(40))
        .await
        .unwrap();

    let mut handles = Vec::new();
    for t in 0..16 {
        let s = store.clone();
        let sid = spill.spill_id.clone();
        handles.push(tokio::spawn(async move {
            let key = format!("k:{}", t % 20);
            let got = s.kv_get(&key).await.unwrap();
            assert_eq!(got.as_deref(), Some(format!("val-{}", t % 20).as_str()));
            let page = s
                .spill_query(&sid, Some("error".into()), 0, 5)
                .await
                .unwrap();
            assert!(!page.chunks.is_empty());
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    store.shutdown().await;
    // After shutdown(), all reader connections are closed and WAL is truncated, allowing clean directory removal.
    fs::remove_dir_all(dir.path()).unwrap();
}

#[tokio::test]
async fn persistent_verify_snapshot_self_heals_dirty_test_artifacts_and_commits_multi_file_edits() {
    let cache_dir = tempdir().unwrap();
    let repo_dir = tempdir().unwrap();
    let root = repo_dir.path();
    fs::create_dir_all(root.join("src")).unwrap();

    for i in 0..6 {
        fs::write(
            root.join(format!("src/f{i}.rs")),
            format!("pub fn f{i}() -> usize {{ {i} }}\n"),
        )
        .unwrap();
    }

    // Exercise multi-file atomic commit in same parent directory (deduplicated dir fsync + barrier fsync)
    let edits: Vec<FileEdit> = (0..6)
        .map(|i| FileEdit::ReplaceSymbolBody {
            path: format!("src/f{i}.rs"),
            symbol: format!("f{i}"),
            replacement: format!("pub fn f{i}() -> usize {{ {} }}", i + 100),
        })
        .collect();
    let apply_resp = apply_edits_with_tx(
        root,
        Some(&root.join(".tx")),
        &ApplyRequest {
            worktree_root: None,
            op_id: None,
            edits,
            verify: None,
            best_effort: false,
        },
    )
    .unwrap();
    assert_eq!(apply_resp.edit_status, EditStatus::Committed);
    assert_eq!(apply_resp.files.len(), 6);

    // Exercise persistent snapshot self-healing across two consecutive runs:
    // Run 1 asserts `dirty_marker.tmp` does NOT exist yet, then creates `dirty_marker.tmp` inside snapshot.
    // Run 2 asserts `dirty_marker.tmp` WAS purged by incremental snapshot sync before running!
    let mut env_map = BTreeMap::new();
    env_map.insert(
        "OLEM_CACHE_DIR".to_string(),
        cache_dir.path().to_string_lossy().to_string(),
    );

    let req = VerifyRequest {
        worktree_root: None,
        scope: VerifyScope::Affected,
        changed_files: vec!["src/f0.rs".into()],
        commands: vec!["test ! -f dirty_marker.tmp && echo dirty > dirty_marker.tmp".to_string()],
        client_env: env_map,
        ..Default::default()
    };

    let r1 = run_verify(root, &req, None).await.unwrap();
    assert!(r1.passed, "run 1 failed: {}", r1.output);

    let r2 = run_verify(root, &req, None).await.unwrap();
    assert!(
        r2.passed,
        "run 2 failed (dirty_marker.tmp leaked across persistent snapshot!): {}",
        r2.output
    );
    assert_eq!(r1.input_snapshot_id, r2.input_snapshot_id);
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn build_watch_fixture(root: &std::path::Path) {
    for d in 0..140 {
        let sub = root.join(format!("pkg_{d:03}"));
        fs::create_dir_all(&sub).unwrap();
        for f in 0..8 {
            fs::write(
                sub.join(format!("file_{f}.txt")),
                format!("filler line {d} {f}\n"),
            )
            .unwrap();
        }
    }
    fs::create_dir_all(root.join("ignored_dir")).unwrap();
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn lexical_hit_count(root: &std::path::Path, marker: &str) -> usize {
    let req = ExploreRequest {
        worktree_root: None,
        queries: vec![ExploreQuery::Lexical {
            pattern: marker.into(),
            path: None,
            glob: None,
            case_sensitive: Some(true),
            word: None,
            output_mode: None,
            max_results: None,
        }],
        ..Default::default()
    };
    let resp = execute_explore(root, &req).unwrap();
    match &resp.results[0] {
        ExploreResultItem::Matches { matches, .. } => matches.len(),
        other => panic!("unexpected result: {other:?}"),
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn poll_hit_count(
    root: &std::path::Path,
    marker: &str,
    want: impl Fn(usize) -> bool,
) -> Option<usize> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        let n = lexical_hit_count(root, marker);
        if want(n) {
            return Some(n);
        }
        if std::time::Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn repeated_external_edits_to_same_file_are_each_observed_in_large_repo() {
    let dir = tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    build_watch_fixture(&root);
    let target = root.join("pkg_007/file_3.txt");

    assert_eq!(lexical_hit_count(&root, "WATCHMARK_M0"), 0);
    assert_eq!(lexical_hit_count(&root, "WATCHMARK_M0"), 0);

    let mut previous: Option<String> = None;
    for round in 1..=3 {
        let marker = format!("WATCHMARK_M{round}");
        fs::write(&target, format!("edited {marker}\n")).unwrap();
        assert_eq!(
            poll_hit_count(&root, &marker, |n| n == 1),
            Some(1),
            "round {round}: new marker never became searchable"
        );
        if let Some(prev) = previous {
            assert_eq!(
                poll_hit_count(&root, &prev, |n| n == 0),
                Some(0),
                "round {round}: stale marker {prev} still matches"
            );
        }
        previous = Some(marker);
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn repeated_gitignore_rewrites_invalidate_walk_cache_in_large_repo() {
    let dir = tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    build_watch_fixture(&root);
    fs::create_dir_all(root.join(".git")).unwrap();

    fs::write(root.join(".gitignore"), "ignored_dir/\n").unwrap();
    fs::write(root.join("ignored_dir/f.txt"), "payload GITIGNMARK_G\n").unwrap();

    assert_eq!(
        poll_hit_count(&root, "GITIGNMARK_G", |n| n == 0),
        Some(0),
        "ignored file must not match"
    );
    assert_eq!(lexical_hit_count(&root, "GITIGNMARK_G"), 0);

    fs::write(root.join(".gitignore"), "").unwrap();
    assert_eq!(
        poll_hit_count(&root, "GITIGNMARK_G", |n| n == 1),
        Some(1),
        "removing the ignore rule must expose the file"
    );

    fs::write(root.join(".gitignore"), "ignored_dir/\n").unwrap();
    assert_eq!(
        poll_hit_count(&root, "GITIGNMARK_G", |n| n == 0),
        Some(0),
        "re-adding the ignore rule must hide the file again"
    );
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn events_from_ignored_directories_are_dropped_but_new_directories_stay_tracked() {
    let dir = tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    build_watch_fixture(&root);
    fs::create_dir_all(root.join(".git")).unwrap();
    fs::write(root.join(".gitignore"), "target/\n").unwrap();
    fs::create_dir_all(root.join("target/deep/dir")).unwrap();

    assert_eq!(lexical_hit_count(&root, "D2WARM_NONE"), 0);
    assert_eq!(lexical_hit_count(&root, "D2WARM_NONE"), 0);

    for i in 0..3_000 {
        fs::write(
            root.join(format!("target/deep/dir/obj_{i:04}.o")),
            format!("object {i}\n"),
        )
        .unwrap();
    }
    fs::write(root.join("target/deep/dir/hidden.txt"), "D2HIDDEN\n").unwrap();

    let tracked = root.join("pkg_011/file_2.txt");
    fs::write(&tracked, "edited D2MARK_ONE\n").unwrap();
    assert_eq!(
        poll_hit_count(&root, "D2MARK_ONE", |n| n == 1),
        Some(1),
        "tracked edit must be found despite the ignored-dir write storm"
    );
    let (accepted, dropped, _overflows) =
        olem_graph::watch_event_counters(&root).expect("root watcher must exist");
    assert!(
        dropped > 0,
        "ignored-dir events must be dropped at the watcher"
    );
    assert!(accepted > 0);
    assert_eq!(lexical_hit_count(&root, "D2HIDDEN"), 0);

    fs::create_dir_all(root.join("fresh_dir")).unwrap();
    fs::write(root.join("fresh_dir/new.txt"), "first D2NEW_ONE\n").unwrap();
    assert_eq!(
        poll_hit_count(&root, "D2NEW_ONE", |n| n == 1),
        Some(1),
        "file in brand-new directory must be found"
    );
    fs::write(root.join("fresh_dir/new.txt"), "second D2NEW_TWO\n").unwrap();
    assert_eq!(
        poll_hit_count(&root, "D2NEW_TWO", |n| n == 1),
        Some(1),
        "rewrite inside the new directory must be found"
    );
    assert_eq!(poll_hit_count(&root, "D2NEW_ONE", |n| n == 0), Some(0));
}
