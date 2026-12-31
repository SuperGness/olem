use super::*;
use serde_json::json;
use std::fs;

fn git(root: &Path, args: &[&str]) {
    assert!(crate::test_git::run(root, args).success(), "git {args:?}");
}

fn fixture() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    git(root, &["init", "-q", "-b", "main"]);
    fs::create_dir(root.join("src")).unwrap();
    fs::write(
        root.join("src/with space.rs"),
        "pub fn old_value(v: i32) -> i32 { v + 7 }\n",
    )
    .unwrap();
    fs::write(root.join("src/only.rs"), "pub fn old_only() {}\n").unwrap();
    let wide: Vec<_> = "\u{feff}old_value\n"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    fs::write(root.join("wide.txt"), wide).unwrap();
    fs::write(root.join("binary"), b"abc\0old_value\n").unwrap();
    fs::write(root.join(".env"), "PRIVATE=old_value\n").unwrap();
    git(root, &["add", "-f", "."]);
    git(
        root,
        &[
            "-c",
            "user.name=Olem",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            "snapshot",
        ],
    );
    git(root, &["update-ref", "refs/remotes/origin/release", "HEAD"]);
    tmp
}

#[test]
fn snapshot_matches_worktree_search_and_ignores_later_edits() {
    let tmp = fixture();
    let root = tmp.path();
    let mut request: ExploreRequest = serde_json::from_value(json!({
        "queries": [
            {"kind":"lexical", "pattern":"old_value"},
            {"kind":"regex", "pattern":"v \\+ [0-9]+", "glob":"*.rs", "path":"src"},
            {"kind":"ast", "pattern":"pub fn old_value($V: i32) -> i32 { $$$B }", "lang":"rust"},
            {"kind":"files", "pattern":"*.rs", "path":"src"},
            {"kind":"lexical", "pattern":"old_only", "output_mode":"files_with_matches"},
            {"kind":"outline", "paths":["src/only.rs"]},
            {"kind":"regex", "pattern":"old_", "output_mode":"count", "glob":"*.rs"}
        ],
        "outline_paths":["src/with space.rs"]
    }))
    .unwrap();
    let expected = execute_explore(root, &request).unwrap();
    fs::write(root.join("src/with space.rs"), "pub fn changed() {}\n").unwrap();
    fs::remove_file(root.join("src/only.rs")).unwrap();
    fs::write(root.join("src/dirty.rs"), "pub fn old_value() {}\n").unwrap();
    request.git_ref = Some("origin/release".into());
    let resp = execute_explore(root, &request).unwrap();
    assert!(resp.git_commit.is_some());
    assert_eq!(resp.redacted_paths, [".env"]);
    assert_eq!(
        serde_json::to_value(&resp.results).unwrap(),
        serde_json::to_value(&expected.results).unwrap()
    );
    assert!(
        matches!(&resp.results[0], ExploreResultItem::Matches { total_matches: 2, matches, .. }
        if matches.iter().any(|m| m.path == "wide.txt"))
    );
    assert!(matches!(
        &resp.results[2],
        ExploreResultItem::Matches {
            total_matches: 1,
            ..
        }
    ));
    assert!(
        matches!(&resp.results[3], ExploreResultItem::Matches { files, .. } if files == &["src/only.rs", "src/with space.rs"])
    );
    assert!(
        matches!(resp.results.last().unwrap(), ExploreResultItem::Outlines {outlines} if outlines.len() == 2)
    );
}

#[test]
fn shared_ast_literals_keep_query_positions_across_the_mask_boundary() {
    let tmp = fixture();
    let hit =
        json!({"kind":"ast", "pattern":"pub fn old_value($V: i32) -> i32 { $$$B }", "lang":"rust"});
    let miss =
        json!({"kind":"ast", "pattern":"pub fn old_value($V: u64) -> i32 { $$$B }", "lang":"rust"});
    let mut queries = vec![miss; 67];
    queries[0] = json!({"kind":"lexical", "pattern":"old_only"});
    for i in [1, 63, 64] {
        queries[i] = hit.clone();
    }
    queries[65] = json!({"kind":"ast", "pattern":"pub fn $NAME() { $$$BODY }", "lang":"rust"});
    // The indexed Rust APIs accept arbitrary batch lengths and non-contiguous caller IDs.
    let queries: Vec<_> = queries
        .into_iter()
        .enumerate()
        .map(|(i, q)| (i * 3 + 7, serde_json::from_value(q).unwrap()))
        .collect();
    let tree = SourceSnapshot::open(tmp.path(), "HEAD").unwrap();
    for result in [
        execute_explore_indexed(tmp.path(), &queries).unwrap(),
        execute_explore_snapshot_indexed(tmp.path(), &tree, &queries, None).unwrap(),
    ] {
        assert_eq!(result.results.len(), queries.len());
        for (i, item) in result.results.iter().enumerate() {
            let ExploreResultItem::Matches {
                query_index,
                total_matches,
                matches,
                ..
            } = item
            else {
                panic!("{item:?}");
            };
            let expected = match i {
                0 | 65 => Some("src/only.rs"),
                1 | 63 | 64 => Some("src/with space.rs"),
                _ => None,
            };
            assert_eq!(
                (*query_index, *total_matches),
                (queries[i].0, usize::from(expected.is_some()))
            );
            assert_eq!(matches.first().map(|m| m.path.as_str()), expected);
        }
    }
}

#[test]
fn warm_snapshot_search_skips_unrelated_blobs_without_hiding_changed_files() {
    let tmp = fixture();
    let root = tmp.path();
    for i in 0..crate::trigram::TRIGRAM_MIN_FILES {
        fs::write(
            root.join(format!("src/file_{i}.rs")),
            format!("pub fn sample_{i}() {{}}\n"),
        )
        .unwrap();
    }
    let commit = || {
        git(root, &["add", "-f", "."]);
        git(
            root,
            &[
                "-c",
                "user.name=Olem",
                "-c",
                "user.email=test@example.invalid",
                "commit",
                "-qm",
                "update",
            ],
        );
    };
    commit();
    let run = |rev: &str, queries: serde_json::Value| {
        let bucket = Arc::new(olem_proto::DiskIoBucket::default());
        let _io = olem_proto::attach_disk_io_bucket(Some(bucket.clone()));
        let req = serde_json::from_value(json!({"git_ref": rev, "queries":queries})).unwrap();
        let out = execute_explore(root, &req).unwrap();
        (out, bucket.snapshot().read_bytes)
    };
    let query = json!([{"kind":"lexical", "pattern":"old_value"}]);
    let (cold, cold_bytes) = run("HEAD", query.clone());
    let (warm, warm_bytes) = run("HEAD", query.clone());
    assert_eq!(
        serde_json::to_value(&cold).unwrap(),
        serde_json::to_value(&warm).unwrap()
    );
    assert!(
        cold_bytes > 10_000 && warm_bytes < cold_bytes / 10,
        "cold={cold_bytes}, warm={warm_bytes}"
    );
    assert!(matches!(
        warm.results[0],
        ExploreResultItem::Matches {
            total_matches: 2,
            ..
        }
    ));
    let (mixed, _) = run(
        "HEAD",
        json!([
            {"kind":"regex", "pattern":"samp[l]e_17\\b"},
            {"kind":"ast", "pattern":"pub fn old_value($V: i32) -> i32 { $$$B }", "lang":"rust"},
            {"kind":"lexical", "pattern":"OLD_ONLY", "case_sensitive":false}
        ]),
    );
    for item in &mixed.results {
        assert!(
            matches!(
                item,
                ExploreResultItem::Matches {
                    total_matches: 1,
                    ..
                }
            ),
            "{item:?}"
        );
    }
    let (short, _) = run("HEAD", json!([{"kind":"lexical","pattern":"+"}]));
    assert!(matches!(
        short.results[0],
        ExploreResultItem::Matches {
            total_matches: 1,
            ..
        }
    ));
    fs::write(root.join("src/file_12.rs"), "pub fn old_value() {}\n").unwrap();
    commit();
    let (changed, _) = run("HEAD", query.clone());
    assert!(matches!(
        changed.results[0],
        ExploreResultItem::Matches {
            total_matches: 3,
            ..
        }
    ));
    let (old, _) = run("HEAD^", query);
    assert_eq!(
        serde_json::to_value(cold).unwrap(),
        serde_json::to_value(old).unwrap()
    );
}

#[test]
fn mixed_worktree_and_snapshot_queries_rank_across_chunks_after_truncation() {
    let tmp = fixture();
    let root = tmp.path();
    let dir = root.join("group");
    fs::create_dir(&dir).unwrap();
    for i in 0..513 {
        let body = match i {
            0 => "#[test]\nfn Qx() {}\nfn Fd() {}\n// Jx\n",
            512 => "fn Qx() {}\nfn Fd() {}\n#[test]\nfn Jx() {}\n",
            _ => "fn Fd() {}\n",
        };
        fs::write(dir.join(format!("{i:03}.rs")), body).unwrap();
    }
    git(root, &["add", "group"]);
    git(
        root,
        &[
            "-c",
            "user.name=Olem",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            "ranking windows",
        ],
    );
    // Two-byte terms keep all 513 candidates even with the trigram index enabled.
    let req = serde_json::from_value(json!({"queries":[
        {"kind":"lexical", "pattern":"Fd", "path":"group", "max_results":1},
        {"kind":"regex", "pattern":"Qx", "path":"group", "max_results":1},
        {"kind":"ast", "pattern":"fn Qx() { $$$BODY }", "lang":"rust", "path":"group", "max_results":1},
        {"kind":"lexical", "pattern":"Qx", "path":"group", "max_results":2},
        {"kind":"lexical", "pattern":"Fd", "path":"group", "output_mode":"count"},
        {"kind":"lexical", "pattern":"Jx", "path":"group", "max_results":1}
    ]}))
    .unwrap();
    let worktree = execute_explore(root, &req).unwrap();
    let snapshot = SourceSnapshot::open(root, "HEAD").unwrap();
    let historical = execute_explore_with_snapshot(root, &req, &snapshot, None, None).unwrap();
    assert_eq!(
        serde_json::to_value(&worktree.results).unwrap(),
        serde_json::to_value(&historical.results).unwrap()
    );
    assert!(matches!(
        &worktree.results[0],
        ExploreResultItem::Matches {
            total_matches: 256, count_truncated: true, matches, not_shown, ..
        } if matches.len() == 1 && matches[0].path == "group/000.rs" && not_shown.len() == 3
    ));
    for result in &worktree.results[1..3] {
        assert!(
            matches!(
                result,
                ExploreResultItem::Matches {
                    total_matches: 2, count_truncated: false, matches, not_shown, ..
                } if matches.len() == 1 && matches[0].path == "group/512.rs"
                    && not_shown == &[("group/000.rs".into(), 1)]
            ),
            "{result:?}"
        );
    }
    assert!(matches!(
        &worktree.results[3],
        ExploreResultItem::Matches { matches, not_shown, .. }
            if matches.len() == 2 && matches[0].path == "group/000.rs"
                && matches[1].path == "group/512.rs" && not_shown.is_empty()
    ));
    assert!(matches!(
        worktree.results[4],
        ExploreResultItem::Matches {
            total_matches: 513,
            count_truncated: false,
            ..
        }
    ));
    // The final batch alone fits the cap. Its test definition must still rank
    // below a production comment carried over from the first batch.
    assert!(matches!(
        &worktree.results[5],
        ExploreResultItem::Matches { total_matches: 2, matches, .. }
            if matches.len() == 1 && matches[0].text == "// Jx"
    ));
}

#[test]
fn ranking_spans_multiple_blob_reads_within_one_file_chunk() {
    let tmp = fixture();
    let root = tmp.path();
    // Two files fit one candidate chunk, but not one 8 MiB blob read.
    let padding = " ".repeat(4 * 1024 * 1024);
    for (name, attr) in [("a.rs", "#[test]\n"), ("b.rs", "")] {
        fs::write(
            root.join(name),
            format!("{attr}fn RankMe() {{}}\n//{padding}\n"),
        )
        .unwrap();
    }
    git(root, &["add", "a.rs", "b.rs"]);
    git(
        root,
        &[
            "-c",
            "user.name=Olem",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            "multiple blob reads",
        ],
    );
    let req = serde_json::from_value(json!({"queries":[
        {"kind":"lexical", "pattern":"RankMe", "max_results":1}
    ]}))
    .unwrap();
    let worktree = execute_explore(root, &req).unwrap();
    let snapshot = SourceSnapshot::open(root, "HEAD").unwrap();
    let historical = execute_explore_with_snapshot(root, &req, &snapshot, None, None).unwrap();
    assert_eq!(
        serde_json::to_value(&worktree.results).unwrap(),
        serde_json::to_value(&historical.results).unwrap()
    );
    assert!(matches!(
        &historical.results[0],
        ExploreResultItem::Matches { total_matches: 2, count_truncated: false, matches, not_shown, .. }
            if matches.len() == 1 && matches[0].path == "b.rs" && matches[0].line == 1
                && not_shown == &[("a.rs".into(), 1)]
    ));
}

#[test]
fn truncated_text_query_stops_loading_unrelated_blobs_for_remaining_ast_query() {
    let tmp = fixture();
    let root = tmp.path();
    let text = "x\n".repeat(1024);
    for i in 0..512 {
        fs::write(root.join(format!("a{i:03}.txt")), &text).unwrap();
    }
    git(root, &["add", "-f", "."]);
    git(
        root,
        &[
            "-c",
            "user.name=Olem",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            "text files",
        ],
    );
    let snapshot = SourceSnapshot::open(root, "HEAD").unwrap();
    let req = serde_json::from_value(json!({"queries":[
        {"kind":"lexical", "pattern":"x", "max_results":1},
        {"kind":"ast", "pattern":"pub fn old_only() { $$$BODY }", "lang":"rust"}
    ]}))
    .unwrap();
    let bucket = Arc::new(olem_proto::DiskIoBucket::default());
    let _guard = olem_proto::attach_disk_io_bucket(Some(bucket.clone()));
    let response = execute_explore_with_snapshot(root, &req, &snapshot, None, None).unwrap();
    assert!(matches!(response.results.as_slice(), [
        ExploreResultItem::Matches { count_truncated: true, matches: first, .. },
        ExploreResultItem::Matches { total_matches: 1, matches: last, .. }
    ] if first.len() == 1 && last[0].path == "src/only.rs"));
    // Only the first ranking window needs text files. Leave room for the small Rust fixtures.
    let bytes = bucket.snapshot().read_bytes;
    assert!(
        bytes <= (256 * text.len() + 4096) as u64,
        "read {bytes} bytes"
    );
}

#[test]
fn snapshot_reports_bad_scopes_per_query_and_honors_cancellation() {
    let tmp = fixture();
    let request: ExploreRequest = serde_json::from_value(json!({
        "git_ref":"HEAD", "queries":[
            {"kind":"files","path":"../escape"},
            {"kind":"lexical","pattern":"old_only","path":"src/only.rs"},
            {"kind":"regex","pattern":"x","path":"missing"},
            {"kind":"files","path":".env"}
        ]
    }))
    .unwrap();
    let result = execute_explore(tmp.path(), &request).unwrap();
    assert!(matches!(
        &result.results[..],
        [
            ExploreResultItem::Error { query_index: 0, .. },
            ExploreResultItem::Matches {
                query_index: 1,
                total_matches: 1,
                ..
            },
            ExploreResultItem::Error { query_index: 2, .. },
            ExploreResultItem::Matches {
                query_index: 3,
                total_matches: 0,
                ..
            },
        ]
    ));
    assert_eq!(result.redacted_paths, [".env"]);
    let flag = AtomicBool::new(true);
    assert!(
        execute_explore_cancellable(tmp.path(), &request, Some(&flag), None)
            .unwrap_err()
            .to_string()
            .contains("cancelled")
    );
}

#[test]
fn worktree_only_lists_and_git_grep_points_to_git_ref() {
    let tmp = fixture();
    let linked = tempfile::tempdir().unwrap();
    let path = linked.path().join("linked tree");
    let root = tmp.path();
    git(
        root,
        &[
            "worktree",
            "add",
            "-q",
            "--detach",
            path.to_str().unwrap(),
            "HEAD",
        ],
    );
    let redacted = Mutex::new(Vec::new());
    for args in ["worktree list", "worktree list --porcelain"] {
        let text = execute_readonly_git(root, args, &redacted).unwrap();
        assert!(
            text.contains("linked tree") && text.contains("detached") && text.contains("main"),
            "{text}"
        );
    }
    for args in [
        "worktree",
        "worktree add b",
        "worktree list --porcelain -z",
        "worktree list --verbose",
        "worktree prune",
        "worktree remove nope",
        "worktree move a b",
        "worktree lock a",
        "worktree list --",
    ] {
        assert!(
            execute_readonly_git(root, args, &redacted)
                .unwrap_err()
                .contains("only 'git worktree list'"),
            "{args}"
        );
    }
    let error = execute_readonly_git(root, "grep needle HEAD", &redacted).unwrap_err();
    assert!(error.contains("git_ref") && error.contains("lexical"));
    assert_eq!(
        git_show_file("show 'origin/release:src/with space.rs'"),
        Some(("origin/release".into(), "src/with space.rs".into()))
    );
    for args in [
        "show HEAD",
        "show :stage",
        "show HEAD:",
        "show HEAD:../outside",
        "show --stat HEAD",
        "show HEAD -- src/a.rs",
        "show --help:bad",
    ] {
        assert_eq!(git_show_file(args), None, "{args}");
    }
}
