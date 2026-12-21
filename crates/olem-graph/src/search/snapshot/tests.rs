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
