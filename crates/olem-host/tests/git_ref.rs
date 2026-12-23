#[path = "../../test-support/cache.rs"]
mod test_cache;
#[path = "../../test-support/git.rs"]
mod test_git;

use olem_host::{OlemEngine, OlemMcpServer};
use olem_proto::{ExploreRequest, ExploreResultItem, HostKind, OlemMode};
use serde_json::{Value, json};
use std::{fs, path::Path};

fn git(root: &Path, args: &[&str]) {
    assert!(test_git::run(root, args).success(), "git {args:?}");
}

fn commit(root: &Path, message: &str) {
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
            message,
        ],
    );
}

fn repo() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    git(root, &["init", "-q", "-b", "main"]);
    fs::create_dir(root.join("src")).unwrap();
    fs::write(
        root.join("src/same.rs"),
        "pub fn from_commit() -> u32 {\n    12345\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("src/removed.rs"),
        "pub fn only_in_history() {\n    from_commit();\n}\n",
    )
    .unwrap();
    fs::write(root.join(".env"), "HISTORICAL_PRIVATE_FIELD=fixture\n").unwrap();
    fs::write(
        root.join("credentials.txt"),
        "Bearer\nexampleValue1234567890\nafter\n",
    )
    .unwrap();
    commit(root, "committed files");
    git(root, &["update-ref", "refs/remotes/origin/release", "HEAD"]);
    fs::remove_file(root.join("src/removed.rs")).unwrap();
    fs::write(root.join("src/same.rs"), "pub fn from_worktree() {}\n").unwrap();
    fs::write(root.join(".env"), "WORKTREE_PRIVATE_FIELD=fixture\n").unwrap();
    fs::write(root.join("credentials.txt"), "harmless\nworktree\n").unwrap();
    tmp
}

#[tokio::test]
async fn scoped_misses_can_widen_and_redirect_within_the_same_commit() {
    let tmp = repo();
    let server = OlemMcpServer::direct(OlemEngine::open(tmp.path()).unwrap());
    for args in [
        json!({"git_ref":"HEAD", "queries":[{"kind":"lexical", "pattern":"only_in_history", "path":"src/same.rs"}]}),
        json!({"git_ref":"HEAD", "queries":[{"kind":"files", "path":"removed.rs"}]}),
        json!({"git_ref":"HEAD", "read_files":["src/same.rs#only_in_history"]}),
    ] {
        let text = server.invoke_tool_json("olem_explore", args).await.unwrap();
        assert!(text.contains("src/removed.rs"), "{text}");
        assert!(
            !text.contains("from_worktree") && !text.contains("rev="),
            "{text}"
        );
    }
}

#[tokio::test]
async fn blob_cache_checks_each_path_and_keeps_outlines_language_specific() {
    let tmp = repo();
    let root = tmp.path();
    let source = "pub fn shared_blob() {}\n";
    for name in ["alias.rs", "copy.txt", ".env"] {
        fs::write(root.join(name), source).unwrap();
    }
    commit(root, "three paths, one object");
    let engine = OlemEngine::open(root).unwrap();
    let server = OlemMcpServer::direct(engine.clone());
    let rust = server
        .invoke_tool_json(
            "olem_explore",
            json!({"git_ref":"HEAD", "outline_paths":["alias.rs"]}),
        )
        .await
        .unwrap();
    assert!(rust.contains("shared_blob"), "{rust}");
    let plain = server
        .invoke_tool_json(
            "olem_explore",
            json!({"git_ref":"HEAD", "outline_paths":["copy.txt"]}),
        )
        .await
        .unwrap();
    assert!(!plain.contains("shared_blob"), "{plain}");
    let blocked = server
        .invoke_tool_json(
            "olem_explore",
            json!({"git_ref":"HEAD", "read_files":[".env"]}),
        )
        .await
        .unwrap();
    assert!(
        blocked.contains("Redacted") && !blocked.contains("shared_blob"),
        "{blocked}"
    );
    fs::write(root.join("alias.rs"), "pub fn new_blob() {}\n").unwrap();
    commit(root, "different object at same path");
    let new = server
        .invoke_tool_json(
            "olem_explore",
            json!({"git_ref":"HEAD", "read_files":["alias.rs?fresh", "copy.txt?fresh"]}),
        )
        .await
        .unwrap();
    assert!(
        new.contains("new_blob") && new.contains("shared_blob"),
        "{new}"
    );
    let stats = engine.explore_io_parse_stats();
    assert_eq!(
        (
            stats.files_read,
            stats.files_decoded,
            stats.git_source_entries
        ),
        (2, 2, 2)
    );
}

#[tokio::test]
async fn cached_aliases_report_the_document_limit_per_file_in_request_order() {
    let tmp = repo();
    let root = tmp.path();
    // Each path consumes roughly 9 MiB of the 128 MiB document budget on
    // 64-bit hosts. One copy of the source and offsets fits in the blob cache.
    let contents = format!("first line\n{}", "\n".repeat(1024 * 1024));
    let count = 128 / (1 + std::mem::size_of::<usize>()) + 1;
    let mut reads = Vec::new();
    for i in 0..count {
        let path = format!("dense-{i}.txt");
        fs::write(root.join(&path), &contents).unwrap();
        reads.push(format!("{path}:1-1?fresh"));
    }
    fs::write(root.join("small.txt"), "last line\n").unwrap();
    reads.push("small.txt:1-1?fresh".into());
    commit(root, "aliases");
    let engine = OlemEngine::open(root).unwrap();
    for _ in 0..2 {
        let resp = engine
            .explore(ExploreRequest {
                git_ref: Some("HEAD".into()),
                read_files: reads.clone(),
                ..Default::default()
            })
            .await
            .unwrap();
        let ExploreResultItem::Slices { slices } = &resp.results[0] else {
            panic!("{resp:?}")
        };
        assert_eq!(slices.len(), count + 1);
        assert_eq!(slices[0].content, "1|first line");
        assert_eq!(slices[count - 1].path, format!("dense-{}.txt", count - 1));
        assert!(slices[count - 1].content.contains("execution byte limit"));
        assert_eq!(slices[count].content, "1|last line");
    }
    assert_eq!(engine.explore_io_parse_stats().files_read, 2);
}

#[tokio::test]
async fn identical_blobs_in_one_batch_are_read_once_and_evict_in_lru_order() {
    let tmp = repo();
    let root = tmp.path();
    for i in 0..129 {
        fs::write(root.join(format!("item-{i}.txt")), format!("body {i}\n")).unwrap();
    }
    fs::copy(root.join("item-0.txt"), root.join("alias.txt")).unwrap();
    commit(root, "cache pressure");
    let engine = OlemEngine::open(root).unwrap();
    let read = |names: Vec<String>| {
        engine.explore(ExploreRequest {
            git_ref: Some("HEAD".into()),
            read_files: names,
            ..Default::default()
        })
    };
    read(vec!["item-0.txt?fresh".into(), "alias.txt?fresh".into()])
        .await
        .unwrap();
    assert_eq!(engine.explore_io_parse_stats().files_read, 1);
    for chunk in (1..128).collect::<Vec<_>>().chunks(20) {
        read(
            chunk
                .iter()
                .map(|i| format!("item-{i}.txt?fresh"))
                .collect(),
        )
        .await
        .unwrap();
    }
    assert_eq!(engine.explore_io_parse_stats().git_source_entries, 128);
    read(vec!["alias.txt?fresh".into()]).await.unwrap();
    read(vec!["item-128.txt?fresh".into()]).await.unwrap();
    read(vec!["item-0.txt?fresh".into()]).await.unwrap();
    let stats = engine.explore_io_parse_stats();
    assert_eq!((stats.files_read, stats.git_source_entries), (129, 128));
}

#[tokio::test]
async fn git_ref_selects_one_source_for_every_mode_and_all_attachments() {
    let tmp = repo();
    let engine = OlemEngine::open(tmp.path()).unwrap();
    for mode in [OlemMode::Lite, OlemMode::Full] {
        let server = OlemMcpServer::direct_with_options(engine.clone(), mode, HostKind::Codex);
        let result = server
            .invoke_tool_json(
                "olem_explore",
                json!({
                    "git_ref":"origin/release",
                    "queries":[
                        {"kind":"lexical","pattern":"only_in_history"},
                        {"kind":"regex","pattern":"12345"},
                        {"kind":"files","glob":"*.rs"}
                    ],
                    "outline_paths":["src"],
                    "read_files":["src/same.rs#from_commit", "src/removed.rs:2-2", ".env"]
                }),
            )
            .await
            .unwrap();
        for expected in [
            "git_ref=",
            "read-only",
            "only_in_history",
            "1|pub fn from_commit",
            "2|    from_commit();",
            "Redacted sensitive paths",
        ] {
            assert!(result.contains(expected), "{expected} missing in {result}");
        }
        for forbidden in [
            "from_worktree",
            "WORKTREE_PRIVATE_FIELD",
            "HISTORICAL_PRIVATE_FIELD",
            "rev=",
            "[olem L0 map]",
        ] {
            assert!(!result.contains(forbidden), "{forbidden} in {result}");
        }
        let dir = server
            .invoke_tool_json(
                "olem_explore",
                json!({"git_ref":"HEAD", "read_files":["src"]}),
            )
            .await
            .unwrap();
        assert!(
            dir.contains("Outline src/removed.rs") && !dir.contains("from_worktree"),
            "{dir}"
        );
        let miss = server
            .invoke_tool_json(
                "olem_explore",
                json!({"git_ref":"HEAD", "queries":[{"kind":"lexical","pattern":"from_worktree"}]}),
            )
            .await
            .unwrap();
        assert!(
            miss.contains("total=0") && !miss.contains("[token-fallback]"),
            "{miss}"
        );
    }
}

#[tokio::test]
async fn history_uses_the_blob_for_context_redaction_and_never_uses_local_fallbacks() {
    let tmp = repo();
    let server = OlemMcpServer::direct(OlemEngine::open(tmp.path()).unwrap());
    let result = server
        .invoke_tool_json(
            "olem_explore",
            json!({"git_ref":"HEAD", "queries":[{"kind":"lexical","pattern":"exampleValue"}]}),
        )
        .await
        .unwrap();
    assert!(
        result.contains("REDACTED_SECRET") && !result.contains("exampleValue123"),
        "{result}"
    );
    let result = server
        .invoke_tool_json(
            "olem_explore",
            json!({"git_ref":"HEAD", "read_files":["credentials.txt:2-3"]}),
        )
        .await
        .unwrap();
    assert!(
        result.contains("3|after") && !result.contains("exampleValue"),
        "{result}"
    );
    for args in [
        json!({"git_ref":"not-a-version", "read_files":["src/same.rs"]}),
        json!({"git_ref":"HEAD", "read_files":["../outside"]}),
        json!({"git_ref":"HEAD", "read_files":["missing.rs"]}),
        json!({"git_ref":"HEAD", "queries":[{"kind":"git", "args":"status"}]}),
        json!({"git_ref":"HEAD", "queries":[{"kind":"spill", "spill_id":"missing"}]}),
        json!({"queries":[{"kind":"files","git_ref":"HEAD"}]}),
    ] {
        let err = server
            .invoke_tool_json("olem_explore", args)
            .await
            .unwrap_err();
        assert!(!err.to_string().contains("from_worktree"), "{err}");
    }
}

#[tokio::test]
async fn git_show_directory_still_lists_the_tree() {
    let tmp = repo();
    let server = OlemMcpServer::direct(OlemEngine::open(tmp.path()).unwrap());
    let text = server
        .invoke_tool_json(
            "olem_explore",
            json!({"queries":[{"kind":"git", "args":"show HEAD:src"}]}),
        )
        .await
        .unwrap();
    assert!(
        text.contains("git show HEAD:src") && text.contains("removed.rs"),
        "{text}"
    );
    assert!(
        !text.contains("only_in_history") && !text.contains("Outline"),
        "{text}"
    );
}

#[tokio::test]
async fn mixed_git_show_keeps_each_result_and_never_uses_worktree_env_keys() {
    let tmp = repo();
    let server = OlemMcpServer::direct(OlemEngine::open(tmp.path()).unwrap());
    let text = server
        .invoke_tool_json(
            "olem_explore",
            json!({"queries":[
                {"kind":"git", "args":"show HEAD:src/same.rs"},
                {"kind":"git", "args":"show HEAD:.env"},
                {"kind":"git", "args":"show missing-version:src/same.rs"},
                {"kind":"git", "args":"show HEAD:src/removed.rs"},
                {"kind":"git", "args":"show HEAD:credentials.txt"},
                {"kind":"git", "args":"show HEAD:missing.rs"}
            ]}),
        )
        .await
        .unwrap();
    for expected in [
        "from_commit",
        "sensitive",
        "missing-version",
        "only_in_history",
        "after",
        "missing.rs",
    ] {
        assert!(text.contains(expected), "{expected} missing in {text}");
    }
    for forbidden in [
        "from_worktree",
        "WORKTREE_PRIVATE_FIELD",
        "HISTORICAL_PRIVATE_FIELD",
        "exampleValue",
    ] {
        assert!(!text.contains(forbidden), "{forbidden} in {text}");
    }
}

#[tokio::test]
async fn read_history_is_scoped_by_commit_even_for_identical_files() {
    let tmp = repo();
    let root = tmp.path();
    let text: String = (1..=35)
        .map(|i| format!("// shared line number {i}\n"))
        .collect();
    fs::write(root.join("same.txt"), &text).unwrap();
    commit(root, "same content");
    fs::write(root.join("another.txt"), "another").unwrap();
    commit(root, "different commit");
    let engine = OlemEngine::open(root).unwrap();
    for (git_ref, hit) in [
        (Some("HEAD"), false),
        (None, false),
        (Some("HEAD^"), false),
        (Some("HEAD"), true),
        (None, true),
    ] {
        let resp = engine
            .explore_with_session(
                ExploreRequest {
                    git_ref: git_ref.map(str::to_owned),
                    read_files: vec!["same.txt:1-35".into()],
                    ..Default::default()
                },
                Some("shared"),
            )
            .await
            .unwrap();
        assert_eq!(resp.git_commit.is_some(), git_ref.is_some());
        let ExploreResultItem::Slices { slices } = &resp.results[0] else {
            panic!("{resp:?}")
        };
        assert_eq!(slices[0].cache_hit, hit, "{git_ref:?}: {resp:?}");
        assert_eq!(slices[0].rev.is_none(), git_ref.is_some());
    }
    fs::write(root.join("same.txt"), text.replace("shared", "dirty")).unwrap();
    let resp = engine
        .explore(ExploreRequest {
            read_files: vec!["same.txt:1-2".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(serde_json::to_string(&resp).unwrap().contains("dirty line"));
}

#[tokio::test]
async fn git_show_uses_paged_source_and_mixed_queries_keep_their_own_versions() {
    let tmp = repo();
    let root = tmp.path();
    let name = "src/rows #1.txt";
    let source: String = (1..=2400)
        .map(|i| format!("historical row {i} | padded for both Git limits\n"))
        .collect();
    fs::write(root.join(name), source).unwrap();
    commit(root, "file with space");
    let pinned =
        String::from_utf8(olem_proto::git_readonly(root, &["rev-parse", "HEAD"], None).unwrap())
            .unwrap();
    fs::write(root.join(name), "dirty file\n").unwrap();
    let query = json!({"kind":"git", "args":format!("show 'HEAD:{name}'")});
    for mixed in [false, true] {
        let server = OlemMcpServer::direct_with_options(
            OlemEngine::open(root).unwrap(),
            OlemMode::Lite,
            HostKind::Codex,
        );
        let mut queries = vec![query.clone()];
        if mixed {
            queries.push(json!({"kind":"git", "args":"show HEAD^:src/same.rs"}));
            queries.push(json!({"kind":"git", "args":"show --stat HEAD"}));
        }
        let text = server
            .invoke_tool_json("olem_explore", json!({"queries":queries}))
            .await
            .unwrap();
        assert!(text.len() <= olem_proto::CODEX_TOTAL_INLINE_CAP_BYTES);
        assert!(
            text.contains("historical row 1 ")
                && !text.contains("dirty file")
                && !text.contains("truncated at 16KB")
        );
        if mixed {
            assert!(
                text.contains("q#1 git show HEAD^:src/same.rs") && text.contains("from_commit")
            );
            assert!(text.contains("q#2 git show --stat HEAD") && text.contains("file with space"));
        } else {
            assert!(text.contains("1|historical row 1") && text.len() > 16 * 1024);
        }
        let shown = text
            .lines()
            .filter(|l| l.contains("historical row "))
            .count();
        let next = continuation(&text).expect("missing git_ref continuation");
        assert_eq!(next["git_ref"], pinned.trim());
        let second = server.invoke_tool_json("olem_explore", next).await.unwrap();
        assert!(
            second.contains(&format!("{0}|historical row {0} ", shown + 1)),
            "{shown} lines shown"
        );
        assert!(!second.contains(&format!("|historical row {shown} ")));
    }
}

fn continuation(text: &str) -> Option<Value> {
    let (_, tail) = text.split_once("continue with {")?;
    Some(
        serde_json::Deserializer::from_str(&format!("{{{tail}"))
            .into_iter::<Value>()
            .next()
            .unwrap()
            .unwrap(),
    )
}

#[tokio::test]
async fn partial_historical_read_keeps_both_bounds_across_small_pages() {
    let tmp = repo();
    let root = tmp.path();
    let source: String = (1..=450)
        .map(|n| format!("line {n} 一段跨页读取的内容\r\n"))
        .collect();
    fs::write(root.join("notes.txt"), source).unwrap();
    commit(root, "bounded range");
    let engine = OlemEngine::open(root).unwrap();
    let mut request = json!({"git_ref":"HEAD", "read_files":["notes.txt:97-308"]});
    let mut expected = 97;
    let mut pages = 0;
    loop {
        let mut req: ExploreRequest = serde_json::from_value(request).unwrap();
        req.max_inline_bytes = Some(2048);
        let response = engine.explore(req).await.unwrap();
        let mut next = None;
        let first = expected;
        for item in response.results {
            match item {
                ExploreResultItem::Slices { slices } => {
                    for slice in slices {
                        assert_eq!(slice.start_line, expected);
                        for line in slice.content.lines().filter(|l| l.contains('|')) {
                            assert_eq!(
                                line,
                                format!("{expected}|line {expected} 一段跨页读取的内容")
                            );
                            expected += 1;
                        }
                        assert_eq!(slice.end_line, expected - 1);
                    }
                }
                ExploreResultItem::Note { text } => next = continuation(&text),
                _ => {}
            }
        }
        pages += 1;
        assert!(expected > first && expected <= 309);
        let Some(more) = next else { break };
        assert_eq!(more["read_files"][0], format!("notes.txt:{expected}-308"));
        assert_eq!(more["git_ref"], response.git_commit.unwrap());
        request = more;
    }
    assert!(pages > 1);
    assert_eq!(expected, 309);
    let stats = engine.explore_io_parse_stats();
    assert_eq!((stats.files_read, stats.files_decoded), (1, 1));
    assert_eq!(stats.git_source_entries, 1);
    assert!(stats.git_source_bytes > stats.bytes_read as usize);
}

#[tokio::test]
async fn historical_pages_keep_the_original_commit_and_cover_each_line_once() {
    let temp = repo();
    let root = temp.path();
    let name = "src/long file.rs";
    let source: String = (1..=1600)
        .map(|n| {
            format!("pub fn sample_{n}() -> u32 {{ {n} }} // 这是一行需要分页的源码和上下文\n")
        })
        .collect();
    assert!(source.len() > 128 * 1024);
    fs::write(root.join(name), &source).unwrap();
    commit(root, "long file");
    git(root, &["branch", "stable"]);
    let pinned =
        String::from_utf8(olem_proto::git_readonly(root, &["rev-parse", "HEAD"], None).unwrap())
            .unwrap();
    fs::write(root.join(name), "pub fn wrong_file() {}\n").unwrap();
    let server = OlemMcpServer::direct_with_options(
        OlemEngine::open(root).unwrap(),
        OlemMode::Full,
        HostKind::Dsh,
    );
    let mut request = json!({"git_ref":"stable", "read_files":[name]});
    let mut delivered = Vec::new();
    for page in 0..50 {
        let text = server
            .invoke_tool_json("olem_explore", request)
            .await
            .unwrap();
        assert!(text.len() <= olem_proto::DSH_TOTAL_INLINE_CAP_BYTES);
        assert!(
            text.contains(pinned.trim()) && !text.contains("wrong_file") && !text.contains("rev="),
            "{text}"
        );
        let before = delivered.len();
        for line in text.lines() {
            if let Some((num, body)) = line.split_once('|')
                && let Ok(num) = num.parse::<usize>()
            {
                assert_eq!(num, delivered.len() + 1);
                delivered.push(body.to_owned());
            }
        }
        assert!(delivered.len() > before, "{text}");
        if page == 0 {
            git(root, &["branch", "-f", "stable", "HEAD^"]);
        }
        let Some(next) = continuation(&text) else {
            break;
        };
        assert_eq!(next["git_ref"], pinned.trim());
        assert_eq!(
            next["read_files"][0],
            format!("{name}:{}-1600", delivered.len() + 1)
        );
        request = next;
    }
    assert_eq!(delivered.len(), 1600);
    assert_eq!(delivered.join("\n"), source.trim_end());
    assert_eq!(
        fs::read_to_string(root.join(name)).unwrap(),
        "pub fn wrong_file() {}\n"
    );
}
