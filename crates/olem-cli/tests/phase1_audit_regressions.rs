use olem_firewall::REDACTED_MARKER;
use olem_host::{DaemonClient, OlemEngine, OlemMcpServer};
use olem_proto::{
    ApplyRequest, DaemonRequest, DaemonResponse, ExploreQuery, ExploreRequest, ExploreResultItem,
    HostKind, OlemMode, discover_repo,
};
use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use tempfile::tempdir;

fn init_git_repo(root: &std::path::Path) {
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(root)
        .status()
        .unwrap();
    Command::new("git")
        .args(["config", "user.name", "AuditTest"])
        .current_dir(root)
        .status()
        .unwrap();
    Command::new("git")
        .args(["config", "user.email", "audit@test.local"])
        .current_dir(root)
        .status()
        .unwrap();
}

#[tokio::test]
async fn issue1_mcp_auto_respawns_daemon_after_stop_and_reattaches_session() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("repo");
    fs::create_dir_all(root.join("src")).unwrap();
    init_git_repo(&root);
    fs::write(
        root.join("src/lib.rs"),
        "pub fn greet() -> &'static str { \"v1\" }\n",
    )
    .unwrap();

    let olem_bin = PathBuf::from(env!("CARGO_BIN_EXE_olem"));
    let repo = discover_repo(&root);
    let sock = dir.path().join("daemon.sock");

    DaemonClient::ensure_running(&olem_bin, &repo.worktree_root, &sock)
        .await
        .unwrap();

    let srv = OlemMcpServer::via_daemon_managed(
        repo.worktree_root.clone(),
        sock.clone(),
        Some(olem_bin.clone()),
        "mcp-test-session-1".to_string(),
        Some(std::process::id()),
        None,
        None,
        OlemMode::Full,
        HostKind::Auto,
    );

    let out1 = srv
        .invoke_tool_json("olem_explore", json!({ "read_files": ["src/lib.rs"] }))
        .await
        .unwrap();
    assert!(out1.contains("greet"));

    // Simulate `olem stop` shutting down the daemon completely
    DaemonClient::shutdown_if_running(&sock).await;
    for _ in 0..50 {
        if DaemonClient::send(&sock, &DaemonRequest::Ping)
            .await
            .is_err()
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    // Subsequent explore AND apply MUST automatically respawn daemon, reattach session, and succeed!
    let out2 = srv
        .invoke_tool_json(
            "olem_explore",
            json!({ "read_files": ["src/lib.rs?fresh"] }),
        )
        .await
        .unwrap();
    assert!(out2.contains("greet"));

    let apply_out = srv
        .invoke_tool_json(
            "olem_apply",
            json!({
                "edits": [{
                    "path": "src/lib.rs",
                    "target": "\"v1\"",
                    "replacement": "\"v2\""
                }]
            }),
        )
        .await
        .unwrap();
    assert!(apply_out.contains("committed"), "apply output: {apply_out}");
    assert!(
        fs::read_to_string(root.join("src/lib.rs"))
            .unwrap()
            .contains("\"v2\"")
    );

    // Verify re-attached session is tracked on the newly spawned daemon
    match DaemonClient::send(&sock, &DaemonRequest::Status)
        .await
        .unwrap()
    {
        DaemonResponse::Status {
            active_sessions, ..
        } => {
            assert!(active_sessions >= 1, "re-attached session must be active");
        }
        other => panic!("unexpected status: {other:?}"),
    }

    DaemonClient::shutdown_if_running(&sock).await;
}

#[tokio::test]
async fn issue2_git_queries_block_sensitive_paths_outside_files_and_redact_secrets() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("repo");
    let outside = dir.path().join("outside.txt");
    fs::write(&outside, "OUTSIDE_SECRET_CONTENT\n").unwrap();

    fs::create_dir_all(root.join("src")).unwrap();
    init_git_repo(&root);

    fs::write(
        root.join(".env"),
        "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n",
    )
    .unwrap();
    fs::write(
        root.join("src/config.rs"),
        "pub const TOKEN: &str = \"ghp_1234567890abcdefghijklmnopqrstuvwx\";\n",
    )
    .unwrap();
    Command::new("git")
        .args(["add", "-f", ".env", "src/config.rs"])
        .current_dir(&root)
        .status()
        .unwrap();
    Command::new("git")
        .args(["commit", "-q", "-m", "seed"])
        .current_dir(&root)
        .status()
        .unwrap();

    let engine = OlemEngine::open_with_db(&root, dir.path().join("olem.db")).unwrap();

    // 1) `git show HEAD:.env` must be blocked and never leak secret
    let resp1 = engine
        .explore(ExploreRequest {
            queries: vec![ExploreQuery::Git {
                args: "show HEAD:.env".into(),
            }],
            ..Default::default()
        })
        .await
        .unwrap();
    let raw1 = serde_json::to_string(&resp1).unwrap();
    assert!(!raw1.contains("wJalrXUtnFEMI"));
    assert!(resp1.redacted_paths.iter().any(|p| p.contains(".env")));

    // 2) `git diff --no-index /dev/null <outside>` must be rejected
    let resp2 = engine
        .explore(ExploreRequest {
            queries: vec![ExploreQuery::Git {
                args: format!("diff --no-index /dev/null {}", outside.display()),
            }],
            ..Default::default()
        })
        .await
        .unwrap();
    let raw2 = serde_json::to_string(&resp2).unwrap();
    assert!(!raw2.contains("OUTSIDE_SECRET_CONTENT"));
    assert!(matches!(resp2.results[0], ExploreResultItem::Error { .. }));

    // 3) `git show HEAD` (commit touching both `.env` and `src/config.rs`) must strip `.env` diff hunk
    //    AND redact the GitHub token in `src/config.rs`!
    let resp3 = engine
        .explore(ExploreRequest {
            queries: vec![ExploreQuery::Git {
                args: "show HEAD".into(),
            }],
            ..Default::default()
        })
        .await
        .unwrap();
    let raw3 = serde_json::to_string(&resp3).unwrap();
    assert!(
        !raw3.contains("wJalrXUtnFEMI"),
        "leaked .env secret in git show HEAD: {raw3}"
    );
    assert!(
        !raw3.contains("ghp_1234567890abcdefghijklmnopqrstuvwx"),
        "leaked token in git show HEAD: {raw3}"
    );
    assert!(raw3.contains(REDACTED_MARKER));
    assert!(resp3.redacted_paths.iter().any(|p| p.contains(".env")));

    engine.shutdown().await;
}

#[tokio::test]
async fn issue3_worktree_root_override_cannot_escape_workspace_in_mcp_or_engine() {
    let dir = tempdir().unwrap();
    let repo_a = dir.path().join("repo_a");
    let outside_dir = dir.path().join("outside_dir");
    fs::create_dir_all(repo_a.join("src")).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();
    init_git_repo(&repo_a);
    fs::write(repo_a.join("src/lib.rs"), "pub fn inside() {}\n").unwrap();
    fs::write(
        outside_dir.join("secret_host_file.txt"),
        "TOP_SECRET_HOST_DATA\n",
    )
    .unwrap();

    let engine = OlemEngine::open_with_db(&repo_a, dir.path().join("olem.db")).unwrap();

    // Direct Engine API must reject unrelated worktree_root for explore & apply
    let bad_explore = engine
        .explore(ExploreRequest {
            worktree_root: Some(outside_dir.clone()),
            read_files: vec!["secret_host_file.txt".into()],
            ..Default::default()
        })
        .await;
    assert!(
        bad_explore.is_err(),
        "Engine explore must reject external worktree_root"
    );

    let bad_apply = engine
        .apply(ApplyRequest {
            worktree_root: Some(outside_dir.clone()),
            edits: vec![olem_proto::FileEdit::CreateFile {
                path: "pwned.txt".into(),
                create: "bad".into(),
                overwrite: true,
            }],
            ..Default::default()
        })
        .await;
    assert!(
        bad_apply.is_err(),
        "Engine apply must reject external worktree_root"
    );
    assert!(!outside_dir.join("pwned.txt").exists());

    // All 5 MCP tools must reject out-of-workspace `worktree_root`
    let srv = OlemMcpServer::direct_with_options(engine.clone(), OlemMode::Full, HostKind::Auto);
    let ext = outside_dir.to_string_lossy().to_string();

    for (tool, mut payload) in [
        (
            "olem_explore",
            json!({ "worktree_root": ext, "read_files": ["secret_host_file.txt"] }),
        ),
        (
            "olem_apply",
            json!({ "worktree_root": ext, "edits": [{ "path": "pwn.txt", "create": "x" }] }),
        ),
        ("olem_verify", json!({ "worktree_root": ext })),
        (
            "olem_impact",
            json!({ "worktree_root": ext, "symbols": ["inside"] }),
        ),
        (
            "olem_code_mode",
            json!({ "worktree_root": ext, "code": "return 1;" }),
        ),
    ] {
        let res = srv.invoke_tool_json(tool, payload.take()).await;
        assert!(
            res.is_err(),
            "MCP tool {tool} must reject external worktree_root"
        );
    }
    assert!(!outside_dir.join("pwn.txt").exists());

    engine.shutdown().await;
}
