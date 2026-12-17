use olem_host::{DaemonClient, DaemonServer, OlemEngine};
use olem_proto::{
    ApplyRequest, DaemonRequest, DaemonResponse, EditStatus, ExploreQuery, ExploreRequest,
    ExploreResultItem, FileEdit, VerifyScope, VerifyStatus,
};
use std::fs;
use std::process::Command;
use std::time::Duration;
use tempfile::tempdir;

const PY_BIN: &str = if cfg!(windows) { "python" } else { "python3" };

fn short_tempdir(prefix: &str) -> tempfile::TempDir {
    let mut b = tempfile::Builder::new();
    b.prefix(prefix);
    #[cfg(unix)]
    {
        b.tempdir_in("/tmp").unwrap()
    }
    #[cfg(not(unix))]
    {
        b.tempdir().unwrap()
    }
}

#[tokio::test]
async fn apply_with_inline_verify_affected_runs_in_single_call() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();

    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"inline-verify-demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(root.join("src/lib.rs"), "pub mod calc;\n").unwrap();
    fs::write(
        root.join("src/calc.rs"),
        r#"pub fn double(x: i32) -> i32 {
    x + 1
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn doubles_correctly() {
        assert_eq!(double(21), 42);
    }
}
"#,
    )
    .unwrap();

    let engine = OlemEngine::open_with_db(root, root.join(".olem-data/olem.db")).unwrap();

    // 1. AST syntax error aborts BEFORE verification -> verify_status == SkippedEditAborted
    let bad_resp = engine
        .apply(ApplyRequest {
            worktree_root: None,
            op_id: None,
            edits: vec![FileEdit::ReplaceSymbolBody {
                path: "src/calc.rs".into(),
                symbol: "double".into(),
                replacement: "pub fn double(x: i32) -> i32 { x * ".into(),
                rev: None,
            }],
            verify: Some(VerifyScope::Affected),
            best_effort: false,
        })
        .await
        .unwrap();
    assert_eq!(bad_resp.edit_status, EditStatus::AbortedAst);
    assert_eq!(bad_resp.verify_status, VerifyStatus::SkippedEditAborted);
    assert!(bad_resp.verify_report.is_none());

    // 2. Valid fix + inline verify="affected" commits & passes tests in one call
    let ok_resp = engine
        .apply(ApplyRequest {
            worktree_root: None,
            op_id: None,
            edits: vec![FileEdit::ReplaceSymbolBody {
                path: "src/calc.rs".into(),
                symbol: "double".into(),
                replacement: "pub fn double(x: i32) -> i32 {\n    x * 2\n}".into(),
                rev: None,
            }],
            verify: Some(VerifyScope::Affected),
            best_effort: false,
        })
        .await
        .unwrap();
    assert_eq!(ok_resp.edit_status, EditStatus::Committed);
    assert_eq!(
        ok_resp.verify_status,
        VerifyStatus::Passed,
        "{:?}",
        ok_resp.verify_report
    );
    let mut report = ok_resp
        .verify_report
        .expect("inline verify report expected");
    assert!(report.passed);
    assert!(report.snapshot_isolated);
    let reusable = |r: &olem_proto::VerifyResponse| {
        olem_host::engine::verify_satisfies_requested_scope(
            ok_resp.verify_status,
            Some(r),
            VerifyScope::Affected,
            Some(&r.input_snapshot_id),
            Some(&r.plan_id),
        )
    };
    assert!(reusable(&report));
    report.snapshot_isolated = false;
    assert!(
        !reusable(&report),
        "live dependencies can change with an identical plan and snapshot ID"
    );

    engine.shutdown().await;
}

#[tokio::test]
async fn dual_mcp_sessions_isolate_reads_and_mixed_explore_preserves_query_indices() {
    let _env_read_guard = timeout_env_rwlock().read().await;
    let dir = tempdir().unwrap();
    let root = dir.path().join("ws");
    fs::create_dir_all(root.join("src")).unwrap();
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(&root)
        .status()
        .unwrap();
    fs::write(
        root.join("src/lib.rs"),
        "pub fn shared_service() -> i32 {\n    77\n}\n",
    )
    .unwrap();

    let sock = dir.path().join("iso.sock");
    let engine = OlemEngine::open(&root).unwrap();
    let srv = DaemonServer::new(engine, sock.clone());
    let srv_handle = tokio::spawn(async move { srv.serve().await });

    for _ in 0..50 {
        if DaemonClient::send(&sock, &DaemonRequest::Ping)
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Attach two distinct MCP sessions (`mcp-A` and `mcp-B`) to the SAME daemon!
    for sid in ["mcp-A", "mcp-B"] {
        let _ = DaemonClient::send(
            &sock,
            &DaemonRequest::AttachSession {
                session_id: sid.into(),
                worktree_root: root.clone(),
                client_pid: None,
                parent_pid: None,
                host_session_id: None,
            },
        )
        .await
        .unwrap();
    }

    let read_req = ExploreRequest {
        worktree_root: Some(root.clone()),
        read_files: vec!["src/lib.rs".into()],
        ..Default::default()
    };

    // Session A first read -> full source text (`cache_hit == false`)
    let DaemonResponse::Explore(a1) = DaemonClient::send(
        &sock,
        &DaemonRequest::ExploreSession {
            session_id: "mcp-A".into(),
            request: read_req.clone(),
        },
    )
    .await
    .unwrap() else {
        panic!("expected Explore response")
    };
    let ExploreResultItem::Slices { slices: s_a1 } = &a1.results[0] else {
        panic!()
    };
    assert!(!s_a1[0].cache_hit);
    assert!(s_a1[0].content.contains("shared_service"));

    // Session A second read -> `[Cache Hit]` (`cache_hit == true`)
    let DaemonResponse::Explore(a2) = DaemonClient::send(
        &sock,
        &DaemonRequest::ExploreSession {
            session_id: "mcp-A".into(),
            request: read_req.clone(),
        },
    )
    .await
    .unwrap() else {
        panic!()
    };
    let ExploreResultItem::Slices { slices: s_a2 } = &a2.results[0] else {
        panic!()
    };
    assert!(s_a2[0].cache_hit);

    // Report Reproduction #4: Session B FIRST read of the exact same file MUST receive full text (`cache_hit == false`)!
    let DaemonResponse::Explore(b1) = DaemonClient::send(
        &sock,
        &DaemonRequest::ExploreSession {
            session_id: "mcp-B".into(),
            request: read_req.clone(),
        },
    )
    .await
    .unwrap() else {
        panic!()
    };
    let ExploreResultItem::Slices { slices: s_b1 } = &b1.results[0] else {
        panic!()
    };
    assert!(
        !s_b1[0].cache_hit,
        "second MCP session's first read MUST NOT receive [Cache Hit]!"
    );
    assert!(s_b1[0].content.contains("shared_service"));

    // Mixed Explore query batch: index #0 is Outline, index #1 is Lexical -> Lexical MUST keep `query_index == 1`!
    let DaemonResponse::Explore(mixed) = DaemonClient::send(
        &sock,
        &DaemonRequest::ExploreSession {
            session_id: "mcp-B".into(),
            request: ExploreRequest {
                worktree_root: Some(root.clone()),
                queries: vec![
                    ExploreQuery::Outline {
                        paths: vec!["src/lib.rs".into()],
                    },
                    ExploreQuery::Lexical {
                        pattern: "shared_service".into(),
                        path: None,
                        glob: None,
                        case_sensitive: Some(true),
                        word: None,
                        output_mode: None,
                        max_results: Some(5),
                    },
                ],
                ..Default::default()
            },
        },
    )
    .await
    .unwrap() else {
        panic!()
    };
    let match_item = mixed
        .results
        .iter()
        .find_map(|it| match it {
            ExploreResultItem::Matches { query_index, .. } => Some(*query_index),
            _ => None,
        })
        .expect("expected lexical Matches item");
    assert_eq!(
        match_item, 1,
        "lexical query at index 1 must preserve query_index=1"
    );

    let _ = DaemonClient::send(&sock, &DaemonRequest::Shutdown).await;
    let _ = srv_handle.await.unwrap();
}

#[tokio::test]
#[cfg(unix)]
async fn inline_verify_infra_failure_preserves_committed_edit_status_and_readonly_open_keeps_journals()
 {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempdir().unwrap();
    let root = dir.path().join("repo");
    fs::create_dir_all(root.join("src")).unwrap();
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(&root)
        .status()
        .unwrap();

    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"dual-state-demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(root.join("src/lib.rs"), "pub fn val() -> i32 { 1 }\n").unwrap();

    // 1. Report #1 check: Opening a read-only OlemEngine MUST NOT touch or delete pending journals!
    let repo_id = olem_proto::discover_repo(&root);
    fs::create_dir_all(repo_id.tx_dir()).unwrap();
    let dummy_journal = repo_id.tx_dir().join("in-flight.journal");
    fs::write(&dummy_journal, b"{}").unwrap();
    let ro_engine = OlemEngine::open(&root).unwrap();
    assert!(
        dummy_journal.exists(),
        "OlemEngine::open must not touch live journals without TxLock!"
    );
    fs::remove_file(&dummy_journal).unwrap();

    // 2. Report #6 check: Make an unrelated file unreadable (when non-root) so snapshot copy fails AFTER edit commits!
    let unreadable = root.join("src/unreadable.dat");
    fs::write(&unreadable, "unreadable").unwrap();
    fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();

    if fs::read(&unreadable).is_err() {
        let apply_resp = ro_engine
            .apply(ApplyRequest {
                worktree_root: None,
                op_id: None,
                edits: vec![FileEdit::ReplaceSymbolBody {
                    path: "src/lib.rs".into(),
                    symbol: "val".into(),
                    replacement: "pub fn val() -> i32 { 99 }".into(),
                    rev: None,
                }],
                verify: Some(VerifyScope::Affected),
                best_effort: false,
            })
            .await
            .expect(
                "apply MUST return Ok(ApplyResponse) even when inline verify fails to snapshot!",
            );

        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o644)).unwrap();

        assert_eq!(apply_resp.edit_status, EditStatus::Committed);
        assert_eq!(apply_resp.verify_status, VerifyStatus::InfraError);
        assert_eq!(apply_resp.files.len(), 1);
        assert_eq!(
            fs::read_to_string(root.join("src/lib.rs")).unwrap(),
            "pub fn val() -> i32 { 99 }\n"
        );
    } else {
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o644)).unwrap();
    }

    ro_engine.shutdown().await;
}

#[tokio::test]
async fn workspace_reverse_dep_verify_and_explore_budget_defers_slice_without_false_cache_hit() {
    let dir = tempdir().unwrap();
    let root = dir.path();

    // 1. Virtual Cargo workspace: `crates/core_lib` (with `src/calc/mod.rs`) depended on by `crates/consumer`!
    fs::create_dir_all(root.join("crates/core_lib/src/calc")).unwrap();
    fs::create_dir_all(root.join("crates/consumer/src")).unwrap();
    fs::create_dir_all(root.join("crates/consumer/tests")).unwrap();

    fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/core_lib\", \"crates/consumer\"]\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/core_lib/Cargo.toml"),
        "[package]\nname = \"core_lib\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(root.join("crates/core_lib/src/lib.rs"), "pub mod calc;\n").unwrap();
    fs::write(
        root.join("crates/core_lib/src/calc/mod.rs"),
        "pub fn tax_rate() -> i64 { 25 }\n#[cfg(test)]\nmod tests { #[test] fn unit_ok() { assert_eq!(super::tax_rate(), 25); } }\n",
    )
    .unwrap();

    fs::write(
        root.join("crates/consumer/Cargo.toml"),
        "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\ncore_lib = { path = \"../core_lib\" }\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/consumer/src/main.rs"),
        "fn main() { println!(\"{}\", core_lib::calc::tax_rate()); }\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/consumer/tests/integration_tax.rs"),
        "#[test]\nfn consumer_expects_old_tax_rate() {\n    assert_eq!(core_lib::calc::tax_rate(), 10);\n}\n",
    )
    .unwrap();

    let engine = OlemEngine::open_with_db(root, root.join(".olem-data/olem.db")).unwrap();

    // Editing `crates/core_lib/src/calc/mod.rs` passes `core_lib` unit tests,
    // AND reverse-dependent `consumer` integration test MUST be selected and catch the regression!
    let v_ws = engine
        .verify(olem_proto::VerifyRequest {
            worktree_root: Some(root.to_path_buf()),
            scope: VerifyScope::Affected,
            changed_files: vec!["crates/core_lib/src/calc/mod.rs".into()],
            commands: vec![],
            expected_post_apply_hashes: Default::default(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(
        !v_ws.passed,
        "workspace affected verify must test reverse-dependent crate `consumer` and fail! Output:\n{}",
        v_ws.output
    );

    // 2. Mixed `Explore` over a tight budget defers its `Slices` -> next pure slice read MUST NOT falsely `[Cache Hit]`!
    let mut big_lines = String::new();
    for i in 0..160 {
        big_lines.push_str(&format!(
            "pub fn spill_heavy_line_{i}() {{ let payload = \"{}\"; }}\n",
            "X".repeat(70)
        ));
    }
    fs::write(root.join("crates/core_lib/src/heavy.rs"), &big_lines).unwrap();

    let spilled = engine
        .explore_with_session(
            ExploreRequest {
                worktree_root: Some(root.to_path_buf()),
                queries: vec![ExploreQuery::Lexical {
                    pattern: "spill_heavy_line_".into(),
                    path: None,
                    glob: None,
                    case_sensitive: Some(true),
                    word: None,
                    output_mode: None,
                    max_results: Some(150),
                }],
                read_files: vec!["crates/core_lib/src/heavy.rs:1-100".into()],
                max_inline_bytes: Some(2048),
                ..Default::default()
            },
            Some("spill-sess"),
        )
        .await
        .unwrap();
    assert!(spilled.spill_id.is_none(), "explore must not spill");
    assert!(
        !spilled
            .results
            .iter()
            .any(|i| matches!(i, ExploreResultItem::Slices { .. })),
        "slice must be deferred under the tight budget: {:?}",
        spilled.results
    );
    assert!(spilled.results.iter().any(|i| matches!(
        i,
        ExploreResultItem::Note { text } if text.contains("deferred (budget)")
    )));

    let follow_up_read = engine
        .explore_with_session(
            ExploreRequest {
                worktree_root: Some(root.to_path_buf()),
                read_files: vec!["crates/core_lib/src/heavy.rs:1-100".into()],
                ..Default::default()
            },
            Some("spill-sess"),
        )
        .await
        .unwrap();
    let ExploreResultItem::Slices { slices } = &follow_up_read.results[0] else {
        panic!()
    };
    assert!(
        !slices[0].cache_hit,
        "slice deferred by budget on previous turn MUST serve full text on follow-up read!"
    );

    engine.shutdown().await;
}

fn timeout_env_rwlock() -> &'static tokio::sync::RwLock<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::RwLock<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::RwLock::new(()))
}

#[tokio::test]
async fn two_phase_apply_timeout_preserves_committed_op_id_precompact_isolates_sessions_and_ast_gc_bounds_rows()
 {
    let dir = tempdir().unwrap();
    let root = dir.path().join("ws");
    fs::create_dir_all(root.join("src")).unwrap();
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(&root)
        .status()
        .unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[workspace]\n[package]\nname = \"slow_verify_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(
        root.join("src/lib.rs"),
        r#"pub fn answer() -> i32 {
    1
}

#[cfg(test)]
mod tests {
    #[test]
    fn slow_check() {
        std::thread::sleep(std::time::Duration::from_millis(2200));
        assert_eq!(super::answer(), 42);
    }
}
"#,
    )
    .unwrap();

    // 1. Pre-compile once so the 2.2s sleep is deterministic rather than cold Cargo compile jitter
    let sock = dir.path().join("two-phase.sock");
    let engine = OlemEngine::open(&root).unwrap();
    let srv = DaemonServer::new(engine.clone(), sock.clone());
    let srv_handle = tokio::spawn(async move { srv.serve().await });
    for _ in 0..50 {
        if DaemonClient::send(&sock, &DaemonRequest::Ping)
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // High #4: Client timeout = 1s while inline verify sleeps 2.2s!
    // Must return `Ok(ApplyResponse)` with `Committed` + `op_id` + `InfraError` (NOT a raw timeout error!)
    let apply_req = ApplyRequest {
        worktree_root: Some(root.clone()),
        op_id: Some("op-timeout-test-1".into()),
        edits: vec![FileEdit::ReplaceBlocks {
            rev: None,
            path: "src/lib.rs".into(),
            blocks: vec![olem_proto::TextBlock {
                target: "pub fn answer() -> i32 {\n    1\n}".into(),
                replacement: "pub fn answer() -> i32 {\n    42\n}".into(),
                start_line: None,
                end_line: None,
                replace_all: false,
            }],
        }],
        verify: Some(VerifyScope::Full),
        best_effort: false,
    };
    let timed_out_resp = {
        let _env_guard = timeout_env_rwlock().write().await;
        unsafe {
            std::env::set_var("OLEM_DAEMON_CLIENT_TIMEOUT_SECS", "1");
        }
        let resp = DaemonClient::apply_two_phase(&sock, &root, apply_req.clone())
            .await
            .expect("two-phase apply MUST return Ok(ApplyResponse) even when verify times out!");
        unsafe {
            std::env::remove_var("OLEM_DAEMON_CLIENT_TIMEOUT_SECS");
        }
        resp
    };
    assert_eq!(timed_out_resp.edit_status, EditStatus::Committed);
    assert_eq!(timed_out_resp.verify_status, VerifyStatus::InfraError);
    assert_eq!(timed_out_resp.op_id.as_deref(), Some("op-timeout-test-1"));
    assert_eq!(timed_out_resp.files.len(), 1);
    assert!(
        fs::read_to_string(root.join("src/lib.rs"))
            .unwrap()
            .contains("42")
    );

    let _env_read_guard = timeout_env_rwlock().read().await;
    // Querying `GetOperation` returns the committed record
    let DaemonResponse::Operation {
        found, response, ..
    } = DaemonClient::send(
        &sock,
        &DaemonRequest::GetOperation {
            op_id: "op-timeout-test-1".into(),
        },
    )
    .await
    .unwrap()
    else {
        panic!("expected Operation response");
    };
    assert!(found);
    assert_eq!(response.unwrap().edit_status, EditStatus::Committed);

    // Retrying the exact same ApplyRequest (even WITHOUT op_id!) MUST replay idempotently without AbortedConflict!
    let mut retry_without_op_id = apply_req.clone();
    retry_without_op_id.op_id = None;
    retry_without_op_id.verify = None;
    let replay_resp = DaemonClient::apply_two_phase(&sock, &root, retry_without_op_id)
        .await
        .unwrap();
    assert_eq!(replay_resp.edit_status, EditStatus::Committed);
    assert_eq!(replay_resp.op_id.as_deref(), Some("op-timeout-test-1"));

    // 2. Low #1: Two MCP sessions read same file -> PreCompact with opaque host UUID clears ONLY session A;
    //    session B MUST keep its `[Cache Hit]`!
    for sid in ["mcp-sess-1", "mcp-sess-2"] {
        let _ = DaemonClient::send(
            &sock,
            &DaemonRequest::AttachSession {
                session_id: sid.into(),
                worktree_root: root.clone(),
                client_pid: Some(std::process::id()),
                parent_pid: None,
                host_session_id: None,
            },
        )
        .await
        .unwrap();
    }
    let read_req = ExploreRequest {
        worktree_root: Some(root.clone()),
        read_files: vec!["src/lib.rs".into()],
        ..Default::default()
    };
    for sid in ["mcp-sess-1", "mcp-sess-2"] {
        let _ = DaemonClient::send(
            &sock,
            &DaemonRequest::ExploreSession {
                session_id: sid.into(),
                request: read_req.clone(),
            },
        )
        .await
        .unwrap();
    }
    let _ = DaemonClient::send(
        &sock,
        &DaemonRequest::ClearSessionReads {
            session_id: Some("host-uuid-alpha".into()),
            worktree_root: Some(root.clone()),
            caller_parent_pid: None,
            drop_spans: Vec::new(),
        },
    )
    .await
    .unwrap();

    let DaemonResponse::Explore(b_after) = DaemonClient::send(
        &sock,
        &DaemonRequest::ExploreSession {
            session_id: "mcp-sess-2".into(),
            request: read_req.clone(),
        },
    )
    .await
    .unwrap() else {
        panic!()
    };
    let ExploreResultItem::Slices { slices: bs } = &b_after.results[0] else {
        panic!()
    };
    assert!(
        bs[0].cache_hit,
        "PreCompact for session A must NOT clear sibling session B!"
    );

    let DaemonResponse::Explore(a_after) = DaemonClient::send(
        &sock,
        &DaemonRequest::ExploreSession {
            session_id: "mcp-sess-1".into(),
            request: read_req,
        },
    )
    .await
    .unwrap() else {
        panic!()
    };
    let ExploreResultItem::Slices { slices: a_slices } = &a_after.results[0] else {
        panic!()
    };
    assert!(
        !a_slices[0].cache_hit,
        "PreCompact for session A must reload full text for A!"
    );

    // 3. Low #2: 3 files, 1 file undergoes 12 revisions -> reference-aware GC bounds unreferenced rows
    //    while preserving all 3 live files and reporting telemetry!
    fs::write(root.join("src/keep1.rs"), "pub fn k1() -> i32 { 1 }\n").unwrap();
    fs::write(root.join("src/keep2.rs"), "pub fn k2() -> i32 { 2 }\n").unwrap();
    for rev in 0..12 {
        fs::write(
            root.join("src/churn.rs"),
            format!("pub fn churn() -> i32 {{ {rev} }}\n"),
        )
        .unwrap();
        let stats = engine.index_worktree(&root).await.unwrap();
        assert!(stats.ast_cache_rows >= 4);
        assert!(stats.ast_cache_bytes > 0);
    }
    let gc = engine.store.ast_maintain(3).await.unwrap();
    // 4 live files (`lib.rs`, `keep1.rs`, `keep2.rs`, `churn.rs`) + at most 3 retained historical versions = 7!
    assert_eq!(
        gc.total_rows, 7,
        "expected 4 live + 3 retained historical AST blobs, got {}",
        gc.total_rows
    );
    assert!(gc.evicted_rows >= 8);
    assert!(gc.total_bytes > 0);

    let _ = DaemonClient::send(&sock, &DaemonRequest::Shutdown).await;
    let _ = srv_handle.await.unwrap();
}

#[tokio::test]
async fn apply_scope_upgrade_from_affected_to_full_reruns_full_verification() {
    let _env_read_guard = timeout_env_rwlock().read().await;
    let dir = tempdir().unwrap();
    let root = dir.path().join("scope-upgrade-repo");
    fs::create_dir_all(root.join("crates/a/src")).unwrap();
    fs::create_dir_all(root.join("crates/b/src")).unwrap();
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(&root)
        .status()
        .unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/a\", \"crates/b\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/a/Cargo.toml"),
        "[package]\nname = \"crate_a\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/a/src/lib.rs"),
        "pub fn alpha() -> i32 { 1 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn alpha_ok() { assert_eq!(super::alpha(), 2); }\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/b/Cargo.toml"),
        "[package]\nname = \"crate_b\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/b/src/lib.rs"),
        "#[cfg(test)]\nmod tests {\n    #[test]\n    fn unrelated_crate_fails() { assert_eq!(1, 2); }\n}\n",
    )
    .unwrap();

    let engine = OlemEngine::open(&root).unwrap();
    let sock = dir.path().join("scope-upgrade.sock");
    let srv = DaemonServer::new(engine.clone(), sock.clone());
    let srv_handle = tokio::spawn(async move { srv.serve().await });
    for _ in 0..50 {
        if DaemonClient::send(&sock, &DaemonRequest::Ping)
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let req_affected = ApplyRequest {
        worktree_root: Some(root.clone()),
        op_id: Some("op-scope-upgrade-1".into()),
        edits: vec![FileEdit::ReplaceBlocks {
            rev: None,
            path: "crates/a/src/lib.rs".into(),
            blocks: vec![olem_proto::TextBlock {
                target: "pub fn alpha() -> i32 { 1 }".into(),
                replacement: "pub fn alpha() -> i32 { 2 }".into(),
                start_line: None,
                end_line: None,
                replace_all: false,
            }],
        }],
        verify: Some(VerifyScope::Affected),
        best_effort: false,
    };

    let first = DaemonClient::apply_two_phase(&sock, &root, req_affected.clone())
        .await
        .unwrap();
    assert_eq!(first.edit_status, EditStatus::Committed);
    assert_eq!(first.verify_status, VerifyStatus::Passed);
    assert_eq!(
        first.verify_report.as_ref().map(|r| r.scope),
        Some(VerifyScope::Affected)
    );

    // Same patch upgraded to `Full`: must reuse committed edits AND re-run full verification (which fails!)
    let mut req_full = req_affected;
    req_full.verify = Some(VerifyScope::Full);
    let second = DaemonClient::apply_two_phase(&sock, &root, req_full)
        .await
        .unwrap();
    assert_eq!(second.edit_status, EditStatus::Committed);
    assert_eq!(second.op_id.as_deref(), Some("op-scope-upgrade-1"));
    assert_eq!(
        second.verify_status,
        VerifyStatus::Failed,
        "upgrading affected -> full must re-verify full scope and report Failed, got: {second:?}"
    );
    assert_eq!(
        second.verify_report.as_ref().map(|r| r.scope),
        Some(VerifyScope::Full)
    );

    let _ = DaemonClient::send(&sock, &DaemonRequest::Shutdown).await;
    let _ = srv_handle.await.unwrap();
}

#[tokio::test]
async fn post_edit_cross_session_first_read_returns_body_not_false_cache_hit() {
    let _env_read_guard = timeout_env_rwlock().read().await;
    let dir = tempdir().unwrap();
    let root = dir.path().join("cross-session-read-repo");
    fs::create_dir_all(root.join("src")).unwrap();
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(&root)
        .status()
        .unwrap();
    fs::write(root.join("src/lib.rs"), "pub fn kept() -> i32 { 1 }\n").unwrap();

    let engine = OlemEngine::open(&root).unwrap();
    let sock = dir.path().join("cross-session.sock");
    let srv = DaemonServer::new(engine.clone(), sock.clone());
    let srv_handle = tokio::spawn(async move { srv.serve().await });
    for _ in 0..50 {
        if DaemonClient::send(&sock, &DaemonRequest::Ping)
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    // Session A edits `src/lib.rs` via apply
    let apply_resp = DaemonClient::apply_two_phase(
        &sock,
        &root,
        ApplyRequest {
            worktree_root: Some(root.clone()),
            op_id: None,
            edits: vec![FileEdit::ReplaceSymbolBody {
                path: "src/lib.rs".into(),
                symbol: "kept".into(),
                replacement: "pub fn kept() -> i32 { 2 }".into(),
                rev: None,
            }],
            verify: None,
            best_effort: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(apply_resp.edit_status, EditStatus::Committed);

    // Session B reads `src/lib.rs` for the VERY FIRST time -> MUST receive full body, NOT Cache Hit!
    let read_req = ExploreRequest {
        worktree_root: Some(root.clone()),
        read_files: vec!["src/lib.rs".into()],
        ..Default::default()
    };
    let DaemonResponse::Explore(first_b) = DaemonClient::send(
        &sock,
        &DaemonRequest::ExploreSession {
            session_id: "session-B".into(),
            request: read_req.clone(),
        },
    )
    .await
    .unwrap() else {
        panic!("expected Explore response")
    };
    let ExploreResultItem::Slices { slices: b1 } = &first_b.results[0] else {
        panic!("expected Slices result")
    };
    assert!(
        !b1[0].cache_hit,
        "Session B first read after Session A edit must NOT return Cache Hit: {:?}",
        b1[0]
    );
    assert!(
        b1[0].content.contains("kept") && b1[0].content.contains("{ 2 }"),
        "Session B first read must contain post-edit body text: {:?}",
        b1[0]
    );

    // Session B's second read of unchanged file -> now legitimately hits cache!
    let DaemonResponse::Explore(second_b) = DaemonClient::send(
        &sock,
        &DaemonRequest::ExploreSession {
            session_id: "session-B".into(),
            request: read_req,
        },
    )
    .await
    .unwrap() else {
        panic!("expected Explore response")
    };
    let ExploreResultItem::Slices { slices: b2 } = &second_b.results[0] else {
        panic!("expected Slices result")
    };
    assert!(b2[0].cache_hit, "Session B second read should hit cache");

    let _ = DaemonClient::send(&sock, &DaemonRequest::Shutdown).await;
    let _ = srv_handle.await.unwrap();
}

#[tokio::test]
async fn two_phase_timeout_persists_completed_verify_status_when_background_finishes() {
    let _env_read_guard = timeout_env_rwlock().read().await;
    let dir = tempdir().unwrap();
    let root = dir.path().join("timeout-bg-repo");
    fs::create_dir_all(root.join("src")).unwrap();
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(&root)
        .status()
        .unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"timeout_bg_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(
        root.join("src/lib.rs"),
        "pub fn slow_val() -> i32 { 1 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn slow_ok() {\n        std::thread::sleep(std::time::Duration::from_millis(450));\n        assert_eq!(super::slow_val(), 2);\n    }\n}\n",
    )
    .unwrap();

    let engine = OlemEngine::open(&root).unwrap();
    let sock = dir.path().join("timeout-bg.sock");
    let srv = DaemonServer::new(engine.clone(), sock.clone());
    let srv_handle = tokio::spawn(async move { srv.serve().await });
    for _ in 0..50 {
        if DaemonClient::send(&sock, &DaemonRequest::Ping)
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let apply_req = ApplyRequest {
        worktree_root: Some(root.clone()),
        op_id: Some("op-timeout-bg-1".into()),
        edits: vec![FileEdit::ReplaceBlocks {
            rev: None,
            path: "src/lib.rs".into(),
            blocks: vec![olem_proto::TextBlock {
                target: "pub fn slow_val() -> i32 { 1 }".into(),
                replacement: "pub fn slow_val() -> i32 { 2 }".into(),
                start_line: None,
                end_line: None,
                replace_all: false,
            }],
        }],
        verify: Some(VerifyScope::Full),
        best_effort: false,
    };

    // Phase 1 commit followed by a client-side Verify request that disconnects after 80ms
    let DaemonResponse::ApplyCommitted {
        op_id,
        response: committed_resp,
        post_apply_hashes,
    } = DaemonClient::send(&sock, &DaemonRequest::ApplyCommit(apply_req))
        .await
        .unwrap()
    else {
        panic!("expected ApplyCommitted");
    };
    assert_eq!(committed_resp.edit_status, EditStatus::Committed);
    assert_eq!(op_id, "op-timeout-bg-1");

    let vreq = olem_proto::VerifyRequest {
        worktree_root: Some(root.clone()),
        scope: VerifyScope::Full,
        changed_files: vec!["src/lib.rs".into()],
        commands: vec![],
        expected_post_apply_hashes: post_apply_hashes,
        op_id: Some(op_id.clone()),
        ..Default::default()
    };
    let _ = tokio::time::timeout(
        std::time::Duration::from_millis(80),
        DaemonClient::send(&sock, &DaemonRequest::Verify(vreq)),
    )
    .await;

    // Poll GetOperation until the daemon's detached background verify finishes and persists `Passed`
    let mut final_resp = None;
    for _ in 0..100 {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        if let Ok(DaemonResponse::Operation {
            found: true,
            in_progress,
            response: Some(resp),
            ..
        }) = DaemonClient::send(
            &sock,
            &DaemonRequest::GetOperation {
                op_id: "op-timeout-bg-1".into(),
            },
        )
        .await
            && !in_progress
            && resp.verify_status != VerifyStatus::NotRequested
        {
            final_resp = Some(resp);
            break;
        }
    }

    let persisted =
        final_resp.expect("expected detached background verification to complete and persist");
    assert_eq!(
        persisted.verify_status,
        VerifyStatus::Passed,
        "background verification should persist Passed (never overwritten by InfraError): {persisted:?}"
    );
    assert_eq!(
        persisted.verify_report.as_ref().map(|r| r.scope),
        Some(VerifyScope::Full)
    );

    let _ = DaemonClient::send(&sock, &DaemonRequest::Shutdown).await;
    let _ = srv_handle.await.unwrap();
}

#[tokio::test]
async fn apply_re_verifies_when_integration_test_changes_while_reusing_committed_edit() {
    let _env_read_guard = timeout_env_rwlock().read().await;
    let dir = tempdir().unwrap();
    let root = dir.path().join("verify-freshness-repo");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(&root)
        .status()
        .unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"verify_freshness_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(root.join("src/lib.rs"), "pub fn value() -> u8 { 1 }\n").unwrap();
    fs::write(
        root.join("tests/checkout.rs"),
        "#[test] fn checks_edited_value() { assert_eq!(verify_freshness_demo::value(), 2); }\n",
    )
    .unwrap();

    let engine = OlemEngine::open(&root).unwrap();
    let sock = dir.path().join("verify-freshness.sock");
    let srv = DaemonServer::new(engine.clone(), sock.clone());
    let srv_handle = tokio::spawn(async move { srv.serve().await });
    for _ in 0..50 {
        if DaemonClient::send(&sock, &DaemonRequest::Ping)
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let req = ApplyRequest {
        worktree_root: Some(root.clone()),
        op_id: None,
        edits: vec![FileEdit::ReplaceBlocks {
            rev: None,
            path: "src/lib.rs".into(),
            blocks: vec![olem_proto::TextBlock {
                target: "{ 1 }".into(),
                replacement: "{ 2 }".into(),
                start_line: None,
                end_line: None,
                replace_all: false,
            }],
        }],
        verify: Some(VerifyScope::Full),
        best_effort: false,
    };

    let first = DaemonClient::apply_two_phase(&sock, &root, req.clone())
        .await
        .unwrap();
    assert_eq!(first.edit_status, EditStatus::Committed);
    assert_eq!(first.verify_status, VerifyStatus::Passed);
    let first_snap = first
        .verify_report
        .as_ref()
        .expect("first verify_report")
        .input_snapshot_id
        .clone();

    // Modify ONLY the integration test file (leaving `src/lib.rs` unchanged!)
    fs::write(
        root.join("tests/checkout.rs"),
        "#[test] fn checks_edited_value() { assert_eq!(verify_freshness_demo::value(), 3); }\n",
    )
    .unwrap();

    // Repeat identical apply request: must reuse committed edit (`op_id`), but re-run verification!
    let retry = DaemonClient::apply_two_phase(&sock, &root, req)
        .await
        .unwrap();
    assert_eq!(retry.edit_status, EditStatus::Committed);
    assert_eq!(retry.op_id, first.op_id);
    assert_eq!(
        retry.verify_status,
        VerifyStatus::Failed,
        "test file change must invalidate previous verify report and fail: {retry:?}"
    );
    let retry_snap = retry
        .verify_report
        .as_ref()
        .expect("retry verify_report")
        .input_snapshot_id
        .clone();
    assert_ne!(
        first_snap, retry_snap,
        "re-verified snapshot id must reflect updated test file"
    );

    let _ = DaemonClient::send(&sock, &DaemonRequest::Shutdown).await;
    let _ = srv_handle.await.unwrap();
}

#[tokio::test]
async fn ts_disk_cache_upgrade_invalidates_stale_pre_v2_sqlite_snapshot() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("ts-upgrade-repo");
    fs::create_dir_all(&root).unwrap();
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(&root)
        .status()
        .unwrap();
    fs::write(
        root.join("tsconfig.json"),
        r#"{"compilerOptions":{"module":"NodeNext","moduleResolution":"NodeNext","noEmit":true,"types":[]}}"#,
    )
    .unwrap();
    fs::write(
        root.join("main.cts"),
        "import { p } from \"./cost.cjs\";\nexport function total() { return p(); }\n",
    )
    .unwrap();
    fs::write(root.join("cost.cts"), "export function p() { return 2; }\n").unwrap();

    let engine = OlemEngine::open(&root).unwrap();
    let wt_id = engine.repo.worktree_id.clone();

    // Simulate a stale SQLite row written by an older Olem version (legacy unversioned config_hash, 0 edges)
    let (_new_cfg, cur_tree) = olem_graph::compute_ts_stamps(&root);
    let mut legacy_cfg_hasher = blake3::Hasher::new();
    legacy_cfg_hasher.update(b"tsconfig.json\0");
    legacy_cfg_hasher
        .update(blake3::hash(&fs::read(root.join("tsconfig.json")).unwrap()).as_bytes());
    legacy_cfg_hasher.update(b"\n");
    let legacy_cfg = legacy_cfg_hasher.finalize().to_hex().to_string();
    assert_ne!(
        legacy_cfg, _new_cfg,
        "versioned TS analyzer config_hash must differ from legacy unversioned config_hash"
    );
    engine
        .store
        .save_semantic_index(olem_proto::SemanticIndexSnapshot {
            worktree_id: wt_id,
            lang: "typescript".into(),
            config_hash: legacy_cfg,
            tree_stamp: cur_tree,
            edges: vec![],
            exports: vec![],
        })
        .await
        .unwrap();

    // Without touching any source file on disk, impact MUST invalidate the stale pre-upgrade snapshot!
    let resp = engine
        .impact(olem_proto::ImpactRequest {
            worktree_root: Some(root.clone()),
            paths: vec!["cost.cts".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(
        resp.inferred_edges.iter().any(|e| e.from_file == "main.cts"
            && e.to_file == "cost.cts"
            && e.kind == olem_proto::EdgeKind::Imports),
        "expected fresh main.cts -> cost.cts import edge after analyzer upgrade, got: {:?}",
        resp.inferred_edges
    );
    assert!(
        resp.inferred_edges.iter().any(|e| e.from_file == "main.cts"
            && e.to_file == "cost.cts"
            && e.kind == olem_proto::EdgeKind::Calls),
        "expected fresh main.cts -> cost.cts call edge after analyzer upgrade, got: {:?}",
        resp.inferred_edges
    );
    engine.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn apply_re_verifies_when_only_script_exec_mode_changes() {
    use std::os::unix::fs::PermissionsExt;

    let _env_read_guard = timeout_env_rwlock().read().await;

    let dir = tempdir().unwrap();
    let root = dir.path().join("verify-mode-repo");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::create_dir_all(root.join("scripts")).unwrap();
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(&root)
        .status()
        .unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"verify_mode_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(root.join("src/lib.rs"), "pub fn value() -> u8 { 1 }\n").unwrap();
    let script = root.join("scripts/run-check.sh");
    fs::write(&script, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(
        root.join("tests/script_gate.rs"),
        concat!(
            "#[test]\n",
            "fn runs_helper_script() {\n",
            "    assert_eq!(verify_mode_demo::value(), 2);\n",
            "    let st = std::process::Command::new(\"./scripts/run-check.sh\").status().expect(\"exec script\");\n",
            "    assert!(st.success());\n",
            "}\n",
        ),
    )
    .unwrap();

    let engine = OlemEngine::open(&root).unwrap();
    let sock = dir.path().join("verify-mode.sock");
    let srv = DaemonServer::new(engine.clone(), sock.clone());
    let srv_handle = tokio::spawn(async move { srv.serve().await });
    for _ in 0..50 {
        if DaemonClient::send(&sock, &DaemonRequest::Ping)
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let req = ApplyRequest {
        worktree_root: Some(root.clone()),
        op_id: None,
        edits: vec![FileEdit::ReplaceBlocks {
            rev: None,
            path: "src/lib.rs".into(),
            blocks: vec![olem_proto::TextBlock {
                target: "{ 1 }".into(),
                replacement: "{ 2 }".into(),
                start_line: None,
                end_line: None,
                replace_all: false,
            }],
        }],
        verify: Some(VerifyScope::Full),
        best_effort: false,
    };

    let first = DaemonClient::apply_two_phase(&sock, &root, req.clone())
        .await
        .unwrap();
    assert_eq!(first.edit_status, EditStatus::Committed);
    assert_eq!(first.verify_status, VerifyStatus::Passed);
    let first_snap = first
        .verify_report
        .as_ref()
        .expect("first verify_report")
        .input_snapshot_id
        .clone();

    // Change ONLY the script's executable bit (0755 -> 0644), leaving all file contents identical!
    fs::set_permissions(&script, fs::Permissions::from_mode(0o644)).unwrap();

    let retry = DaemonClient::apply_two_phase(&sock, &root, req)
        .await
        .unwrap();
    assert_eq!(retry.edit_status, EditStatus::Committed);
    assert_eq!(retry.op_id, first.op_id);
    assert_eq!(
        retry.verify_status,
        VerifyStatus::Failed,
        "chmod 0755 -> 0644 must invalidate previous passed snapshot and fail: {retry:?}"
    );
    let retry_snap = retry
        .verify_report
        .as_ref()
        .expect("retry verify_report")
        .input_snapshot_id
        .clone();
    assert_ne!(
        first_snap, retry_snap,
        "snapshot id must change when file permission bits change"
    );

    let fresh = engine
        .verify(olem_proto::VerifyRequest {
            worktree_root: Some(root.clone()),
            scope: VerifyScope::Full,
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(
        !fresh.passed,
        "standalone verify should also fail after chmod 0644"
    );
    assert_eq!(
        fresh.input_snapshot_id, retry_snap,
        "repeated apply snapshot id must match standalone verify snapshot id"
    );

    let _ = DaemonClient::send(&sock, &DaemonRequest::Shutdown).await;
    let _ = srv_handle.await.unwrap();
}

#[tokio::test]
async fn apply_full_pass_does_not_mask_affected_failure_under_cargo_feature_unification() {
    let _env_read_guard = timeout_env_rwlock().read().await;

    let dir = tempdir().unwrap();
    let root = dir.path().join("scope-feature-unification-repo");
    for sub in [
        "crates/provider/src",
        "crates/client/src",
        "crates/enabler/src",
    ] {
        fs::create_dir_all(root.join(sub)).unwrap();
    }
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(&root)
        .status()
        .unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/provider\", \"crates/client\", \"crates/enabler\"]\nresolver = \"3\"\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/provider/Cargo.toml"),
        "[package]\nname = \"scope_provider\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[features]\nspecial = []\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/provider/src/lib.rs"),
        "#[cfg(feature = \"special\")]\npub fn amount() -> u8 { 7 }\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/client/Cargo.toml"),
        "[package]\nname = \"scope_client\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nscope_provider = { path = \"../provider\" }\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/client/src/lib.rs"),
        "pub fn value() -> u8 { 1 }\n#[test]\nfn check_value() { assert!(value() > 0); }\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/enabler/Cargo.toml"),
        "[package]\nname = \"scope_enabler\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nscope_provider = { path = \"../provider\", features = [\"special\"] }\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/enabler/src/lib.rs"),
        "pub fn enable() -> u8 { scope_provider::amount() }\n",
    )
    .unwrap();

    let engine = OlemEngine::open(&root).unwrap();
    let sock = dir.path().join("scope-feature-unification.sock");
    let srv = DaemonServer::new(engine.clone(), sock.clone());
    let srv_handle = tokio::spawn(async move { srv.serve().await });
    for _ in 0..50 {
        if DaemonClient::send(&sock, &DaemonRequest::Ping)
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let base_req = ApplyRequest {
        worktree_root: Some(root.clone()),
        op_id: None,
        edits: vec![FileEdit::ReplaceBlocks {
            rev: None,
            path: "crates/client/src/lib.rs".into(),
            blocks: vec![olem_proto::TextBlock {
                target: "{ 1 }".into(),
                replacement: "{ scope_provider::amount() }".into(),
                start_line: None,
                end_line: None,
                replace_all: false,
            }],
        }],
        verify: Some(VerifyScope::Full),
        best_effort: false,
    };

    // 1. Full workspace verification passes because `scope_enabler` enables `scope_provider/special`.
    let first = DaemonClient::apply_two_phase(&sock, &root, base_req.clone())
        .await
        .unwrap();
    assert_eq!(first.edit_status, EditStatus::Committed);
    assert_eq!(
        first.verify_status,
        VerifyStatus::Passed,
        "workspace feature unification should pass full verify: {first:?}"
    );
    assert_eq!(
        first.verify_report.as_ref().map(|r| r.scope),
        Some(VerifyScope::Full)
    );

    // 2. Retrying the same edit with `verify=Affected` must NOT reuse the workspace `Full` pass:
    //    standalone `cargo test -p scope_client --all-targets` lacks `special` and fails.
    let mut affected_req = base_req;
    affected_req.verify = Some(VerifyScope::Affected);
    let affected = DaemonClient::apply_two_phase(&sock, &root, affected_req)
        .await
        .unwrap();
    assert_eq!(affected.edit_status, EditStatus::Committed);
    assert_eq!(
        affected.op_id, first.op_id,
        "committed edit should still be idempotently reused"
    );
    assert_eq!(
        affected.verify_status,
        VerifyStatus::Failed,
        "standalone affected verification must fail without unified feature: {affected:?}"
    );
    let report = affected
        .verify_report
        .as_ref()
        .expect("affected verify_report");
    assert_eq!(report.scope, VerifyScope::Affected);
    assert!(!report.plan_id.is_empty());

    let _ = DaemonClient::send(&sock, &DaemonRequest::Shutdown).await;
    let _ = srv_handle.await.unwrap();
}

struct EnvRestoreGuard {
    saved: Vec<(String, Option<String>)>,
}

impl EnvRestoreGuard {
    fn capture(keys: &[&str]) -> Self {
        let saved = keys
            .iter()
            .map(|&k| (k.to_string(), std::env::var(k).ok()))
            .collect();
        Self { saved }
    }
}

impl Drop for EnvRestoreGuard {
    fn drop(&mut self) {
        for (k, v) in &self.saved {
            unsafe {
                match v {
                    Some(val) => std::env::set_var(k, val),
                    None => std::env::remove_var(k),
                }
            }
        }
    }
}

#[tokio::test]
async fn apply_re_verifies_after_daemon_restart_when_verify_environment_changes() {
    let _env_write_guard = timeout_env_rwlock().write().await;
    let _restore = EnvRestoreGuard::capture(&[
        "CARGO_PROFILE_TEST_DEBUG_ASSERTIONS",
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
    ]);

    let dir = tempdir().unwrap();
    let root = dir.path().join("env-profile-restart-repo");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(&root)
        .status()
        .unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"env_profile_restart_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(root.join("src/lib.rs"), "pub fn value() -> u8 { 1 }\n").unwrap();
    fs::write(
        root.join("tests/profile.rs"),
        "#[test]\nfn debug_checks_enabled() { assert!(cfg!(debug_assertions), \"debug_assertions disabled\"); }\n",
    )
    .unwrap();

    unsafe {
        std::env::remove_var("RUSTFLAGS");
        std::env::remove_var("CARGO_ENCODED_RUSTFLAGS");
        std::env::set_var("CARGO_PROFILE_TEST_DEBUG_ASSERTIONS", "true");
    }

    let req = ApplyRequest {
        worktree_root: Some(root.clone()),
        op_id: None,
        edits: vec![FileEdit::ReplaceBlocks {
            rev: None,
            path: "src/lib.rs".into(),
            blocks: vec![olem_proto::TextBlock {
                target: "{ 1 }".into(),
                replacement: "{ 2 }".into(),
                start_line: None,
                end_line: None,
                replace_all: false,
            }],
        }],
        verify: Some(VerifyScope::Full),
        best_effort: false,
    };

    let engine_a = OlemEngine::open(&root).unwrap();
    let sock_a = dir.path().join("env-restart-a.sock");
    let srv_a = DaemonServer::new(engine_a.clone(), sock_a.clone());
    let handle_a = tokio::spawn(async move { srv_a.serve().await });
    for _ in 0..50 {
        if DaemonClient::send(&sock_a, &DaemonRequest::Ping)
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let first = DaemonClient::apply_two_phase(&sock_a, &root, req.clone())
        .await
        .unwrap();
    assert_eq!(first.edit_status, EditStatus::Committed);
    assert_eq!(first.verify_status, VerifyStatus::Passed);
    let _ = DaemonClient::send(&sock_a, &DaemonRequest::Shutdown).await;
    let _ = handle_a.await.unwrap();
    engine_a.shutdown().await;

    // Flip profile env and restart daemon (fresh OlemEngine instance backed by same SQLite DB)
    unsafe {
        std::env::set_var("CARGO_PROFILE_TEST_DEBUG_ASSERTIONS", "false");
    }
    let engine_b = OlemEngine::open(&root).unwrap();
    let sock_b = dir.path().join("env-restart-b.sock");
    let srv_b = DaemonServer::new(engine_b.clone(), sock_b.clone());
    let handle_b = tokio::spawn(async move { srv_b.serve().await });
    for _ in 0..50 {
        if DaemonClient::send(&sock_b, &DaemonRequest::Ping)
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let mut retry_req = req;
    retry_req.op_id = first.op_id.clone();
    let repeated = DaemonClient::apply_two_phase(&sock_b, &root, retry_req)
        .await
        .unwrap();
    assert_eq!(repeated.edit_status, EditStatus::Committed);
    assert_eq!(
        repeated.op_id, first.op_id,
        "committed edit must be idempotently reused across restart"
    );
    assert_eq!(
        repeated.verify_status,
        VerifyStatus::Failed,
        "retry after daemon restart with changed Cargo env must re-verify and fail: {repeated:?}"
    );

    let _ = DaemonClient::send(&sock_b, &DaemonRequest::Shutdown).await;
    let _ = handle_b.await.unwrap();
    engine_b.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn apply_retry_after_snapshot_change_skips_worktree_metadata_probe() {
    use std::os::unix::fs::PermissionsExt;

    let _env_write_guard = timeout_env_rwlock().write().await;
    let _restore = EnvRestoreGuard::capture(&[
        "PATH",
        "OLEM_TEST_CARGO_BIN",
        "OLEM_TEST_CARGO_TRACE",
        "OLEM_TEST_WORKTREE",
    ]);

    let which_out = Command::new("which").arg("cargo").output().unwrap();
    assert!(which_out.status.success());
    let real_cargo = String::from_utf8_lossy(&which_out.stdout)
        .trim()
        .to_string();

    let dir = tempdir().unwrap();
    let tool_dir = dir.path().join("bin");
    fs::create_dir_all(&tool_dir).unwrap();
    let trace = dir.path().join("cargo_trace.txt");
    let wrapper = tool_dir.join("cargo");
    fs::write(
        &wrapper,
        concat!(
            "#!/bin/sh\n",
            "if [ \"$1\" = metadata ]; then\n",
            "  if [ \"$PWD\" = \"$OLEM_TEST_WORKTREE\" ]; then\n",
            "    printf 'metadata:worktree\\n' >> \"$OLEM_TEST_CARGO_TRACE\"\n",
            "  else\n",
            "    printf 'metadata:snapshot\\n' >> \"$OLEM_TEST_CARGO_TRACE\"\n",
            "  fi\n",
            "elif [ \"$1\" = test ]; then\n",
            "  printf 'test\\n' >> \"$OLEM_TEST_CARGO_TRACE\"\n",
            "fi\n",
            "exec \"$OLEM_TEST_CARGO_BIN\" \"$@\"\n",
        ),
    )
    .unwrap();
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();

    let root = dir.path().join("meta-probe-repo");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(&root)
        .status()
        .unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"meta_probe_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(root.join("src/lib.rs"), "pub fn value() -> u8 { 1 }\n").unwrap();
    fs::write(
        root.join("tests/result.rs"),
        "#[test]\nfn valid_result() { assert!(meta_probe_demo::value() > 0); }\n",
    )
    .unwrap();
    let canon_root = fs::canonicalize(&root).unwrap();

    let orig_path = std::env::var("PATH").unwrap_or_default();
    unsafe {
        std::env::set_var("PATH", format!("{}:{orig_path}", tool_dir.display()));
        std::env::set_var("OLEM_TEST_CARGO_BIN", &real_cargo);
        std::env::set_var("OLEM_TEST_CARGO_TRACE", &trace);
        std::env::set_var("OLEM_TEST_WORKTREE", &canon_root);
    }

    let engine = OlemEngine::open(&root).unwrap();
    let sock = dir.path().join("meta-probe.sock");
    let srv = DaemonServer::new(engine.clone(), sock.clone());
    let srv_handle = tokio::spawn(async move { srv.serve().await });
    for _ in 0..50 {
        if DaemonClient::send(&sock, &DaemonRequest::Ping)
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let req = ApplyRequest {
        worktree_root: Some(root.clone()),
        op_id: None,
        edits: vec![FileEdit::ReplaceBlocks {
            rev: None,
            path: "src/lib.rs".into(),
            blocks: vec![olem_proto::TextBlock {
                target: "{ 1 }".into(),
                replacement: "{ 2 }".into(),
                start_line: None,
                end_line: None,
                replace_all: false,
            }],
        }],
        verify: Some(VerifyScope::Full),
        best_effort: false,
    };

    fs::write(&trace, "").unwrap();
    let first = DaemonClient::apply_two_phase(&sock, &root, req.clone())
        .await
        .unwrap();
    assert_eq!(first.verify_status, VerifyStatus::Passed);

    // Modify test content -> snapshot ID diverges -> MUST skip `metadata:worktree`!
    fs::write(
        root.join("tests/result.rs"),
        "#[test]\nfn valid_result() { assert!(meta_probe_demo::value() > 1); }\n",
    )
    .unwrap();
    fs::write(&trace, "").unwrap();
    let changed = DaemonClient::apply_two_phase(&sock, &root, req.clone())
        .await
        .unwrap();
    assert_eq!(changed.verify_status, VerifyStatus::Passed);
    assert_eq!(changed.op_id, first.op_id);
    let calls: Vec<String> = fs::read_to_string(&trace)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    assert!(
        !calls.iter().any(|c| c == "metadata:worktree"),
        "snapshot-changed retry must NOT run cargo metadata on worktree, got: {calls:?}"
    );
    assert!(
        !calls.iter().any(|c| c == "metadata:snapshot"),
        "source-only retry should reuse cached cargo metadata structure without respawning cargo metadata, got: {calls:?}"
    );
    assert!(
        calls.iter().any(|c| c == "test"),
        "snapshot-changed retry must still re-run cargo test, got: {calls:?}"
    );

    // Touch Cargo.toml -> invalidates structural metadata cache -> MUST run cargo metadata
    // inside snapshot (and STILL never on live worktree!).
    let manifest_path = root.join("Cargo.toml");
    let mut manifest = fs::read_to_string(&manifest_path).unwrap();
    manifest.push_str("\n# manifest comment\n");
    fs::write(&manifest_path, manifest).unwrap();
    fs::write(&trace, "").unwrap();
    let manifest_changed = DaemonClient::apply_two_phase(&sock, &root, req)
        .await
        .unwrap();
    assert_eq!(manifest_changed.verify_status, VerifyStatus::Passed);
    assert_eq!(manifest_changed.op_id, first.op_id);
    let manifest_calls: Vec<String> = fs::read_to_string(&trace)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    assert!(
        !manifest_calls.iter().any(|c| c == "metadata:worktree"),
        "manifest-changed retry must NOT run cargo metadata on worktree, got: {manifest_calls:?}"
    );
    assert_eq!(
        manifest_calls
            .iter()
            .filter(|c| c.as_str() == "metadata:snapshot")
            .count(),
        1,
        "expected exactly one cargo metadata call inside snapshot after Cargo.toml change, got: {manifest_calls:?}"
    );
    assert!(
        manifest_calls.iter().any(|c| c == "test"),
        "manifest-changed retry must still run cargo test, got: {manifest_calls:?}"
    );

    let _ = DaemonClient::send(&sock, &DaemonRequest::Shutdown).await;
    let _ = srv_handle.await.unwrap();
    engine.shutdown().await;
}

#[tokio::test]
async fn re_verify_timeout_marks_operation_in_progress_and_invalidates_stale_pass() {
    let _env_write_guard = timeout_env_rwlock().write().await;
    let _restore = EnvRestoreGuard::capture(&[
        "CARGO_PROFILE_TEST_DEBUG_ASSERTIONS",
        "OLEM_DAEMON_CLIENT_TIMEOUT_SECS",
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
    ]);

    let dir = tempdir().unwrap();
    let root = dir.path().join("reverify-status-repo");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(&root)
        .status()
        .unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"reverify_status_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(root.join("src/lib.rs"), "pub fn value() -> u8 { 1 }\n").unwrap();
    fs::write(
        root.join("tests/slow_recheck.rs"),
        concat!(
            "#[test]\n",
            "fn check_profile() {\n",
            "    if !cfg!(debug_assertions) {\n",
            "        std::thread::sleep(std::time::Duration::from_secs(3));\n",
            "        panic!(\"debug assertions disabled\");\n",
            "    }\n",
            "}\n",
        ),
    )
    .unwrap();

    unsafe {
        std::env::remove_var("RUSTFLAGS");
        std::env::remove_var("CARGO_ENCODED_RUSTFLAGS");
        std::env::set_var("CARGO_PROFILE_TEST_DEBUG_ASSERTIONS", "true");
        std::env::set_var("OLEM_DAEMON_CLIENT_TIMEOUT_SECS", "15");
    }

    let req = ApplyRequest {
        worktree_root: Some(root.clone()),
        op_id: None,
        edits: vec![FileEdit::ReplaceBlocks {
            rev: None,
            path: "src/lib.rs".into(),
            blocks: vec![olem_proto::TextBlock {
                target: "{ 1 }".into(),
                replacement: "{ 2 }".into(),
                start_line: None,
                end_line: None,
                replace_all: false,
            }],
        }],
        verify: Some(VerifyScope::Full),
        best_effort: false,
    };

    let engine_a = OlemEngine::open(&root).unwrap();
    let sock_a = dir.path().join("reverify-a.sock");
    let srv_a = DaemonServer::new(engine_a.clone(), sock_a.clone());
    let handle_a = tokio::spawn(async move { srv_a.serve().await });
    for _ in 0..50 {
        if DaemonClient::send(&sock_a, &DaemonRequest::Ping)
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let first = DaemonClient::apply_two_phase(&sock_a, &root, req.clone())
        .await
        .unwrap();
    assert_eq!(first.edit_status, EditStatus::Committed);
    assert_eq!(first.verify_status, VerifyStatus::Passed);
    let op_id = first.op_id.clone().expect("op_id");
    let _ = DaemonClient::send(&sock_a, &DaemonRequest::Shutdown).await;
    let _ = handle_a.await.unwrap();
    engine_a.shutdown().await;

    unsafe {
        std::env::set_var("CARGO_PROFILE_TEST_DEBUG_ASSERTIONS", "false");
        std::env::set_var("OLEM_DAEMON_CLIENT_TIMEOUT_SECS", "1");
    }

    let engine_b = OlemEngine::open(&root).unwrap();
    let sock_b = dir.path().join("reverify-b.sock");
    let srv_b = DaemonServer::new(engine_b.clone(), sock_b.clone());
    let handle_b = tokio::spawn(async move { srv_b.serve().await });
    for _ in 0..50 {
        if DaemonClient::send(&sock_b, &DaemonRequest::Ping)
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let (before_prog, before_resp) = engine_b
        .get_operation(&op_id)
        .await
        .unwrap()
        .expect("persisted op before retry");
    assert!(!before_prog);
    assert_eq!(before_resp.verify_status, VerifyStatus::Passed);

    let mut retry_req = req;
    retry_req.op_id = Some(op_id.clone());
    let retry = DaemonClient::apply_two_phase(&sock_b, &root, retry_req)
        .await
        .unwrap();
    assert_eq!(retry.edit_status, EditStatus::Committed);
    assert_eq!(retry.verify_status, VerifyStatus::InfraError);

    // Immediately after client timeout while the 3s test is still running, status MUST show
    // `in_progress = true` and MUST NOT leak the stale `Passed` report!
    let (mid_prog, mid_resp) = match DaemonClient::send(
        &sock_b,
        &DaemonRequest::GetOperation {
            op_id: op_id.clone(),
        },
    )
    .await
    .unwrap()
    {
        DaemonResponse::Operation {
            found: true,
            in_progress,
            response: Some(resp),
            ..
        } => (in_progress, resp),
        other => panic!("unexpected GetOperation response: {other:?}"),
    };
    assert!(
        mid_prog,
        "expected in_progress=true while background re-verify runs, got resp={mid_resp:?}"
    );
    assert_eq!(
        mid_resp.verify_status,
        VerifyStatus::NotRequested,
        "stale Passed status must be invalidated during active re-verify"
    );
    assert!(
        mid_resp.verify_report.is_none(),
        "stale verify_report must be cleared during active re-verify"
    );

    // Wait for detached background verification to settle to Failed
    let mut final_status = None;
    for _ in 0..80 {
        if let Ok(DaemonResponse::Operation {
            found: true,
            in_progress: false,
            response: Some(resp),
            ..
        }) = DaemonClient::send(
            &sock_b,
            &DaemonRequest::GetOperation {
                op_id: op_id.clone(),
            },
        )
        .await
        {
            final_status = Some(resp.verify_status);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    }
    assert_eq!(
        final_status,
        Some(VerifyStatus::Failed),
        "background re-verify should settle to Failed"
    );

    let _ = DaemonClient::send(&sock_b, &DaemonRequest::Shutdown).await;
    let _ = handle_b.await.unwrap();
    engine_b.shutdown().await;
}

#[tokio::test]
async fn linked_worktrees_sharing_sqlite_preserve_independent_fingerprint_recovery_after_restart() {
    let _env_read_guard = timeout_env_rwlock().read().await;

    let dir = tempdir().unwrap();
    let main_wt = dir.path().join("main");
    let linked_wt = dir.path().join("linked");
    fs::create_dir_all(main_wt.join("src")).unwrap();
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(&main_wt)
        .status()
        .unwrap();
    fs::write(main_wt.join("src/lib.rs"), "pub fn value() -> u8 { 1 }\n").unwrap();
    assert!(
        Command::new("git")
            .args(["add", "src/lib.rs"])
            .current_dir(&main_wt)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args([
                "-c",
                "user.name=Olem Test",
                "-c",
                "user.email=olem@example.invalid",
                "commit",
                "-qm",
                "seed",
            ])
            .current_dir(&main_wt)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["worktree", "add", "-q", "-b", "linked-wt"])
            .arg(&linked_wt)
            .current_dir(&main_wt)
            .status()
            .unwrap()
            .success()
    );

    let make_req = |wt: &std::path::Path, op_id: Option<String>| ApplyRequest {
        worktree_root: Some(wt.to_path_buf()),
        op_id,
        edits: vec![FileEdit::ReplaceBlocks {
            rev: None,
            path: "src/lib.rs".into(),
            blocks: vec![olem_proto::TextBlock {
                target: "{ 1 }".into(),
                replacement: "{ 2 }".into(),
                start_line: None,
                end_line: None,
                replace_all: false,
            }],
        }],
        verify: None,
        best_effort: false,
    };

    let eng_main_1 = OlemEngine::open(&main_wt).unwrap();
    let eng_linked_1 = OlemEngine::open(&linked_wt).unwrap();
    assert_eq!(
        eng_main_1.store.db_path(),
        eng_linked_1.store.db_path(),
        "linked worktrees should share the same SQLite database"
    );

    let main_first = eng_main_1.apply(make_req(&main_wt, None)).await.unwrap();
    assert_eq!(main_first.edit_status, EditStatus::Committed);
    let op_main = main_first.op_id.clone().expect("op_main");

    let linked_first = eng_linked_1
        .apply(make_req(&linked_wt, None))
        .await
        .unwrap();
    assert_eq!(linked_first.edit_status, EditStatus::Committed);
    let op_linked = linked_first.op_id.clone().expect("op_linked");
    assert_ne!(op_main, op_linked);

    eng_main_1.shutdown().await;
    eng_linked_1.shutdown().await;

    // Simulate daemon restart with empty in-memory `recent_ops`
    let eng_main_2 = OlemEngine::open(&main_wt).unwrap();
    let eng_linked_2 = OlemEngine::open(&linked_wt).unwrap();

    let main_retry = eng_main_2.apply(make_req(&main_wt, None)).await.unwrap();
    assert_eq!(
        main_retry.edit_status,
        EditStatus::Committed,
        "earlier worktree must recover by fingerprint without op_id after restart: {main_retry:?}"
    );
    assert_eq!(main_retry.op_id.as_deref(), Some(op_main.as_str()));

    let linked_retry = eng_linked_2
        .apply(make_req(&linked_wt, None))
        .await
        .unwrap();
    assert_eq!(linked_retry.edit_status, EditStatus::Committed);
    assert_eq!(linked_retry.op_id.as_deref(), Some(op_linked.as_str()));

    let main_explicit = eng_main_2
        .apply(make_req(&main_wt, Some(op_main.clone())))
        .await
        .unwrap();
    assert_eq!(main_explicit.edit_status, EditStatus::Committed);
    assert_eq!(main_explicit.op_id.as_deref(), Some(op_main.as_str()));

    eng_main_2.shutdown().await;
    eng_linked_2.shutdown().await;
}

struct TouchOnDrop(std::path::PathBuf);

impl Drop for TouchOnDrop {
    fn drop(&mut self) {
        let _ = fs::write(&self.0, "release\n");
    }
}

// A copied test file can appear before the post-freeze checks have finished.
// Wait for the process running inside the isolated snapshot to signal readiness.
async fn wait_for_node_verification(marker: &str) {
    let snapshots = olem_verify::olem_cache_root().join("snapshots");
    let tmp = std::env::temp_dir();
    for _ in 0..200 {
        for (root, prefix, tests) in [
            (&snapshots, "", "worktree/tests"),
            (&tmp, "olem-verify-snap-", "tests"),
        ] {
            if let Ok(entries) = fs::read_dir(root)
                && entries.flatten().any(|e| {
                    e.file_name().to_string_lossy().starts_with(prefix)
                        && e.path().join(tests).join(marker).is_file()
                })
            {
                return;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("verification did not start in its snapshot: {marker}");
}

#[tokio::test]
async fn overlapping_verifications_for_same_op_keep_newest_attempt_outcome() {
    let _env_read_guard = timeout_env_rwlock().read().await;

    let base = short_tempdir("olem-overlap-e2e-");
    let root = base.path().join("repo");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    let release = base.path().join("release-flag");
    let _release_guard = TouchOnDrop(release.clone());

    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&root)
            .status()
            .unwrap()
            .success()
    );
    fs::write(
        root.join("package.json"),
        "{\"name\":\"overlap-fixture\",\"type\":\"commonjs\",\"version\":\"1.0.0\"}\n",
    )
    .unwrap();
    fs::write(
        root.join("src/value.cjs"),
        "exports.value = function value() { return 1; };\n",
    )
    .unwrap();
    let marker = olem_proto::next_unique_id("olem-overlap-marker");
    let release_json = serde_json::to_string(&release.to_string_lossy().to_string()).unwrap();
    let slow_test = format!(
        "const test = require('node:test');\n\
const assert = require('node:assert/strict');\n\
const fs = require('node:fs');\n\
const {{ value }} = require('../src/value.cjs');\n\
test('value after release', async () => {{\n\
    fs.writeFileSync(__dirname + '/{marker}', 'started');\n\
    const flag = {release_json};\n\
    const until = Date.now() + 15000;\n\
    while (!fs.existsSync(flag) && Date.now() < until) {{\n\
        await new Promise(resolve => setTimeout(resolve, 25));\n\
    }}\n\
    assert.ok(fs.existsSync(flag));\n\
    assert.equal(value(), 2);\n\
}});\n"
    );
    let failing_test = "const test = require('node:test');\n\
const assert = require('node:assert/strict');\n\
const { value } = require('../src/value.cjs');\n\
test('value equals three', () => assert.equal(value(), 3));\n";
    fs::write(root.join("tests/value.test.cjs"), &slow_test).unwrap();

    let engine = OlemEngine::open(&root).unwrap();
    let sock = base.path().join("overlap.sock");
    let srv = DaemonServer::new(engine.clone(), sock.clone());
    let srv_handle = tokio::spawn(async move { srv.serve().await });
    for _ in 0..50 {
        if DaemonClient::send(&sock, &DaemonRequest::Ping)
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let op_id = "op-overlap-test".to_string();
    let req = ApplyRequest {
        worktree_root: Some(root.clone()),
        op_id: Some(op_id.clone()),
        edits: vec![FileEdit::ReplaceBlocks {
            rev: None,
            path: "src/value.cjs".into(),
            blocks: vec![olem_proto::TextBlock {
                target: "{ return 1; }".into(),
                replacement: "{ return 2; }".into(),
                start_line: None,
                end_line: None,
                replace_all: false,
            }],
        }],
        verify: Some(VerifyScope::Full),
        best_effort: false,
    };

    let sock_old = sock.clone();
    let root_old = root.clone();
    let req_old = req.clone();
    let older_task = tokio::spawn(async move {
        DaemonClient::apply_two_phase(&sock_old, &root_old, req_old)
            .await
            .unwrap()
    });

    wait_for_node_verification(&marker).await;

    // Mutate test to fail fast and launch newer verification for the same op_id.
    fs::write(root.join("tests/value.test.cjs"), failing_test).unwrap();
    let newer_resp = DaemonClient::apply_two_phase(&sock, &root, req)
        .await
        .unwrap();
    assert_eq!(newer_resp.edit_status, EditStatus::Committed);
    assert_eq!(newer_resp.verify_status, VerifyStatus::Failed);
    let newer_snap = newer_resp
        .verify_report
        .as_ref()
        .expect("newer report")
        .input_snapshot_id
        .clone();

    let query_op = |sock_p: std::path::PathBuf, oid: String| async move {
        match DaemonClient::send(&sock_p, &DaemonRequest::GetOperation { op_id: oid })
            .await
            .unwrap()
        {
            DaemonResponse::Operation {
                found: true,
                in_progress,
                response: Some(resp),
                ..
            } => (in_progress, resp),
            other => panic!("unexpected GetOperation: {other:?}"),
        }
    };

    let (prog_after_new, resp_after_new) = query_op(sock.clone(), op_id.clone()).await;
    assert!(!prog_after_new);
    assert_eq!(resp_after_new.verify_status, VerifyStatus::Failed);
    assert_eq!(
        resp_after_new
            .verify_report
            .as_ref()
            .map(|r| r.input_snapshot_id.as_str()),
        Some(newer_snap.as_str())
    );

    // Release the slower older verification (which passes on the stale snapshot).
    fs::write(&release, "go\n").unwrap();
    let older_resp = older_task.await.unwrap();
    assert_eq!(older_resp.edit_status, EditStatus::Committed);
    assert_eq!(older_resp.verify_status, VerifyStatus::Passed);
    assert_ne!(
        older_resp
            .verify_report
            .as_ref()
            .map(|r| r.input_snapshot_id.as_str()),
        Some(newer_snap.as_str())
    );

    // Shared operation state MUST retain the newer Failed outcome and snapshot.
    let (prog_after_both, resp_after_both) = query_op(sock.clone(), op_id.clone()).await;
    assert!(!prog_after_both);
    assert_eq!(
        resp_after_both.verify_status,
        VerifyStatus::Failed,
        "stale older attempt must not overwrite newer Failed state"
    );
    assert_eq!(
        resp_after_both
            .verify_report
            .as_ref()
            .map(|r| r.input_snapshot_id.as_str()),
        Some(newer_snap.as_str())
    );

    let _ = DaemonClient::send(&sock, &DaemonRequest::Shutdown).await;
    let _ = srv_handle.await.unwrap();
    engine.shutdown().await;
}

#[tokio::test]
async fn stopped_daemon_orphaned_verification_transitions_to_interrupted_on_status_query() {
    let _env_write_guard = timeout_env_rwlock().write().await;
    let _restore = EnvRestoreGuard::capture(&["OLEM_DAEMON_CLIENT_TIMEOUT_SECS"]);

    let base = short_tempdir("olem-orphan-e2e-");
    let root = base.path().join("repo");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    let release = base.path().join("release-flag");
    let _release_guard = TouchOnDrop(release.clone());

    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&root)
            .status()
            .unwrap()
            .success()
    );
    fs::write(
        root.join("package.json"),
        "{\"name\":\"orphan-fixture\",\"type\":\"commonjs\",\"version\":\"1.0.0\"}\n",
    )
    .unwrap();
    fs::write(
        root.join("src/value.cjs"),
        "exports.value = function value() { return 1; };\n",
    )
    .unwrap();
    let release_json = serde_json::to_string(&release.to_string_lossy().to_string()).unwrap();
    let slow_test = format!(
        "const test = require('node:test');\n\
const assert = require('node:assert/strict');\n\
const fs = require('node:fs');\n\
const {{ value }} = require('../src/value.cjs');\n\
test('value after release', async () => {{\n\
    const flag = {release_json};\n\
    const until = Date.now() + 15000;\n\
    while (!fs.existsSync(flag) && Date.now() < until) {{\n\
        await new Promise(resolve => setTimeout(resolve, 25));\n\
    }}\n\
    assert.ok(fs.existsSync(flag));\n\
    assert.equal(value(), 2);\n\
}});\n"
    );
    fs::write(root.join("tests/value.test.cjs"), slow_test).unwrap();

    // Keep the commit phase on the normal timeout. Windows runners can need
    // more than one second for the first filesystem transaction. The short
    // timeout is applied only to the verification request below.
    unsafe {
        std::env::set_var("OLEM_DAEMON_CLIENT_TIMEOUT_SECS", "20");
    }

    let engine_a = OlemEngine::open(&root).unwrap();
    let sock_a = base.path().join("orphan-a.sock");
    let srv_a = DaemonServer::new(engine_a.clone(), sock_a.clone());
    let handle_a = tokio::spawn(async move { srv_a.serve().await });
    for _ in 0..50 {
        if DaemonClient::send(&sock_a, &DaemonRequest::Ping)
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let op_id = "op-orphan-test".to_string();
    let req = ApplyRequest {
        worktree_root: Some(root.clone()),
        op_id: Some(op_id.clone()),
        edits: vec![FileEdit::ReplaceBlocks {
            rev: None,
            path: "src/value.cjs".into(),
            blocks: vec![olem_proto::TextBlock {
                target: "{ return 1; }".into(),
                replacement: "{ return 2; }".into(),
                start_line: None,
                end_line: None,
                replace_all: false,
            }],
        }],
        verify: Some(VerifyScope::Full),
        best_effort: false,
    };

    let DaemonResponse::ApplyCommitted {
        op_id: committed_op_id,
        response: first,
        post_apply_hashes,
    } = DaemonClient::send(&sock_a, &DaemonRequest::ApplyCommit(req.clone()))
        .await
        .unwrap()
    else {
        panic!("expected ApplyCommitted response");
    };
    assert_eq!(committed_op_id, op_id);
    assert_eq!(first.edit_status, EditStatus::Committed);

    unsafe {
        std::env::set_var("OLEM_DAEMON_CLIENT_TIMEOUT_SECS", "1");
    }
    let verify_req = olem_proto::VerifyRequest {
        worktree_root: Some(root.clone()),
        scope: VerifyScope::Full,
        changed_files: first.files.iter().map(|f| f.path.clone()).collect(),
        expected_post_apply_hashes: post_apply_hashes,
        op_id: Some(op_id.clone()),
        client_env: olem_proto::capture_client_toolchain_env(),
        ..Default::default()
    };
    let verify_error = DaemonClient::send(&sock_a, &DaemonRequest::Verify(verify_req))
        .await
        .expect_err("verification should still be running when the client times out");
    assert!(
        verify_error.to_string().contains("daemon request timed out"),
        "unexpected verification error: {verify_error:#}"
    );

    match DaemonClient::send(
        &sock_a,
        &DaemonRequest::GetOperation {
            op_id: op_id.clone(),
        },
    )
    .await
    .unwrap()
    {
        DaemonResponse::Operation {
            found: true,
            in_progress: true,
            ..
        } => {}
        other => panic!("expected in_progress=true before daemon stop, got {other:?}"),
    }

    // Stop daemon A (and its store actor) while verification is still blocked.
    let _ = DaemonClient::send(&sock_a, &DaemonRequest::Shutdown).await;
    let _ = handle_a.await.unwrap();
    engine_a.shutdown().await;

    unsafe {
        std::env::set_var("OLEM_DAEMON_CLIENT_TIMEOUT_SECS", "20");
    }

    // Start daemon B and query status BEFORE sending any new olem_apply request.
    let engine_b = OlemEngine::open(&root).unwrap();
    let sock_b = base.path().join("orphan-b.sock");
    let srv_b = DaemonServer::new(engine_b.clone(), sock_b.clone());
    let handle_b = tokio::spawn(async move { srv_b.serve().await });
    for _ in 0..50 {
        if DaemonClient::send(&sock_b, &DaemonRequest::Ping)
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    match DaemonClient::send(
        &sock_b,
        &DaemonRequest::GetOperation {
            op_id: op_id.clone(),
        },
    )
    .await
    .unwrap()
    {
        DaemonResponse::Operation {
            found: true,
            in_progress,
            response: Some(resp),
            ..
        } => {
            assert!(
                !in_progress,
                "orphaned verification from stopped daemon must not stay in_progress=true"
            );
            assert_eq!(resp.edit_status, EditStatus::Committed);
            assert_eq!(resp.verify_status, VerifyStatus::InfraError);
            assert!(resp.verify_report.is_none());
            assert!(
                resp.error
                    .as_deref()
                    .is_some_and(|e| e.contains("interrupted")),
                "expected interrupted error message, got {:?}",
                resp.error
            );
        }
        other => panic!("unexpected GetOperation after restart: {other:?}"),
    }

    // Release slow test and verify explicit retry reuses committed edit and settles to Passed.
    fs::write(&release, "go\n").unwrap();
    let recovered = DaemonClient::apply_two_phase(&sock_b, &root, req)
        .await
        .unwrap();
    assert_eq!(recovered.edit_status, EditStatus::Committed);
    assert_eq!(recovered.op_id.as_deref(), Some(op_id.as_str()));
    assert_eq!(recovered.verify_status, VerifyStatus::Passed);

    let _ = DaemonClient::send(&sock_b, &DaemonRequest::Shutdown).await;
    let _ = handle_b.await.unwrap();
    engine_b.shutdown().await;
}

#[tokio::test]
async fn sqlite_kv_write_fault_rolls_back_both_keys_and_reports_receipt_error_on_committed_edit() {
    let _env_read_guard = timeout_env_rwlock().read().await;

    for (label, prefix) in [("fp_fault", "op_fp:"), ("op_fault", "op:")] {
        let dir = tempdir().unwrap();
        let root = dir.path().join(label);
        fs::create_dir_all(root.join("src")).unwrap();
        assert!(
            Command::new("git")
                .args(["init", "-q"])
                .current_dir(&root)
                .status()
                .unwrap()
                .success()
        );
        fs::write(root.join("src/lib.rs"), "pub fn value() -> u8 { 1 }\n").unwrap();

        let eng = OlemEngine::open(&root).unwrap();
        let db_path = eng.store.db_path().to_path_buf();
        let status = Command::new(PY_BIN)
            .args([
                "-c",
                "import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); \
                 c.execute(f\"CREATE TRIGGER fail_kv BEFORE INSERT ON kv_store \
                 WHEN NEW.key LIKE '{sys.argv[2]}%' \
                 BEGIN SELECT RAISE(FAIL, 'injected KV write failure'); END\"); \
                 c.commit(); c.close()",
            ])
            .arg(&db_path)
            .arg(prefix)
            .status()
            .unwrap();
        assert!(status.success(), "failed to install sqlite fault trigger");

        let req = ApplyRequest {
            worktree_root: Some(root.clone()),
            op_id: None,
            edits: vec![FileEdit::ReplaceBlocks {
                rev: None,
                path: "src/lib.rs".into(),
                blocks: vec![olem_proto::TextBlock {
                    target: "{ 1 }".into(),
                    replacement: "{ 2 }".into(),
                    start_line: None,
                    end_line: None,
                    replace_all: false,
                }],
            }],
            verify: None,
            best_effort: false,
        };
        let resp = eng.apply(req).await.unwrap();
        assert_eq!(resp.edit_status, EditStatus::Committed, "{label}");
        assert!(resp.op_id.is_some(), "{label}");
        assert!(
            resp.error.as_deref().is_some_and(
                |e| e.contains("recovery receipt") && e.contains("injected KV write failure")
            ),
            "{label}: expected explicit receipt persistence error, got {:?}",
            resp.error
        );
        assert_eq!(
            fs::read_to_string(root.join("src/lib.rs")).unwrap(),
            "pub fn value() -> u8 { 2 }\n"
        );
        eng.shutdown().await;

        let out = Command::new(PY_BIN)
            .args([
                "-c",
                "import json, sqlite3, sys; c = sqlite3.connect(sys.argv[1]); \
                 rows = [r[0] for r in c.execute(\"SELECT key FROM kv_store WHERE key LIKE 'op:%' OR key LIKE 'op_fp:%' ORDER BY key\")]; \
                 c.close(); print(json.dumps(rows))",
            ])
            .arg(&db_path)
            .output()
            .unwrap();
        assert!(out.status.success());
        let keys: Vec<String> = serde_json::from_slice(&out.stdout).unwrap();
        assert!(
            keys.is_empty(),
            "{label}: expected atomic rollback leaving zero op*/op_fp* keys, got {keys:?}"
        );
    }
}

#[tokio::test]
async fn sqlite_receipt_and_fingerprint_read_failures_reject_retries_and_report_status_error() {
    let _env_read_guard = timeout_env_rwlock().read().await;
    let dir = tempdir().unwrap();
    let root = dir.path();
    let path = root.join("values.txt");
    fs::write(&path, "value = 1\n").unwrap();
    let req = ApplyRequest {
        edits: vec![FileEdit::ReplaceBlocks {
            rev: None,
            path: "values.txt".into(),
            blocks: vec![olem_proto::TextBlock {
                target: "value = 1".into(),
                replacement: "value = 1\nadded = 2".into(),
                start_line: None,
                end_line: None,
                replace_all: false,
            }],
        }],
        ..Default::default()
    };

    let first_engine = OlemEngine::open(root).unwrap();
    let (op_id, response, _, _) = first_engine.apply_commit_only(req.clone()).await.unwrap();
    assert_eq!(response.edit_status, EditStatus::Committed);
    let receipt_key = format!("op:{op_id}");
    let fingerprint = blake3::hash(&serde_json::to_vec(&req.edits).unwrap());
    let fp_key = format!(
        "op_fp:{}:{}",
        first_engine.repo.worktree_id,
        fingerprint.to_hex()
    );
    let receipt = first_engine
        .store
        .kv_get(&receipt_key)
        .await
        .unwrap()
        .unwrap();
    let db_path = first_engine.store.db_path().to_path_buf();
    first_engine.shutdown().await;

    let injected = Command::new(PY_BIN)
        .args([
            "-c",
            "import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); \
             cur = c.execute('UPDATE kv_store SET value = CAST(value AS BLOB) WHERE key IN (?, ?)', sys.argv[2:]); \
             assert cur.rowcount == 2; c.commit(); c.close()",
        ])
        .arg(&db_path)
        .arg(&receipt_key)
        .arg(&fp_key)
        .status()
        .unwrap();
    assert!(injected.success());

    let engine = OlemEngine::open(root).unwrap();
    let sock = root.join("receipt-read.sock");
    let server = DaemonServer::new(engine.clone(), sock.clone());
    let server_task = tokio::spawn(async move { server.serve().await });
    for _ in 0..50 {
        if DaemonClient::send(&sock, &DaemonRequest::Ping)
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let status = DaemonClient::send(
        &sock,
        &DaemonRequest::GetOperation {
            op_id: op_id.clone(),
        },
    )
    .await
    .unwrap();
    let receipt_error = "failed to read SQLite operation receipt";
    assert!(
        matches!(status, DaemonResponse::Error { ref message }
            if message.contains(receipt_error) && message.contains(&op_id)),
        "{status:?}"
    );

    let explicit_req = ApplyRequest {
        op_id: Some(op_id.clone()),
        ..req.clone()
    };
    for (retry, stage, key) in [
        (explicit_req, receipt_error, &op_id),
        (
            req.clone(),
            "failed to read SQLite edit fingerprint index",
            &fp_key,
        ),
    ] {
        let reply = DaemonClient::send(&sock, &DaemonRequest::ApplyCommit(retry))
            .await
            .unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "value = 1\nadded = 2\n");
        assert!(
            matches!(reply, DaemonResponse::Error { ref message }
                if message.contains(stage) && message.contains(key)),
            "{reply:?}"
        );
    }

    engine.store.kv_put(receipt_key, receipt).await.unwrap();
    engine.store.kv_put(fp_key, &op_id).await.unwrap();
    let replay = DaemonClient::send(&sock, &DaemonRequest::ApplyCommit(req))
        .await
        .unwrap();
    assert!(
        matches!(replay, DaemonResponse::ApplyCommitted { op_id: ref id, ref response, .. }
            if id == &op_id && response.edit_status == EditStatus::Committed),
        "{replay:?}"
    );
    assert_eq!(fs::read_to_string(&path).unwrap(), "value = 1\nadded = 2\n");

    DaemonClient::send(&sock, &DaemonRequest::Shutdown)
        .await
        .unwrap();
    server_task.await.unwrap().unwrap();
    engine.shutdown().await;
}

#[tokio::test]
async fn concurrent_same_op_id_requests_waiting_on_tx_lock_apply_edit_once() {
    let _env_read_guard = timeout_env_rwlock().read().await;

    let base = short_tempdir("olem-concurrent-op-");
    let root = base.path().join("repo");
    fs::create_dir_all(root.join("src")).unwrap();
    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&root)
            .status()
            .unwrap()
            .success()
    );
    let initial = "exports.value = function value() {\n    let count = 1;\n    return count;\n};\n";
    fs::write(root.join("src/value.cjs"), initial).unwrap();

    let engine = OlemEngine::open(&root).unwrap();
    let sock = base.path().join("concurrent-op.sock");
    let srv = DaemonServer::new(engine.clone(), sock.clone());
    let srv_handle = tokio::spawn(async move { srv.serve().await });
    for _ in 0..50 {
        if DaemonClient::send(&sock, &DaemonRequest::Ping)
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let tx_lock_path = engine.repo.tx_lock_path();
    let held_lock = olem_proto::TxLock::acquire(&tx_lock_path, std::time::Duration::from_secs(5))
        .expect("acquire external tx.lock");

    let op_id = "op-concurrent-same-edit".to_string();
    let req = ApplyRequest {
        worktree_root: Some(root.clone()),
        op_id: Some(op_id.clone()),
        edits: vec![FileEdit::ReplaceBlocks {
            rev: None,
            path: "src/value.cjs".into(),
            blocks: vec![olem_proto::TextBlock {
                target: "    let count = 1;".into(),
                replacement: "    let count = 1;\n    count += 1;".into(),
                start_line: None,
                end_line: None,
                replace_all: false,
            }],
        }],
        verify: None,
        best_effort: false,
    };

    let t1 = {
        let (s, r, q) = (sock.clone(), root.clone(), req.clone());
        tokio::spawn(async move { DaemonClient::apply_two_phase(&s, &r, q).await.unwrap() })
    };
    let t2 = {
        let (s, r, q) = (sock.clone(), root.clone(), req.clone());
        tokio::spawn(async move { DaemonClient::apply_two_phase(&s, &r, q).await.unwrap() })
    };

    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    assert!(
        !t1.is_finished() && !t2.is_finished(),
        "both requests should wait on tx.lock"
    );
    assert_eq!(
        fs::read_to_string(root.join("src/value.cjs")).unwrap(),
        initial
    );

    drop(held_lock);
    let r1 = t1.await.unwrap();
    let r2 = t2.await.unwrap();
    assert_eq!(r1.edit_status, EditStatus::Committed);
    assert_eq!(r2.edit_status, EditStatus::Committed);
    assert_eq!(r1.op_id.as_deref(), Some(op_id.as_str()));
    assert_eq!(r2.op_id.as_deref(), Some(op_id.as_str()));

    let final_src = fs::read_to_string(root.join("src/value.cjs")).unwrap();
    assert_eq!(
        final_src.matches("count += 1;").count(),
        1,
        "overlapping same op_id must apply edit exactly once, got:\n{final_src}"
    );

    let _ = DaemonClient::send(&sock, &DaemonRequest::Shutdown).await;
    let _ = srv_handle.await.unwrap();
    engine.shutdown().await;
}

#[tokio::test]
async fn retry_with_same_op_id_after_transient_receipt_failure_backfills_without_duplicate_edit() {
    let _env_read_guard = timeout_env_rwlock().read().await;

    let dir = tempdir().unwrap();
    let root = dir.path().join("retry-backfill");
    fs::create_dir_all(root.join("src")).unwrap();
    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&root)
            .status()
            .unwrap()
            .success()
    );
    fs::write(
        root.join("src/value.cjs"),
        "exports.value = function value() {\n    let count = 1;\n    return count;\n};\n",
    )
    .unwrap();

    let eng = OlemEngine::open(&root).unwrap();
    let db_path = eng.store.db_path().to_path_buf();
    let status = Command::new(PY_BIN)
        .args([
            "-c",
            "import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); \
             c.execute(\"CREATE TRIGGER fail_receipt BEFORE INSERT ON kv_store \
             WHEN NEW.key GLOB 'op_fp:*' \
             BEGIN SELECT RAISE(FAIL, 'injected receipt write failure'); END\"); \
             c.commit(); c.close()",
        ])
        .arg(&db_path)
        .status()
        .unwrap();
    assert!(status.success());

    let op_id = "op-retry-backfill".to_string();
    let req = ApplyRequest {
        worktree_root: Some(root.clone()),
        op_id: Some(op_id.clone()),
        edits: vec![FileEdit::ReplaceBlocks {
            rev: None,
            path: "src/value.cjs".into(),
            blocks: vec![olem_proto::TextBlock {
                target: "    let count = 1;".into(),
                replacement: "    let count = 1;\n    count += 1;".into(),
                start_line: None,
                end_line: None,
                replace_all: false,
            }],
        }],
        verify: None,
        best_effort: false,
    };

    let first = eng.apply(req.clone()).await.unwrap();
    assert_eq!(first.edit_status, EditStatus::Committed);
    assert!(
        first
            .error
            .as_deref()
            .is_some_and(|e| e.contains("injected receipt write failure")),
        "expected receipt persistence error on first apply, got {:?}",
        first.error
    );
    assert_eq!(
        fs::read_to_string(root.join("src/value.cjs"))
            .unwrap()
            .matches("count += 1;")
            .count(),
        1
    );
    assert_eq!(
        eng.store.kv_get(format!("op:{op_id}")).await.unwrap(),
        None,
        "failed batch must leave zero durable op record before retry"
    );

    // Clear transient SQLite fault and retry same op_id on the same engine instance.
    let drop_st = Command::new(PY_BIN)
        .args([
            "-c",
            "import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); \
             c.execute('DROP TRIGGER fail_receipt'); c.commit(); c.close()",
        ])
        .arg(&db_path)
        .status()
        .unwrap();
    assert!(drop_st.success());

    let second = eng.apply(req).await.unwrap();
    assert_eq!(second.edit_status, EditStatus::Committed);
    assert_eq!(second.op_id.as_deref(), Some(op_id.as_str()));
    assert_eq!(
        second.error, None,
        "retry after transient fault cleared should backfill cleanly without error"
    );
    let after_second = fs::read_to_string(root.join("src/value.cjs")).unwrap();
    assert_eq!(
        after_second.matches("count += 1;").count(),
        1,
        "retry must not modify file a second time, got:\n{after_second}"
    );
    assert!(
        eng.store
            .kv_get(format!("op:{op_id}"))
            .await
            .unwrap()
            .is_some(),
        "durable op receipt should be backfilled on retry"
    );

    eng.shutdown().await;
}

#[tokio::test]
async fn daemon_status_respects_live_direct_verification_and_refreshes_on_completion() {
    let _env_read_guard = timeout_env_rwlock().read().await;

    let base = short_tempdir("olem-mixed-mode-");
    let root = base.path().join("repo");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    let release = base.path().join("release-flag");
    let _release_guard = TouchOnDrop(release.clone());

    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&root)
            .status()
            .unwrap()
            .success()
    );
    fs::write(
        root.join("package.json"),
        "{\"name\":\"mixed-mode-fixture\",\"type\":\"commonjs\",\"version\":\"1.0.0\"}\n",
    )
    .unwrap();
    fs::write(
        root.join("src/value.cjs"),
        "exports.value = function value() { return 1; };\n",
    )
    .unwrap();
    let marker = olem_proto::next_unique_id("olem-mixed-marker");
    let release_json = serde_json::to_string(&release.to_string_lossy().to_string()).unwrap();
    let slow_test = format!(
        "const test = require('node:test');\n\
const assert = require('node:assert/strict');\n\
const fs = require('node:fs');\n\
const {{ value }} = require('../src/value.cjs');\n\
test('value after release', async () => {{\n\
    fs.writeFileSync(__dirname + '/{marker}', 'started');\n\
    const flag = {release_json};\n\
    const until = Date.now() + 15000;\n\
    while (!fs.existsSync(flag) && Date.now() < until) {{\n\
        await new Promise(resolve => setTimeout(resolve, 25));\n\
    }}\n\
    assert.ok(fs.existsSync(flag));\n\
    assert.equal(value(), 2);\n\
}});\n"
    );
    fs::write(root.join("tests/value.test.cjs"), slow_test).unwrap();

    // Start daemon engine and a separate live direct engine sharing the same SQLite DB.
    let daemon_engine = OlemEngine::open(&root).unwrap();
    let sock = base.path().join("mixed.sock");
    let srv = DaemonServer::new(daemon_engine.clone(), sock.clone());
    let srv_handle = tokio::spawn(async move { srv.serve().await });
    for _ in 0..50 {
        if DaemonClient::send(&sock, &DaemonRequest::Ping)
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let direct_engine = OlemEngine::open(&root).unwrap();
    let op_id = "op-mixed-live".to_string();
    let req = ApplyRequest {
        worktree_root: Some(root.clone()),
        op_id: Some(op_id.clone()),
        edits: vec![FileEdit::ReplaceBlocks {
            rev: None,
            path: "src/value.cjs".into(),
            blocks: vec![olem_proto::TextBlock {
                target: "{ return 1; }".into(),
                replacement: "{ return 2; }".into(),
                start_line: None,
                end_line: None,
                replace_all: false,
            }],
        }],
        verify: Some(VerifyScope::Full),
        best_effort: false,
    };

    let direct_for_task = direct_engine.clone();
    let direct_task = tokio::spawn(async move { direct_for_task.apply(req).await.unwrap() });

    wait_for_node_verification(&marker).await;

    // While direct verification is alive, daemon status MUST show in_progress=true (NOT InfraError).
    match DaemonClient::send(
        &sock,
        &DaemonRequest::GetOperation {
            op_id: op_id.clone(),
        },
    )
    .await
    .unwrap()
    {
        DaemonResponse::Operation {
            found: true,
            in_progress,
            response: Some(resp),
            ..
        } => {
            assert!(in_progress, "live direct verify must stay in_progress=true");
            assert_eq!(resp.verify_status, VerifyStatus::NotRequested);
        }
        other => panic!("unexpected mid GetOperation: {other:?}"),
    }

    // Release slow test; once direct finishes and writes SQLite, daemon must refresh its cache.
    fs::write(&release, "go\n").unwrap();
    let direct_resp = direct_task.await.unwrap();
    assert_eq!(direct_resp.verify_status, VerifyStatus::Passed);
    let expected_snap = direct_resp
        .verify_report
        .as_ref()
        .expect("direct verify report")
        .input_snapshot_id
        .clone();

    match DaemonClient::send(
        &sock,
        &DaemonRequest::GetOperation {
            op_id: op_id.clone(),
        },
    )
    .await
    .unwrap()
    {
        DaemonResponse::Operation {
            found: true,
            in_progress,
            response: Some(resp),
            ..
        } => {
            assert!(!in_progress);
            assert_eq!(resp.verify_status, VerifyStatus::Passed);
            assert_eq!(
                resp.verify_report
                    .as_ref()
                    .map(|r| r.input_snapshot_id.as_str()),
                Some(expected_snap.as_str())
            );
        }
        other => panic!("unexpected final GetOperation: {other:?}"),
    }

    // Also verify external live OS PID branch is not treated as orphaned by daemon.
    let mut sleeper = Command::new("sleep").arg("10").spawn().unwrap();
    let ext_pid = sleeper.id();
    let ext_op = "op-external-live-pid";
    let ext_rec = serde_json::json!({
        "op_id": ext_op,
        "worktree_root": fs::canonicalize(&root).unwrap(),
        "edits_fingerprint": "fp-ext",
        "post_apply_hashes": {},
        "in_progress": true,
        "verify_attempt": 1,
        "state_seq": 2,
        "active_verify_instance": "op-other-process",
        "active_verify_pid": ext_pid,
        "verified_by_instance": "",
        "verified_env_fingerprint": "",
        "response": {
            "op_id": ext_op,
            "edit_status": "committed",
            "verify_status": "not_requested",
            "files": []
        },
        "updated_at_secs": 1700000000u64
    });
    daemon_engine
        .store
        .kv_put(format!("op:{ext_op}"), ext_rec.to_string())
        .await
        .unwrap();
    let ext_live = daemon_engine.get_operation(ext_op).await.unwrap().unwrap();
    assert!(ext_live.0, "live external PID must remain in_progress=true");
    assert_eq!(ext_live.1.verify_status, VerifyStatus::NotRequested);

    let _ = sleeper.kill();
    let _ = sleeper.wait();
    let ext_dead = daemon_engine.get_operation(ext_op).await.unwrap().unwrap();
    assert!(
        !ext_dead.0,
        "dead external PID must transition to in_progress=false"
    );
    assert_eq!(ext_dead.1.verify_status, VerifyStatus::InfraError);

    direct_engine.shutdown().await;
    let _ = DaemonClient::send(&sock, &DaemonRequest::Shutdown).await;
    let _ = srv_handle.await.unwrap();
    daemon_engine.shutdown().await;
}

#[tokio::test]
async fn terminal_verify_sqlite_write_failure_preserves_outcome_and_surfaces_persistence_warning() {
    let _env_read_guard = timeout_env_rwlock().read().await;

    let base = short_tempdir("olem-term-write-fail-");
    let root = base.path().join("repo");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&root)
            .status()
            .unwrap()
            .success()
    );
    fs::write(
        root.join("package.json"),
        "{\"name\":\"term-fail-fixture\",\"type\":\"commonjs\",\"version\":\"1.0.0\"}\n",
    )
    .unwrap();
    fs::write(
        root.join("src/value.cjs"),
        "exports.value = function value() { return 1; };\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/value.test.cjs"),
        "const test = require('node:test');\n\
const assert = require('node:assert/strict');\n\
const { value } = require('../src/value.cjs');\n\
test('value equals two', () => assert.equal(value(), 2));\n",
    )
    .unwrap();

    let engine_a = OlemEngine::open(&root).unwrap();
    let db_path = engine_a.store.db_path().to_path_buf();
    let sock_a = base.path().join("term-a.sock");
    let srv_a = DaemonServer::new(engine_a.clone(), sock_a.clone());
    let handle_a = tokio::spawn(async move { srv_a.serve().await });
    for _ in 0..50 {
        if DaemonClient::send(&sock_a, &DaemonRequest::Ping)
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let status = Command::new(PY_BIN)
        .args([
            "-c",
            "import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); \
             c.execute(\"\"\"CREATE TRIGGER fail_terminal BEFORE INSERT ON kv_store \
             WHEN CASE WHEN NEW.key GLOB 'op:*' THEN json_extract(NEW.value,'$.response.verify_status')='passed' ELSE 0 END \
             BEGIN SELECT RAISE(FAIL,'injected terminal status write failure'); END\"\"\"); \
             c.commit(); c.close()",
        ])
        .arg(&db_path)
        .status()
        .unwrap();
    assert!(status.success());

    let op_id = "op-term-write-fail".to_string();
    let req = ApplyRequest {
        worktree_root: Some(root.clone()),
        op_id: Some(op_id.clone()),
        edits: vec![FileEdit::ReplaceBlocks {
            rev: None,
            path: "src/value.cjs".into(),
            blocks: vec![olem_proto::TextBlock {
                target: "{ return 1; }".into(),
                replacement: "{ return 2; }".into(),
                start_line: None,
                end_line: None,
                replace_all: false,
            }],
        }],
        verify: Some(VerifyScope::Full),
        best_effort: false,
    };

    let resp = DaemonClient::apply_two_phase(&sock_a, &root, req)
        .await
        .unwrap();
    assert_eq!(resp.edit_status, EditStatus::Committed);
    assert_eq!(resp.verify_status, VerifyStatus::Passed);
    assert!(resp.verify_report.is_some());
    assert!(
        resp.error.as_deref().is_some_and(|e| {
            e.contains("injected terminal status write failure")
                && e.contains("will not survive daemon restart")
        }),
        "expected terminal status persistence warning, got {:?}",
        resp.error
    );

    // Same daemon keeps Passed outcome in memory.
    match DaemonClient::send(
        &sock_a,
        &DaemonRequest::GetOperation {
            op_id: op_id.clone(),
        },
    )
    .await
    .unwrap()
    {
        DaemonResponse::Operation {
            found: true,
            in_progress: false,
            response: Some(same_resp),
            ..
        } => {
            assert_eq!(same_resp.verify_status, VerifyStatus::Passed);
            assert!(same_resp.error.is_some());
        }
        other => panic!("unexpected same-daemon GetOperation: {other:?}"),
    }

    // Restart daemon after dropping trigger; unpersisted run settles to interrupted InfraError.
    let _ = DaemonClient::send(&sock_a, &DaemonRequest::Shutdown).await;
    let _ = handle_a.await.unwrap();
    engine_a.shutdown().await;

    let drop_st = Command::new(PY_BIN)
        .args([
            "-c",
            "import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); \
             c.execute('DROP TRIGGER fail_terminal'); c.commit(); c.close()",
        ])
        .arg(&db_path)
        .status()
        .unwrap();
    assert!(drop_st.success());

    let engine_b = OlemEngine::open(&root).unwrap();
    let (after_prog, after_resp) = engine_b.get_operation(&op_id).await.unwrap().unwrap();
    assert!(!after_prog);
    assert_eq!(after_resp.verify_status, VerifyStatus::InfraError);
    engine_b.shutdown().await;
}

#[tokio::test]
async fn cross_process_retry_after_sqlite_receipt_fault_recovers_via_tx_receipt_without_duplicate_edit()
 {
    let _env_read_guard = timeout_env_rwlock().read().await;

    let dir = tempdir().unwrap();
    let root = dir.path().join("cross-proc-receipt");
    fs::create_dir_all(root.join("src")).unwrap();
    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&root)
            .status()
            .unwrap()
            .success()
    );
    fs::write(
        root.join("src/value.cjs"),
        "exports.value = function value() {\n    let count = 1;\n    return count;\n};\n",
    )
    .unwrap();

    // Two independent engine instances simulating daemon (`engine_a`) and `mcp --direct` (`engine_b`).
    let engine_a = OlemEngine::open(&root).unwrap();
    let engine_b = OlemEngine::open(&root).unwrap();
    let db_path = engine_a.store.db_path().to_path_buf();
    let tx_dir = engine_a.repo.tx_dir();

    let status = Command::new(PY_BIN)
        .args([
            "-c",
            "import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); \
             c.execute(\"CREATE TRIGGER fail_receipt BEFORE INSERT ON kv_store \
             WHEN NEW.key GLOB 'op_fp:*' \
             BEGIN SELECT RAISE(FAIL, 'injected receipt write failure'); END\"); \
             c.commit(); c.close()",
        ])
        .arg(&db_path)
        .status()
        .unwrap();
    assert!(status.success());

    let op_id = "op-cross-proc-receipt".to_string();
    let req = ApplyRequest {
        worktree_root: Some(root.clone()),
        op_id: Some(op_id.clone()),
        edits: vec![FileEdit::ReplaceBlocks {
            rev: None,
            path: "src/value.cjs".into(),
            blocks: vec![olem_proto::TextBlock {
                target: "    let count = 1;".into(),
                replacement: "    let count = 1;\n    count += 1;".into(),
                start_line: None,
                end_line: None,
                replace_all: false,
            }],
        }],
        verify: None,
        best_effort: false,
    };

    let first = engine_a.apply(req.clone()).await.unwrap();
    assert_eq!(first.edit_status, EditStatus::Committed);
    assert!(
        first
            .error
            .as_deref()
            .is_some_and(|e| e.contains("injected receipt write failure")),
        "expected receipt persistence warning, got {:?}",
        first.error
    );
    assert_eq!(
        fs::read_to_string(root.join("src/value.cjs"))
            .unwrap()
            .matches("count += 1;")
            .count(),
        1
    );
    assert_eq!(
        engine_a.store.kv_get(format!("op:{op_id}")).await.unwrap(),
        None,
        "SQLite must have rolled back the partial batch"
    );
    let receipt_count_before = fs::read_dir(&tx_dir)
        .unwrap()
        .flatten()
        .filter(|e| {
            let p = e.path();
            p.extension().and_then(|x| x.to_str()) == Some("journal")
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("committed-"))
        })
        .count();
    assert_eq!(
        receipt_count_before, 1,
        "committed journal receipt must be retained in tx_dir until SQLite confirms saving"
    );

    // Clear SQLite write fault and retry through the separate engine (`engine_b`, empty memory cache).
    let drop_st = Command::new(PY_BIN)
        .args([
            "-c",
            "import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); \
             c.execute('DROP TRIGGER fail_receipt'); c.commit(); c.close()",
        ])
        .arg(&db_path)
        .status()
        .unwrap();
    assert!(drop_st.success());

    let second = engine_b.apply(req).await.unwrap();
    assert_eq!(second.edit_status, EditStatus::Committed);
    assert_eq!(second.op_id.as_deref(), Some(op_id.as_str()));
    assert_eq!(second.error, None);
    let final_src = fs::read_to_string(root.join("src/value.cjs")).unwrap();
    assert_eq!(
        final_src.matches("count += 1;").count(),
        1,
        "cross-process retry must not re-apply edit, got:\n{final_src}"
    );
    assert!(
        engine_b
            .store
            .kv_get(format!("op:{op_id}"))
            .await
            .unwrap()
            .is_some(),
        "cross-process retry must backfill durable receipt in SQLite"
    );
    let receipt_count_after = fs::read_dir(&tx_dir)
        .unwrap()
        .flatten()
        .filter(|e| p_is_tx_journal(&e.path()))
        .count();
    assert_eq!(
        receipt_count_after, 0,
        "committed journal file should be cleaned up once SQLite confirms saving"
    );

    engine_a.shutdown().await;
    engine_b.shutdown().await;
}

#[tokio::test]
async fn cross_process_concurrent_verifications_under_sqlite_write_lock_preserve_latest_attempt() {
    let _env_read_guard = timeout_env_rwlock().read().await;

    let base = short_tempdir("olem-cross-verify-");
    let root = base.path().join("repo");
    fs::create_dir_all(root.join("src")).unwrap();
    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&root)
            .status()
            .unwrap()
            .success()
    );
    fs::write(
        root.join("src/value.cjs"),
        "exports.value = function value() { return 1; };\n",
    )
    .unwrap();

    let eng_a = OlemEngine::open(&root).unwrap();
    let eng_b = OlemEngine::open(&root).unwrap();
    let db_path = eng_b.store.db_path().to_path_buf();

    let op_id = "op-cross-verify".to_string();
    let req = ApplyRequest {
        worktree_root: Some(root.clone()),
        op_id: Some(op_id.clone()),
        edits: vec![FileEdit::ReplaceBlocks {
            rev: None,
            path: "src/value.cjs".into(),
            blocks: vec![olem_proto::TextBlock {
                target: "{ return 1; }".into(),
                replacement: "{ return 2; }".into(),
                start_line: None,
                end_line: None,
                replace_all: false,
            }],
        }],
        verify: None,
        best_effort: false,
    };
    let initial = eng_b.apply(req).await.unwrap();
    assert_eq!(initial.edit_status, EditStatus::Committed);

    let locked_flag = base.path().join("db-locked");
    let unlock_flag = base.path().join("db-unlock");
    let _unlock_guard = TouchOnDrop(unlock_flag.clone());
    let mut locker = Command::new(PY_BIN)
        .args([
            "-c",
            concat!(
                "import pathlib, sqlite3, sys, time\n",
                "c = sqlite3.connect(sys.argv[1])\n",
                "c.execute('BEGIN IMMEDIATE')\n",
                "pathlib.Path(sys.argv[2]).write_text('1')\n",
                "end = time.monotonic() + 10\n",
                "while not pathlib.Path(sys.argv[3]).exists() and time.monotonic() < end:\n",
                "    time.sleep(0.01)\n",
                "c.commit()\n",
                "c.close()\n",
            ),
        ])
        .arg(&db_path)
        .arg(&locked_flag)
        .arg(&unlock_flag)
        .spawn()
        .unwrap();

    for _ in 0..200 {
        if locked_flag.exists() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(
        locked_flag.exists(),
        "python sqlite locker did not acquire BEGIN IMMEDIATE"
    );

    let t_earlier = {
        let e = eng_a.clone();
        let oid = op_id.clone();
        tokio::spawn(async move { e.mark_op_verify_started(&oid).await })
    };
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let t_later = {
        let e = eng_b.clone();
        let oid = op_id.clone();
        tokio::spawn(async move { e.mark_op_verify_started(&oid).await })
    };
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(
        !t_earlier.is_finished() && !t_later.is_finished(),
        "both concurrent mark_op_verify_started calls must wait for SQLite BEGIN IMMEDIATE writer lock"
    );

    fs::write(&unlock_flag, "go\n").unwrap();
    let _ = locker.wait();

    let attempt_earlier = t_earlier.await.unwrap().expect("earlier attempt token");
    let attempt_later = t_later.await.unwrap().expect("later attempt token");
    assert_ne!(
        attempt_earlier, attempt_later,
        "concurrent cross-engine verifications must never receive the same attempt number"
    );
    assert!(
        attempt_later > attempt_earlier,
        "later caller must hold the winning higher attempt ({attempt_later} vs {attempt_earlier})"
    );

    let make_report = |scope: VerifyScope, passed: bool| olem_proto::VerifyResponse {
        passed,
        commands_succeeded: passed,
        exit_code: if passed { 0 } else { 1 },
        scope,
        verified_scope: if passed {
            match scope {
                VerifyScope::Full => olem_proto::VerifiedCoverage::FullSuite,
                VerifyScope::Affected => olem_proto::VerifiedCoverage::AffectedTargets,
            }
        } else {
            olem_proto::VerifiedCoverage::Uncovered
        },
        toolchain: "node".into(),
        executed_targets: vec!["node --test".into()],
        executed_test_count: Some(1),
        zero_tests_executed: false,
        selection_rationale: String::new(),
        uncovered_scope: vec![],
        shell_checks: vec![],
        raw_bytes: 0,
        folded_bytes: 0,
        output: String::new(),
        spill_id: None,
        input_snapshot_id: "snap-cross-test".into(),
        plan_id: format!("plan-{scope:?}"),
        sandbox_backend: "test".into(),
        tainted_by_concurrent_edit: false,
        workspace_cloned: true,
        write_fenced: false,
        network_isolated: false,
        snapshot_isolated: true,
        queue_wait_ms: 0,
        duration_ms: 1,
        diagnostic_snapshot: None,
        mutation_report: None,
        persistence_warning: None,
        phase_timings: None,
    };

    // Later (`full`) finishes first with Failed, earlier (`affected`) finishes last with Passed.
    assert_eq!(
        eng_b
            .record_op_verify_attempt(
                &op_id,
                Some(attempt_later),
                VerifyStatus::Failed,
                Some(make_report(VerifyScope::Full, false)),
                None,
            )
            .await,
        None
    );
    assert_eq!(
        eng_a
            .record_op_verify_attempt(
                &op_id,
                Some(attempt_earlier),
                VerifyStatus::Passed,
                Some(make_report(VerifyScope::Affected, true)),
                None,
            )
            .await,
        None
    );

    for (label, eng) in [("eng_a", &eng_a), ("eng_b", &eng_b)] {
        let (in_prog, resp) = eng.get_operation(&op_id).await.unwrap().expect("op exists");
        assert!(!in_prog, "{label}");
        assert_eq!(
            resp.verify_status,
            VerifyStatus::Failed,
            "{label}: stale earlier attempt must not overwrite newer Failed result"
        );
        assert_eq!(
            resp.verify_report.as_ref().map(|r| r.scope),
            Some(VerifyScope::Full),
            "{label}: expected full scope to remain authoritative"
        );
    }

    eng_a.shutdown().await;
    eng_b.shutdown().await;
}

#[tokio::test]
async fn reusing_explicit_op_id_with_different_edits_or_worktree_returns_aborted_conflict() {
    let _env_read_guard = timeout_env_rwlock().read().await;

    let dir = tempdir().unwrap();
    let main_wt = dir.path().join("main");
    let linked_wt = dir.path().join("linked");
    fs::create_dir_all(main_wt.join("src")).unwrap();
    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&main_wt)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["config", "core.autocrlf", "false"])
            .current_dir(&main_wt)
            .status()
            .unwrap()
            .success()
    );
    fs::write(
        main_wt.join("src/value.cjs"),
        "exports.value = function value() { return 1; };\n",
    )
    .unwrap();
    assert!(
        Command::new("git")
            .args(["add", "src/value.cjs"])
            .current_dir(&main_wt)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args([
                "-c",
                "user.name=Olem Test",
                "-c",
                "user.email=olem@example.invalid",
                "commit",
                "-qm",
                "seed",
            ])
            .current_dir(&main_wt)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["worktree", "add", "-q", "-b", "linked-op-bind"])
            .arg(&linked_wt)
            .current_dir(&main_wt)
            .status()
            .unwrap()
            .success()
    );

    let make_req = |wt: &std::path::Path, op_id: &str, old: &str, new: &str| ApplyRequest {
        worktree_root: Some(wt.to_path_buf()),
        op_id: Some(op_id.to_string()),
        edits: vec![FileEdit::ReplaceBlocks {
            rev: None,
            path: "src/value.cjs".into(),
            blocks: vec![olem_proto::TextBlock {
                target: old.into(),
                replacement: new.into(),
                start_line: None,
                end_line: None,
                replace_all: false,
            }],
        }],
        verify: None,
        best_effort: false,
    };

    let eng = OlemEngine::open(&main_wt).unwrap();
    let first = eng
        .apply(make_req(
            &main_wt,
            "op-bound-1",
            "{ return 1; }",
            "{ return 2; }",
        ))
        .await
        .unwrap();
    assert_eq!(first.edit_status, EditStatus::Committed);

    // Same op_id with DIFFERENT edits must abort with explicit conflict without touching disk.
    let mismatch_edits = eng
        .apply(make_req(
            &main_wt,
            "op-bound-1",
            "{ return 2; }",
            "{ return 7; }",
        ))
        .await
        .unwrap();
    assert_eq!(mismatch_edits.edit_status, EditStatus::AbortedConflict);
    assert!(
        mismatch_edits
            .error
            .as_deref()
            .is_some_and(|e| e.contains("different edits payload")),
        "expected edits mismatch error, got {:?}",
        mismatch_edits.error
    );
    assert_eq!(
        fs::read_to_string(main_wt.join("src/value.cjs")).unwrap(),
        "exports.value = function value() { return 2; };\n"
    );

    // Same edits with a DISTINCT op_id succeeds.
    let control = eng
        .apply(make_req(
            &main_wt,
            "op-bound-2",
            "{ return 2; }",
            "{ return 7; }",
        ))
        .await
        .unwrap();
    assert_eq!(control.edit_status, EditStatus::Committed);
    assert_eq!(
        fs::read_to_string(main_wt.join("src/value.cjs")).unwrap(),
        "exports.value = function value() { return 7; };\n"
    );

    // Reusing op-bound-1 from a DIFFERENT (linked) worktree must also return AbortedConflict.
    let mismatch_wt = eng
        .apply(make_req(
            &linked_wt,
            "op-bound-1",
            "{ return 1; }",
            "{ return 2; }",
        ))
        .await
        .unwrap();
    assert_eq!(mismatch_wt.edit_status, EditStatus::AbortedConflict);
    assert!(
        mismatch_wt
            .error
            .as_deref()
            .is_some_and(|e| e.contains("worktree")),
        "expected worktree mismatch error, got {:?}",
        mismatch_wt.error
    );
    assert_eq!(
        fs::read_to_string(linked_wt.join("src/value.cjs")).unwrap(),
        "exports.value = function value() { return 1; };\n"
    );

    eng.shutdown().await;
}

fn p_is_tx_journal(p: &std::path::Path) -> bool {
    matches!(
        p.extension().and_then(|x| x.to_str()),
        Some("journal") | Some("receipt")
    )
}

#[tokio::test]
async fn stale_sqlite_fp_index_plus_failed_new_receipt_write_recovers_on_cross_process_implicit_retry()
 {
    let _env_read_guard = timeout_env_rwlock().read().await;

    let base = short_tempdir("olem-stale-fp-");
    let root = base.path().join("repo");
    fs::create_dir_all(root.join("src")).unwrap();
    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&root)
            .status()
            .unwrap()
            .success()
    );
    let src_path = root.join("src/value.cjs");
    fs::write(
        &src_path,
        "exports.value = function value() {\n    let count = 1;\n    return count;\n};\n",
    )
    .unwrap();

    let eng_a = OlemEngine::open(&root).unwrap();
    let eng_b = OlemEngine::open(&root).unwrap();
    let db_path = eng_a.store.db_path().to_path_buf();
    let tx_dir = olem_proto::discover_repo(&root).tx_dir();

    let make_implicit_req = || ApplyRequest {
        worktree_root: Some(root.clone()),
        op_id: None,
        edits: vec![FileEdit::ReplaceBlocks {
            rev: None,
            path: "src/value.cjs".into(),
            blocks: vec![olem_proto::TextBlock {
                target: "    let count = 1;".into(),
                replacement: "    let count = 1;\n    count += 1;".into(),
                start_line: None,
                end_line: None,
                replace_all: false,
            }],
        }],
        verify: None,
        best_effort: false,
    };

    // 1. First edit commits cleanly and populates SQLite `op_fp:* -> op_1`.
    let first = eng_a.apply(make_implicit_req()).await.unwrap();
    assert_eq!(first.edit_status, EditStatus::Committed);
    let op_1 = first.op_id.clone().expect("op_1 assigned");
    assert_eq!(
        fs::read_to_string(&src_path)
            .unwrap()
            .matches("count += 1;")
            .count(),
        1
    );

    // 2. External user edit changes file hash so `op_1` becomes stale.
    let mut modified = fs::read_to_string(&src_path).unwrap();
    modified.push_str("// another saved change\n");
    fs::write(&src_path, modified).unwrap();

    // 3. Inject SQLite failure on `op_fp:*` before second edit (leaving SQLite pointing to `op_1`,
    //    while `committed-*.journal` holds `op_2`).
    let add_trig = Command::new(PY_BIN)
        .args([
            "-c",
            concat!(
                "import sqlite3, sys\n",
                "c = sqlite3.connect(sys.argv[1])\n",
                "c.execute(\"CREATE TRIGGER fail_second_fp BEFORE INSERT ON kv_store WHEN NEW.key GLOB 'op_fp:*' BEGIN SELECT RAISE(FAIL, 'injected second receipt write failure'); END\")\n",
                "c.commit(); c.close()\n",
            ),
        ])
        .arg(&db_path)
        .status()
        .unwrap();
    assert!(add_trig.success());

    let second = eng_a.apply(make_implicit_req()).await.unwrap();
    assert_eq!(second.edit_status, EditStatus::Committed);
    let op_2 = second.op_id.clone().expect("op_2 assigned");
    assert_ne!(op_1, op_2);
    assert!(
        second
            .error
            .as_deref()
            .is_some_and(|e| e.contains("injected second receipt write failure")),
        "expected receipt write warning, got {:?}",
        second.error
    );
    assert_eq!(
        fs::read_to_string(&src_path)
            .unwrap()
            .matches("count += 1;")
            .count(),
        2
    );

    // Drop trigger; separate engine (empty memory cache) replays WITHOUT `op_id`.
    let drop_trig = Command::new(PY_BIN)
        .args([
            "-c",
            "import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); c.execute('DROP TRIGGER fail_second_fp'); c.commit(); c.close()",
        ])
        .arg(&db_path)
        .status()
        .unwrap();
    assert!(drop_trig.success());

    let replay = eng_b.apply(make_implicit_req()).await.unwrap();
    assert_eq!(replay.edit_status, EditStatus::Committed);
    assert_eq!(
        replay.op_id.as_deref(),
        Some(op_2.as_str()),
        "implicit cross-process retry must skip stale op_1 index and recover op_2 from committed journal"
    );
    assert_eq!(
        fs::read_to_string(&src_path)
            .unwrap()
            .matches("count += 1;")
            .count(),
        2,
        "file must NOT be modified a third time on implicit retry"
    );
    assert!(
        eng_b
            .store
            .kv_get(format!("op:{op_2}"))
            .await
            .unwrap()
            .is_some(),
        "op_2 must be backfilled into SQLite"
    );
    let leftover = fs::read_dir(&tx_dir)
        .unwrap()
        .flatten()
        .filter(|e| p_is_tx_journal(&e.path()))
        .count();
    assert_eq!(
        leftover, 0,
        "committed journal must be cleaned after backfill"
    );

    eng_a.shutdown().await;
    eng_b.shutdown().await;
}

#[tokio::test]
async fn verify_start_sqlite_write_fault_returns_caller_outcome_without_overwriting_newer_attempt()
{
    let _env_read_guard = timeout_env_rwlock().read().await;

    let base = short_tempdir("olem-vstart-fault-");
    let root = base.path().join("repo");
    fs::create_dir_all(root.join("src")).unwrap();
    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&root)
            .status()
            .unwrap()
            .success()
    );
    fs::write(
        root.join("src/value.cjs"),
        "exports.value = function value() { return 1; };\n",
    )
    .unwrap();

    let eng_a = OlemEngine::open(&root).unwrap();
    let eng_b = OlemEngine::open(&root).unwrap();
    let db_path = eng_a.store.db_path().to_path_buf();
    let op_id = "op-verify-start-fault".to_string();

    let commit_req = ApplyRequest {
        worktree_root: Some(root.clone()),
        op_id: Some(op_id.clone()),
        edits: vec![FileEdit::ReplaceBlocks {
            rev: None,
            path: "src/value.cjs".into(),
            blocks: vec![olem_proto::TextBlock {
                target: "{ return 1; }".into(),
                replacement: "{ return 2; }".into(),
                start_line: None,
                end_line: None,
                replace_all: false,
            }],
        }],
        verify: None,
        best_effort: false,
    };
    assert_eq!(
        eng_b.apply(commit_req).await.unwrap().edit_status,
        EditStatus::Committed
    );

    // Block `in_progress = 1` writes so earlier verification fails to allocate an attempt in SQLite.
    let add_trig = Command::new(PY_BIN)
        .args([
            "-c",
            concat!(
                "import sqlite3, sys\n",
                "c = sqlite3.connect(sys.argv[1])\n",
                "c.execute(\"CREATE TRIGGER fail_vstart BEFORE INSERT ON kv_store WHEN CASE WHEN NEW.key = 'op:op-verify-start-fault' THEN json_extract(NEW.value, '$.in_progress') = 1 ELSE 0 END BEGIN SELECT RAISE(FAIL, 'injected verify-start write fault'); END\")\n",
                "c.commit(); c.close()\n",
            ),
        ])
        .arg(&db_path)
        .status()
        .unwrap();
    assert!(add_trig.success());

    let earlier_start = eng_a.begin_op_verify(&op_id).await;
    match &earlier_start {
        olem_host::VerifyStartOutcome::Unpersisted(msg) => {
            assert!(
                msg.contains("injected verify-start write fault"),
                "unexpected warning: {msg}"
            );
        }
        other => panic!("expected Unpersisted on SQLite start fault, got {other:?}"),
    }
    assert_eq!(
        eng_a.mark_op_verify_started(&op_id).await,
        None,
        "mark_op_verify_started must NOT fabricate a local attempt number on SQLite failure"
    );

    // Drop trigger; later verification allocates attempt 1 and finishes FIRST with Failed (Full).
    let drop_trig = Command::new(PY_BIN)
        .args([
            "-c",
            "import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); c.execute('DROP TRIGGER fail_vstart'); c.commit(); c.close()",
        ])
        .arg(&db_path)
        .status()
        .unwrap();
    assert!(drop_trig.success());

    let later_attempt = match eng_b.begin_op_verify(&op_id).await {
        olem_host::VerifyStartOutcome::Allocated(n) => n,
        other => panic!("expected Allocated attempt, got {other:?}"),
    };
    assert_eq!(later_attempt, 1);

    let make_report = |scope: VerifyScope, passed: bool| olem_proto::VerifyResponse {
        passed,
        commands_succeeded: passed,
        exit_code: if passed { 0 } else { 1 },
        scope,
        verified_scope: if passed {
            match scope {
                VerifyScope::Full => olem_proto::VerifiedCoverage::FullSuite,
                VerifyScope::Affected => olem_proto::VerifiedCoverage::AffectedTargets,
            }
        } else {
            olem_proto::VerifiedCoverage::Uncovered
        },
        toolchain: "node".into(),
        executed_targets: vec!["node --test".into()],
        executed_test_count: Some(1),
        zero_tests_executed: false,
        selection_rationale: String::new(),
        uncovered_scope: vec![],
        shell_checks: vec![],
        raw_bytes: 0,
        folded_bytes: 0,
        output: String::new(),
        spill_id: None,
        input_snapshot_id: "snap-vstart-fault".into(),
        plan_id: format!("plan-{scope:?}"),
        sandbox_backend: "test".into(),
        tainted_by_concurrent_edit: false,
        workspace_cloned: true,
        write_fenced: false,
        network_isolated: false,
        snapshot_isolated: true,
        queue_wait_ms: 0,
        duration_ms: 1,
        diagnostic_snapshot: None,
        mutation_report: None,
        persistence_warning: None,
        phase_timings: None,
    };

    assert_eq!(
        eng_b
            .record_op_verify_attempt(
                &op_id,
                Some(later_attempt),
                VerifyStatus::Failed,
                Some(make_report(VerifyScope::Full, false)),
                None,
            )
            .await,
        None
    );

    // Earlier verification finishes LAST with Passed (Affected) and no allocated token (`None` / `Some(0)`).
    assert_eq!(
        eng_a
            .record_op_verify_attempt(
                &op_id,
                None,
                VerifyStatus::Passed,
                Some(make_report(VerifyScope::Affected, true)),
                None,
            )
            .await,
        None
    );
    assert_eq!(
        eng_a
            .record_op_verify_attempt(
                &op_id,
                Some(0),
                VerifyStatus::Passed,
                Some(make_report(VerifyScope::Affected, true)),
                None,
            )
            .await,
        None
    );

    // Both live engines AND a fresh restarted engine must preserve the second (Failed / Full) outcome.
    let eng_restarted = OlemEngine::open(&root).unwrap();
    for (label, eng) in [
        ("eng_a", &eng_a),
        ("eng_b", &eng_b),
        ("restarted", &eng_restarted),
    ] {
        let (in_prog, resp) = eng.get_operation(&op_id).await.unwrap().expect("op exists");
        assert!(!in_prog, "{label}");
        assert_eq!(resp.verify_status, VerifyStatus::Failed, "{label}");
        assert_eq!(
            resp.verify_report.as_ref().map(|r| r.scope),
            Some(VerifyScope::Full),
            "{label}"
        );
    }

    eng_a.shutdown().await;
    eng_b.shutdown().await;
    eng_restarted.shutdown().await;
}

#[tokio::test]
async fn three_boundary_commit_interruption_recovery_matrix() {
    let _env_read_guard = timeout_env_rwlock().read().await;

    let setup_repo = |prefix: &str| {
        let base = short_tempdir(prefix);
        let root = base.path().join("repo");
        fs::create_dir_all(root.join("src")).unwrap();
        assert!(
            Command::new("git")
                .args(["init", "-q"])
                .current_dir(&root)
                .status()
                .unwrap()
                .success()
        );
        fs::write(
            root.join("src/value.cjs"),
            "exports.value = function value() {\n    let count = 1;\n    return count;\n};\n",
        )
        .unwrap();
        (base, root)
    };
    let make_req = |root: &std::path::Path, op_id: Option<&str>| ApplyRequest {
        worktree_root: Some(root.to_path_buf()),
        op_id: op_id.map(str::to_string),
        edits: vec![FileEdit::ReplaceBlocks {
            rev: None,
            path: "src/value.cjs".into(),
            blocks: vec![olem_proto::TextBlock {
                target: "    let count = 1;".into(),
                replacement: "    let count = 1;\n    count += 1;".into(),
                start_line: None,
                end_line: None,
                replace_all: false,
            }],
        }],
        verify: None,
        best_effort: false,
    };

    // Boundary 1: interrupted right after file rename, BEFORE journal is marked committed.
    {
        let (_base, root) = setup_repo("olem-b1-");
        let tx_dir = olem_proto::discover_repo(&root).tx_dir();
        let eng1 = OlemEngine::open(&root).unwrap();
        let err = eng1
            .apply_commit_with_fault_boundary(
                make_req(&root, Some("op-b1")),
                olem_host::CommitFaultBoundary::AfterFileWriteBeforeJournalCommit,
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("before journal commit"));
        eng1.shutdown().await;

        // Restart recovers uncommitted `prepared-*.journal` -> file rolled back to initial state (`0` increments).
        let eng2 = OlemEngine::open(&root).unwrap();
        eng2.recover_journals_locked().await.unwrap();
        assert_eq!(
            fs::read_to_string(root.join("src/value.cjs"))
                .unwrap()
                .matches("count += 1;")
                .count(),
            0,
            "Boundary 1 must roll back uncommitted edit"
        );
        assert!(eng2.get_operation("op-b1").await.unwrap().is_none());
        let retry = eng2.apply(make_req(&root, Some("op-b1"))).await.unwrap();
        assert_eq!(retry.edit_status, EditStatus::Committed);
        assert_eq!(
            fs::read_to_string(root.join("src/value.cjs"))
                .unwrap()
                .matches("count += 1;")
                .count(),
            1
        );
        assert_eq!(
            fs::read_dir(&tx_dir)
                .unwrap()
                .flatten()
                .filter(|e| p_is_tx_journal(&e.path()))
                .count(),
            0
        );
        eng2.shutdown().await;
    }

    // Boundary 2: interrupted right after journal commit confirmation (`committed-*.journal` + dir sync), BEFORE SQLite.
    {
        let (_base, root) = setup_repo("olem-b2-");
        let tx_dir = olem_proto::discover_repo(&root).tx_dir();
        let eng1 = OlemEngine::open(&root).unwrap();
        let err = eng1
            .apply_commit_with_fault_boundary(
                make_req(&root, Some("op-b2")),
                olem_host::CommitFaultBoundary::AfterJournalCommitBeforeSqlite,
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("before SQLite write"));
        assert!(
            eng1.store
                .kv_get("op:op-b2".to_string())
                .await
                .unwrap()
                .is_none(),
            "SQLite must not have op-b2 yet at Boundary 2"
        );
        // Even before daemon recovery runs, offline `get_operation` can read `committed-*.journal`.
        let (in_prog_pre, resp_pre) = eng1
            .get_operation("op-b2")
            .await
            .unwrap()
            .expect("visible via committed journal");
        assert!(!in_prog_pre);
        assert_eq!(resp_pre.edit_status, EditStatus::Committed);
        eng1.shutdown().await;

        // Restart backfills SQLite from `committed-*.journal`, cleans `tx_dir`, and retries do NOT re-edit.
        let eng2 = OlemEngine::open(&root).unwrap();
        eng2.recover_journals_locked().await.unwrap();
        assert!(
            eng2.store
                .kv_get("op:op-b2".to_string())
                .await
                .unwrap()
                .is_some()
        );
        assert_eq!(
            fs::read_dir(&tx_dir)
                .unwrap()
                .flatten()
                .filter(|e| p_is_tx_journal(&e.path()))
                .count(),
            0
        );
        let implicit_retry = eng2.apply(make_req(&root, None)).await.unwrap();
        assert_eq!(implicit_retry.edit_status, EditStatus::Committed);
        assert_eq!(implicit_retry.op_id.as_deref(), Some("op-b2"));
        let explicit_retry = eng2.apply(make_req(&root, Some("op-b2"))).await.unwrap();
        assert_eq!(explicit_retry.edit_status, EditStatus::Committed);
        assert_eq!(
            fs::read_to_string(root.join("src/value.cjs"))
                .unwrap()
                .matches("count += 1;")
                .count(),
            1,
            "Boundary 2 recovered edit must never execute twice"
        );
        eng2.shutdown().await;
    }

    // Boundary 3: interrupted right after SQLite write committed, BEFORE `committed-*.journal` unlink.
    {
        let (_base, root) = setup_repo("olem-b3-");
        let tx_dir = olem_proto::discover_repo(&root).tx_dir();
        let eng1 = OlemEngine::open(&root).unwrap();
        let err = eng1
            .apply_commit_with_fault_boundary(
                make_req(&root, Some("op-b3")),
                olem_host::CommitFaultBoundary::AfterSqliteBeforeJournalUnlink,
            )
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("before unlinking committed journal")
        );
        assert!(
            eng1.store
                .kv_get("op:op-b3".to_string())
                .await
                .unwrap()
                .is_some()
        );
        assert_eq!(
            fs::read_dir(&tx_dir)
                .unwrap()
                .flatten()
                .filter(|e| p_is_tx_journal(&e.path()))
                .count(),
            1
        );
        eng1.shutdown().await;

        let eng2 = OlemEngine::open(&root).unwrap();
        eng2.recover_journals_locked().await.unwrap();
        assert_eq!(
            fs::read_dir(&tx_dir)
                .unwrap()
                .flatten()
                .filter(|e| p_is_tx_journal(&e.path()))
                .count(),
            0
        );
        let implicit_retry = eng2.apply(make_req(&root, None)).await.unwrap();
        assert_eq!(implicit_retry.edit_status, EditStatus::Committed);
        assert_eq!(implicit_retry.op_id.as_deref(), Some("op-b3"));
        let explicit_retry = eng2.apply(make_req(&root, Some("op-b3"))).await.unwrap();
        assert_eq!(explicit_retry.edit_status, EditStatus::Committed);
        assert_eq!(
            fs::read_to_string(root.join("src/value.cjs"))
                .unwrap()
                .matches("count += 1;")
                .count(),
            1,
            "Boundary 3 recovered edit must never execute twice"
        );
        eng2.shutdown().await;
    }
}

#[tokio::test]
async fn commit_returns_op_id_quickly_under_sqlite_write_lock_and_backfills_after_unlock() {
    let _env_write_guard = timeout_env_rwlock().write().await;
    let prev_timeout = std::env::var("OLEM_DAEMON_CLIENT_TIMEOUT_SECS").ok();
    struct RestoreClientTimeout(Option<String>);
    impl Drop for RestoreClientTimeout {
        fn drop(&mut self) {
            unsafe {
                match &self.0 {
                    Some(v) => std::env::set_var("OLEM_DAEMON_CLIENT_TIMEOUT_SECS", v),
                    None => std::env::remove_var("OLEM_DAEMON_CLIENT_TIMEOUT_SECS"),
                }
            }
        }
    }
    let _restore_env = RestoreClientTimeout(prev_timeout);
    unsafe {
        std::env::set_var("OLEM_DAEMON_CLIENT_TIMEOUT_SECS", "1");
    }

    let base = short_tempdir("olem-lock-commit-");
    let root = base.path().join("repo");
    fs::create_dir_all(root.join("src")).unwrap();
    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&root)
            .status()
            .unwrap()
            .success()
    );
    let src_path = root.join("src/value.cjs");
    fs::write(
        &src_path,
        "exports.value = function value() {\n    let count = 1;\n    return count;\n};\n",
    )
    .unwrap();

    let sock = base.path().join("daemon.sock");
    let repo_id = olem_proto::discover_repo(&root);
    let tx_dir = repo_id.tx_dir();
    let engine = OlemEngine::open(&root).unwrap();
    let db_path = engine.store.db_path().to_path_buf();
    let server = DaemonServer::new(engine, sock.clone());
    let server_handle = tokio::spawn(async move { server.serve().await });

    for _ in 0..50 {
        if DaemonClient::send(&sock, &DaemonRequest::Ping)
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Hold SQLite WAL writer lock externally while client timeout is 1s.
    let locked_flag = base.path().join("locked");
    let unlock_flag = base.path().join("unlock");
    let _unlock_guard = TouchOnDrop(unlock_flag.clone());
    let mut locker = Command::new(PY_BIN)
        .args([
            "-c",
            concat!(
                "import pathlib, sqlite3, sys, time\n",
                "c = sqlite3.connect(sys.argv[1])\n",
                "c.execute('BEGIN IMMEDIATE')\n",
                "pathlib.Path(sys.argv[2]).write_text('1')\n",
                "end = time.monotonic() + 10\n",
                "while not pathlib.Path(sys.argv[3]).exists() and time.monotonic() < end:\n",
                "    time.sleep(0.01)\n",
                "c.commit()\n",
                "c.close()\n",
            ),
        ])
        .arg(&db_path)
        .arg(&locked_flag)
        .arg(&unlock_flag)
        .spawn()
        .unwrap();
    for _ in 0..100 {
        if locked_flag.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(locked_flag.exists(), "external SQLite locker did not start");

    let req = ApplyRequest {
        worktree_root: Some(root.clone()),
        op_id: None,
        edits: vec![FileEdit::ReplaceBlocks {
            rev: None,
            path: "src/value.cjs".into(),
            blocks: vec![olem_proto::TextBlock {
                target: "    let count = 1;".into(),
                replacement: "    let count = 1;\n    count += 1;".into(),
                start_line: None,
                end_line: None,
                replace_all: false,
            }],
        }],
        verify: None,
        best_effort: false,
    };

    let t0 = std::time::Instant::now();
    let first = DaemonClient::apply_two_phase(&sock, &root, req.clone())
        .await
        .expect("committed edit must return receipt immediately without timing out on SQLite lock");
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_millis(600),
        "expected fast receipt return (<600ms vs 1s client timeout), took {elapsed:?}"
    );
    assert_eq!(first.edit_status, EditStatus::Committed);
    assert_eq!(first.error, None);
    let op_id = first.op_id.clone().expect("op_id must be returned");
    assert_eq!(
        fs::read_to_string(&src_path)
            .unwrap()
            .matches("count += 1;")
            .count(),
        1
    );
    assert!(
        olem_edit::read_committed_journal(&tx_dir, &op_id)
            .expect("committed journal must be readable while SQLite is locked")
            .is_some(),
        "committed journal must remain on disk while SQLite is locked"
    );

    // Retry while STILL locked also returns quickly without duplicating the edit.
    let retry_locked = DaemonClient::apply_two_phase(&sock, &root, req.clone())
        .await
        .expect("retry while locked must also return fast");
    assert_eq!(retry_locked.op_id.as_deref(), Some(op_id.as_str()));
    assert_eq!(
        fs::read_to_string(&src_path)
            .unwrap()
            .matches("count += 1;")
            .count(),
        1
    );

    // Release SQLite lock and verify replay backfills SQLite and cleans committed journal.
    fs::write(&unlock_flag, "go\n").unwrap();
    assert!(locker.wait().unwrap().success());

    let replay = DaemonClient::apply_two_phase(&sock, &root, req)
        .await
        .unwrap();
    assert_eq!(replay.edit_status, EditStatus::Committed);
    assert_eq!(replay.op_id.as_deref(), Some(op_id.as_str()));
    assert_eq!(
        fs::read_to_string(&src_path)
            .unwrap()
            .matches("count += 1;")
            .count(),
        1
    );
    assert!(
        olem_edit::read_committed_journal(&tx_dir, &op_id)
            .expect("committed journal lookup must succeed after SQLite backfill")
            .is_none(),
        "committed journal must be cleaned up after SQLite backfill"
    );

    DaemonClient::shutdown_if_running(&sock).await;
    let _ = server_handle.await;
}

#[tokio::test]
async fn concurrent_edit_and_verify_under_sqlite_lock_succeeds_without_snapshot_tmp_race_or_queue_stall()
 {
    struct TouchOnDrop(std::path::PathBuf);
    impl Drop for TouchOnDrop {
        fn drop(&mut self) {
            let _ = std::fs::write(&self.0, "1");
        }
    }

    let _env_write_guard = timeout_env_rwlock().write().await;
    let prev_timeout = std::env::var("OLEM_DAEMON_CLIENT_TIMEOUT_SECS").ok();
    struct RestoreClientTimeout(Option<String>);
    impl Drop for RestoreClientTimeout {
        fn drop(&mut self) {
            unsafe {
                match &self.0 {
                    Some(v) => std::env::set_var("OLEM_DAEMON_CLIENT_TIMEOUT_SECS", v),
                    None => std::env::remove_var("OLEM_DAEMON_CLIENT_TIMEOUT_SECS"),
                }
            }
        }
    }
    let _restore_env = RestoreClientTimeout(prev_timeout);
    unsafe {
        std::env::set_var("OLEM_DAEMON_CLIENT_TIMEOUT_SECS", "1");
    }

    let base = short_tempdir("olem-mixed-sqlite-");
    let root = base.path().join("repo");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&root)
            .status()
            .unwrap()
            .success()
    );
    fs::write(
        root.join("package.json"),
        "{\"name\":\"mixed-sqlite-fixture\",\"type\":\"commonjs\",\"version\":\"1.0.0\"}\n",
    )
    .unwrap();
    let editable =
        "exports.value = function value() {\n    let count = 1;\n    return count;\n};\n";
    let first_path = root.join("src/value.cjs");
    let second_path = root.join("src/second.cjs");
    fs::write(&first_path, editable).unwrap();
    fs::write(&second_path, editable).unwrap();
    fs::write(
        root.join("tests/value.test.cjs"),
        "const test = require('node:test');\nconst assert = require('node:assert/strict');\nconst { value } = require('../src/value.cjs');\ntest('value is 2', () => assert.equal(value(), 2));\n",
    )
    .unwrap();

    let sock = base.path().join("daemon.sock");
    let engine = OlemEngine::open(&root).unwrap();
    let db_path = engine.store.db_path().to_path_buf();
    let server = DaemonServer::new(engine.clone(), sock.clone());
    let server_handle = tokio::spawn(async move { server.serve().await });

    for _ in 0..50 {
        if DaemonClient::send(&sock, &DaemonRequest::Ping)
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let locked_flag = base.path().join("locked");
    let unlock_flag = base.path().join("unlock");
    let _unlock_guard = TouchOnDrop(unlock_flag.clone());
    let mut locker = Command::new(PY_BIN)
        .args([
            "-c",
            concat!(
                "import pathlib, sqlite3, sys, time\n",
                "c = sqlite3.connect(sys.argv[1])\n",
                "c.execute('BEGIN IMMEDIATE')\n",
                "pathlib.Path(sys.argv[2]).write_text('1')\n",
                "end = time.monotonic() + 12\n",
                "while not pathlib.Path(sys.argv[3]).exists() and time.monotonic() < end:\n",
                "    time.sleep(0.01)\n",
                "c.commit()\n",
                "c.close()\n",
            ),
        ])
        .arg(&db_path)
        .arg(&locked_flag)
        .arg(&unlock_flag)
        .spawn()
        .unwrap();
    for _ in 0..100 {
        if locked_flag.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(locked_flag.exists(), "external SQLite locker did not start");

    let verify_req = ApplyRequest {
        worktree_root: Some(root.clone()),
        op_id: None,
        edits: vec![FileEdit::ReplaceBlocks {
            rev: None,
            path: "src/value.cjs".into(),
            blocks: vec![olem_proto::TextBlock {
                target: "    let count = 1;".into(),
                replacement: "    let count = 1;\n    count += 1;".into(),
                start_line: None,
                end_line: None,
                replace_all: false,
            }],
        }],
        verify: Some(VerifyScope::Full),
        best_effort: false,
    };
    let second_req = ApplyRequest {
        worktree_root: Some(root.clone()),
        op_id: None,
        edits: vec![FileEdit::ReplaceBlocks {
            rev: None,
            path: "src/second.cjs".into(),
            blocks: vec![olem_proto::TextBlock {
                target: "    let count = 1;".into(),
                replacement: "    let count = 1;\n    count += 1;".into(),
                start_line: None,
                end_line: None,
                replace_all: false,
            }],
        }],
        verify: None,
        best_effort: false,
    };

    // First edit+verify commits in Phase 1, then Phase 2 times out on client after 1s while
    // `begin_op_verify` waits outside the store actor queue.
    let first_resp = DaemonClient::apply_two_phase(&sock, &root, verify_req)
        .await
        .expect("first apply must return committed receipt even when Phase 2 verify times out");
    assert_eq!(first_resp.edit_status, EditStatus::Committed);
    assert_eq!(first_resp.verify_status, VerifyStatus::InfraError);
    let first_op = first_resp.op_id.clone().expect("first op_id");

    // Second edit arrives while `begin_op_verify` is STILL waiting on SQLite lock:
    // it MUST NOT stall behind `begin_op_verify` and must return Committed in < 600ms!
    let t_second = std::time::Instant::now();
    let second_resp = DaemonClient::apply_two_phase(&sock, &root, second_req.clone())
        .await
        .expect("concurrent edit must not time out behind blocked begin_op_verify");
    assert!(
        t_second.elapsed() < Duration::from_millis(600),
        "second edit stalled behind verify state write: {:?}",
        t_second.elapsed()
    );
    assert_eq!(second_resp.edit_status, EditStatus::Committed);
    let second_op = second_resp.op_id.clone().expect("second op_id");

    // Concurrently churn transient `.olem-tmp-<32hex>` files in `src/` as SQLite unlocks so
    // `create_frozen_snapshot` exercises transient staging exclusion under active contention.
    let stop_churn = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_churn_bg = std::sync::Arc::clone(&stop_churn);
    let src_dir_bg = root.join("src");
    let churn_handle = std::thread::spawn(move || {
        let mut idx = 0u32;
        while !stop_churn_bg.load(std::sync::atomic::Ordering::Relaxed) {
            let name = format!(".olem-tmp-{idx:032x}");
            let p = src_dir_bg.join(name);
            let _ = fs::write(&p, "transient");
            let _ = fs::remove_file(&p);
            idx = idx.wrapping_add(1);
        }
    });

    fs::write(&unlock_flag, "go\n").unwrap();
    assert!(locker.wait().unwrap().success());

    let mut verified_ok = false;
    for _ in 0..200 {
        if let Some((in_progress, op_resp)) = engine.get_operation(&first_op).await.unwrap()
            && !in_progress
        {
            assert_eq!(
                op_resp.verify_status,
                VerifyStatus::Passed,
                "background verify failed after unlock: {:?}",
                op_resp.error
            );
            verified_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    stop_churn.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = churn_handle.join();
    assert!(verified_ok, "background verify did not complete in time");

    let replay = DaemonClient::apply_two_phase(&sock, &root, second_req)
        .await
        .unwrap();
    assert_eq!(replay.op_id.as_deref(), Some(second_op.as_str()));
    assert_eq!(
        fs::read_to_string(&second_path)
            .unwrap()
            .matches("count += 1;")
            .count(),
        1
    );

    DaemonClient::shutdown_if_running(&sock).await;
    let _ = server_handle.await;
}

#[tokio::test]
async fn timed_out_disconnected_edit_request_is_cancelled_before_writing_to_disk() {
    let _env_write_guard = timeout_env_rwlock().write().await;
    let prev_timeout = std::env::var("OLEM_DAEMON_CLIENT_TIMEOUT_SECS").ok();
    struct RestoreClientTimeout(Option<String>);
    impl Drop for RestoreClientTimeout {
        fn drop(&mut self) {
            unsafe {
                match &self.0 {
                    Some(v) => std::env::set_var("OLEM_DAEMON_CLIENT_TIMEOUT_SECS", v),
                    None => std::env::remove_var("OLEM_DAEMON_CLIENT_TIMEOUT_SECS"),
                }
            }
        }
    }
    let _restore_env = RestoreClientTimeout(prev_timeout);
    unsafe {
        std::env::set_var("OLEM_DAEMON_CLIENT_TIMEOUT_SECS", "1");
    }

    let base = short_tempdir("olem-cancel-edit-");
    let root = base.path().join("repo");
    fs::create_dir_all(root.join("src")).unwrap();
    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&root)
            .status()
            .unwrap()
            .success()
    );
    let src_path = root.join("src/value.cjs");
    fs::write(
        &src_path,
        "exports.value = function value() {\n    let count = 1;\n    return count;\n};\n",
    )
    .unwrap();

    let sock = base.path().join("daemon.sock");
    let repo_id = olem_proto::discover_repo(&root);
    let tx_lock_path = repo_id.tx_lock_path();
    let tx_dir = repo_id.tx_dir();
    let engine = OlemEngine::open(&root).unwrap();
    let server = DaemonServer::new(engine, sock.clone());
    let server_handle = tokio::spawn(async move { server.serve().await });

    for _ in 0..50 {
        if DaemonClient::send(&sock, &DaemonRequest::Ping)
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Hold the OS `tx.lock` externally past the 1s client timeout so the edit request is queued
    // before Phase 3/4 disk mutation can start.
    let held_tx_lock = olem_proto::TxLock::acquire(&tx_lock_path, Duration::from_secs(5))
        .expect("acquire external tx.lock");

    let req = ApplyRequest {
        worktree_root: Some(root.clone()),
        op_id: None,
        edits: vec![FileEdit::ReplaceBlocks {
            rev: None,
            path: "src/value.cjs".into(),
            blocks: vec![olem_proto::TextBlock {
                target: "    let count = 1;".into(),
                replacement: "    let count = 1;\n    count += 1;".into(),
                start_line: None,
                end_line: None,
                replace_all: false,
            }],
        }],
        verify: None,
        best_effort: false,
    };

    let timed_out = DaemonClient::apply_two_phase(&sock, &root, req.clone()).await;
    assert!(
        timed_out.is_err(),
        "expected client timeout while tx.lock is held"
    );

    // Release `tx.lock`: the already-disconnected request MUST NOT proceed to write to disk!
    drop(held_tx_lock);
    tokio::time::sleep(Duration::from_millis(200)).await;

    assert_eq!(
        fs::read_to_string(&src_path)
            .unwrap()
            .matches("count += 1;")
            .count(),
        0,
        "disconnected timed-out edit request must not mutate files after lock release"
    );
    assert!(
        olem_edit::list_committed_journals(&tx_dir)
            .expect("committed journal directory must be readable after disconnect")
            .is_empty(),
        "disconnected timed-out edit must not leave committed journals"
    );

    // Subsequent retry after unlock commits cleanly and applies the edit once.
    let retry = DaemonClient::apply_two_phase(&sock, &root, req)
        .await
        .expect("retry after unlock must succeed");
    assert_eq!(retry.edit_status, EditStatus::Committed);
    assert_eq!(
        fs::read_to_string(&src_path)
            .unwrap()
            .matches("count += 1;")
            .count(),
        1
    );

    DaemonClient::shutdown_if_running(&sock).await;
    let _ = server_handle.await;
}

#[tokio::test]
async fn verify_start_allocation_timeout_clears_preseeded_in_progress_and_retains_tracked_tmp_fixture()
 {
    struct TouchOnDrop(std::path::PathBuf);
    impl Drop for TouchOnDrop {
        fn drop(&mut self) {
            let _ = std::fs::write(&self.0, "1");
        }
    }

    let _env_read_guard = timeout_env_rwlock().read().await;

    let base = short_tempdir("olem-unalloc-verify-");
    let root = base.path().join("repo");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&root)
            .status()
            .unwrap()
            .success()
    );
    fs::write(
        root.join("package.json"),
        "{\"name\":\"unalloc-verify-fixture\",\"type\":\"commonjs\",\"version\":\"1.0.0\"}\n",
    )
    .unwrap();
    let src_path = root.join("src/value.cjs");
    fs::write(
        &src_path,
        "exports.value = function value() {\n    let count = 1;\n    return count;\n};\n",
    )
    .unwrap();
    let tracked_tmp_rel = "src/.olem-tmp-00000000000000000000000000000000";
    fs::write(root.join(tracked_tmp_rel), "versioned fixture\n").unwrap();
    fs::write(
        root.join("tests/value.test.cjs"),
        "const test = require('node:test');\nconst assert = require('node:assert/strict');\nconst fs = require('node:fs');\nconst path = require('node:path');\ntest('reads tracked .olem-tmp fixture and updated value', () => {\n    assert.equal(fs.readFileSync(path.join(__dirname, '..', 'src/.olem-tmp-00000000000000000000000000000000'), 'utf8'), 'versioned fixture\\n');\n    assert.equal(require('../src/value.cjs').value(), 2);\n});\n",
    )
    .unwrap();
    assert!(
        Command::new("git")
            .args(["add", "--", "."])
            .current_dir(&root)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args([
                "-c",
                "user.name=Olem",
                "-c",
                "user.email=olem@example.invalid",
                "commit",
                "-qm",
                "commit tracked fixture",
            ])
            .current_dir(&root)
            .status()
            .unwrap()
            .success()
    );

    let sock = base.path().join("daemon.sock");
    let engine = OlemEngine::open(&root).unwrap();
    let db_path = engine.store.db_path().to_path_buf();
    let server = DaemonServer::new(engine.clone(), sock.clone());
    let server_handle = tokio::spawn(async move { server.serve().await });

    for _ in 0..50 {
        if DaemonClient::send(&sock, &DaemonRequest::Ping)
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Hold SQLite `BEGIN IMMEDIATE` for ~5.8s (> 5s `begin_op_verify` timeout) so attempt
    // allocation returns `Unpersisted` while inline verification itself still runs and passes.
    let locked_flag = base.path().join("locked");
    let unlock_flag = base.path().join("unlock");
    let _unlock_guard = TouchOnDrop(unlock_flag.clone());
    let mut locker = Command::new(PY_BIN)
        .args([
            "-c",
            concat!(
                "import pathlib, sqlite3, sys, time\n",
                "c = sqlite3.connect(sys.argv[1])\n",
                "c.execute('BEGIN IMMEDIATE')\n",
                "pathlib.Path(sys.argv[2]).write_text('1')\n",
                "end = time.monotonic() + 5.8\n",
                "while not pathlib.Path(sys.argv[3]).exists() and time.monotonic() < end:\n",
                "    time.sleep(0.02)\n",
                "c.commit()\n",
                "c.close()\n",
            ),
        ])
        .arg(&db_path)
        .arg(&locked_flag)
        .arg(&unlock_flag)
        .spawn()
        .unwrap();
    for _ in 0..100 {
        if locked_flag.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(locked_flag.exists(), "external SQLite locker did not start");

    let req = ApplyRequest {
        worktree_root: Some(root.clone()),
        op_id: None,
        edits: vec![FileEdit::ReplaceBlocks {
            rev: None,
            path: "src/value.cjs".into(),
            blocks: vec![olem_proto::TextBlock {
                target: "    let count = 1;".into(),
                replacement: "    let count = 1;\n    count += 1;".into(),
                start_line: None,
                end_line: None,
                replace_all: false,
            }],
        }],
        verify: Some(VerifyScope::Full),
        best_effort: false,
    };

    let first = DaemonClient::apply_two_phase(&sock, &root, req.clone())
        .await
        .expect("apply_two_phase must succeed with warning even when SQLite lock outlasts begin_op_verify");
    assert_eq!(first.edit_status, EditStatus::Committed);
    assert_eq!(
        first.verify_status,
        VerifyStatus::Passed,
        "tracked .olem-tmp fixture must be present in snapshot: {:?}",
        first.verify_report
    );
    assert!(
        first
            .error
            .as_deref()
            .is_some_and(|e| e.contains("failed to persist verification start state")),
        "expected unpersisted verify warning, got: {:?}",
        first.error
    );
    let op_id = first.op_id.clone().expect("op_id");

    // Wait for locker to finish (~0.5s remaining) and check `GetOperation`:
    // `in_progress` MUST ALREADY BE `false` without requiring a manual re-verify!
    assert!(locker.wait().unwrap().success());
    match DaemonClient::send(
        &sock,
        &DaemonRequest::GetOperation {
            op_id: op_id.clone(),
        },
    )
    .await
    .unwrap()
    {
        DaemonResponse::Operation {
            found: true,
            in_progress,
            response: Some(op_resp),
            ..
        } => {
            assert!(
                !in_progress,
                "finished unpersisted verify must clear pre-seeded in_progress"
            );
            assert_eq!(op_resp.verify_status, VerifyStatus::NotRequested);
        }
        other => panic!("unexpected GetOperation after unlock: {other:?}"),
    }

    // Retry reuses the committed edit once and persists Passed cleanly.
    let retry = DaemonClient::apply_two_phase(&sock, &root, req)
        .await
        .unwrap();
    assert_eq!(retry.op_id.as_deref(), Some(op_id.as_str()));
    assert_eq!(retry.verify_status, VerifyStatus::Passed);
    assert_eq!(retry.error, None);

    // Calling `clear_unallocated_verify_in_progress` after `verify_attempt >= 1` MUST be a no-op!
    engine.clear_unallocated_verify_in_progress(&op_id).await;
    let (in_prog_after, resp_after) = engine.get_operation(&op_id).await.unwrap().unwrap();
    assert!(!in_prog_after);
    assert_eq!(resp_after.verify_status, VerifyStatus::Passed);
    assert_eq!(
        fs::read_to_string(&src_path)
            .unwrap()
            .matches("count += 1;")
            .count(),
        1
    );

    DaemonClient::shutdown_if_running(&sock).await;
    let _ = server_handle.await;
}

#[tokio::test]
async fn line_edit_uses_rev_from_slice_header_and_rejects_stale_rev() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let body: String = (1..=12).map(|i| format!("// line {i}\n")).collect();
    fs::write(root.join("notes.rs"), &body).unwrap();
    let engine = OlemEngine::open_with_db(root, root.join(".olem-data/olem.db")).unwrap();

    let read = engine
        .explore_with_session(
            ExploreRequest {
                worktree_root: Some(root.to_path_buf()),
                read_files: vec!["notes.rs:3-8".into()],
                ..Default::default()
            },
            Some("rev-sess"),
        )
        .await
        .unwrap();
    let rendered = olem_host::mcp::render_explore_mcp_text(&read);
    let rev = rendered
        .split("rev=")
        .nth(1)
        .and_then(|r| r.split(')').next())
        .expect("rev in header")
        .to_string();
    assert_eq!(rev.len(), 6, "{rendered}");

    let edit = |replacement: &str, rev: &str| ApplyRequest {
        worktree_root: Some(root.to_path_buf()),
        op_id: None,
        edits: vec![FileEdit::ReplaceLines {
            path: "notes.rs".into(),
            start_line: 4,
            end_line: 5,
            replacement: replacement.into(),
            rev: Some(rev.into()),
        }],
        verify: None,
        best_effort: false,
    };
    let applied = engine.apply(edit("// replaced\n", &rev)).await.unwrap();
    assert_eq!(applied.edit_status, EditStatus::Committed);
    let after = fs::read_to_string(root.join("notes.rs")).unwrap();
    assert!(
        after.contains("// line 3\n// replaced\n// line 6\n"),
        "{after}"
    );

    let stale = engine.apply(edit("// second\n", &rev)).await.unwrap();
    assert_ne!(stale.edit_status, EditStatus::Committed);
    assert!(
        stale.error.as_deref().unwrap_or("").contains("stale rev"),
        "{:?}",
        stale.error
    );
    assert_eq!(fs::read_to_string(root.join("notes.rs")).unwrap(), after);
    engine.shutdown().await;
}

#[tokio::test]
async fn non_git_upgrade_recovers_legacy_in_tree_tx_under_legacy_lock() {
    let dir = short_tempdir("olem-leg-tx-");
    let ws = dir.path().join("non_git_ws");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("a.txt"), "orig-a\n").unwrap();
    fs::write(ws.join("b.txt"), "orig-b\n").unwrap();

    // Simulate a v0.1.10 multi-file edit crashing mid-write with journal under `.olem-data/olem/tx`.
    let legacy_olem = ws.join(".olem-data/olem");
    let legacy_tx = legacy_olem.join("tx");
    let crash_req = ApplyRequest {
        edits: vec![
            FileEdit::ReplaceBlocks {
                path: "a.txt".into(),
                blocks: vec![olem_proto::TextBlock {
                    target: "orig-a".into(),
                    replacement: "partial-a".into(),
                    start_line: None,
                    end_line: None,
                    replace_all: false,
                }],
                rev: None,
            },
            FileEdit::ReplaceBlocks {
                path: "b.txt".into(),
                blocks: vec![olem_proto::TextBlock {
                    target: "orig-b".into(),
                    replacement: "partial-b".into(),
                    start_line: None,
                    end_line: None,
                    replace_all: false,
                }],
                rev: None,
            },
        ],
        ..Default::default()
    };
    let crash_after_first = |idx: usize, _: &str| -> anyhow::Result<()> {
        anyhow::ensure!(idx != 0, "simulated v0.1.10 mid-write crash");
        Ok(())
    };
    olem_edit::apply_edits_with_tx_and_hook(
        &ws,
        Some(&legacy_tx),
        &crash_req,
        Some(&crash_after_first),
    )
    .unwrap_err();
    assert_eq!(
        fs::read_to_string(ws.join("a.txt")).unwrap(),
        "partial-a\n",
        "first file should be partially written before crash"
    );
    assert_eq!(fs::read_to_string(ws.join("b.txt")).unwrap(), "orig-b\n");

    // Verify new discover_repo externalizes state outside `.olem-data`.
    let repo = olem_proto::discover_repo(&ws);
    assert!(!repo.is_git_repo);
    assert!(!repo.common_dir.starts_with(&repo.worktree_root));

    // While a legacy v0.1.10 process still holds `.olem-data/olem/tx.lock`, open must not clobber it.
    let held_legacy_lock =
        olem_proto::TxLock::acquire(legacy_olem.join("tx.lock"), Duration::from_secs(2)).unwrap();
    let eng_locked = OlemEngine::open(&ws).unwrap();
    assert_eq!(
        fs::read_to_string(ws.join("a.txt")).unwrap(),
        "partial-a\n",
        "must not recover legacy journal while legacy tx.lock is held"
    );
    eng_locked.shutdown().await;
    drop(held_legacy_lock);

    // Once legacy tx.lock is released, upgrading/opening and recovery roll back the partial write.
    let eng = OlemEngine::open(&ws).unwrap();
    eng.recover_journals_locked().await.unwrap();
    assert_eq!(
        fs::read_to_string(ws.join("a.txt")).unwrap(),
        "orig-a\n",
        "legacy v0.1.10 partial edit must be rolled back after upgrade"
    );
    assert_eq!(fs::read_to_string(ws.join("b.txt")).unwrap(), "orig-b\n");
    let remaining_journals = fs::read_dir(&legacy_tx)
        .unwrap()
        .flatten()
        .filter(|e| {
            e.path()
                .extension()
                .and_then(|x| x.to_str())
                .is_some_and(|ext| ext == "journal")
        })
        .count();
    assert_eq!(remaining_journals, 0, "legacy journal must be removed after recovery");
    eng.shutdown().await;
}

#[tokio::test]
async fn non_git_upgrade_migrates_legacy_sqlite_receipts_when_tx_dir_is_empty() {
    let dir = short_tempdir("olem-leg-db-");
    let ws = dir.path().join("non_git_db_ws");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("a.txt"), "header\n").unwrap();
    fs::write(ws.join("b.txt"), "header\n").unwrap();

    // Simulate v0.1.10 committing two edits into `.olem-data/olem/olem.db` with empty `tx/` dir.
    let legacy_olem = ws.join(".olem-data/olem");
    let legacy_db = legacy_olem.join("olem.db");
    fs::create_dir_all(legacy_olem.join("tx")).unwrap();

    let explicit_req = ApplyRequest {
        worktree_root: Some(ws.clone()),
        op_id: Some("legacy-explicit-op".into()),
        edits: vec![FileEdit::ReplaceBlocks {
            path: "a.txt".into(),
            blocks: vec![olem_proto::TextBlock {
                target: "header\n".into(),
                replacement: "header\ninserted-once-a\n".into(),
                start_line: None,
                end_line: None,
                replace_all: false,
            }],
            rev: None,
        }],
        verify: None,
        best_effort: false,
    };
    let implicit_req = ApplyRequest {
        worktree_root: Some(ws.clone()),
        op_id: None,
        edits: vec![FileEdit::ReplaceBlocks {
            path: "b.txt".into(),
            blocks: vec![olem_proto::TextBlock {
                target: "header\n".into(),
                replacement: "header\ninserted-once-b\n".into(),
                start_line: None,
                end_line: None,
                replace_all: false,
            }],
            rev: None,
        }],
        verify: None,
        best_effort: false,
    };

    let legacy_eng = OlemEngine::open_with_db(&ws, &legacy_db).unwrap();
    let r1 = legacy_eng.apply(explicit_req.clone()).await.unwrap();
    assert_eq!(r1.edit_status, EditStatus::Committed);
    let r2 = legacy_eng.apply(implicit_req.clone()).await.unwrap();
    assert_eq!(r2.edit_status, EditStatus::Committed);
    assert!(
        legacy_eng
            .store
            .kv_get("op:legacy-explicit-op")
            .await
            .unwrap()
            .is_some()
    );
    legacy_eng.shutdown().await;

    // Ensure `.olem-data/olem/tx` has zero journals/receipts (matching clean post-commit v0.1.10).
    let _ = fs::remove_dir_all(legacy_olem.join("tx"));
    fs::create_dir_all(legacy_olem.join("tx")).unwrap();
    // Clean any externalized tx dir left by open_with_db so receipts exist ONLY in legacy SQLite.
    let ext_repo = olem_proto::discover_repo(&ws);
    let _ = fs::remove_dir_all(&ext_repo.common_dir);

    // Upgraded engine opens externalized DB and migrates `op:*` + `op_fp:*` from legacy SQLite.
    let upgraded = OlemEngine::open(&ws).unwrap();
    assert_ne!(
        olem_proto::normalize_canon_path(upgraded.store.db_path()),
        olem_proto::normalize_canon_path(&legacy_db)
    );
    assert!(
        upgraded
            .get_operation("legacy-explicit-op")
            .await
            .unwrap()
            .is_some(),
        "upgraded engine must find migrated legacy op receipt"
    );

    // Retrying explicit op_id must replay idempotently without inserting a second line.
    let replay_explicit = upgraded.apply(explicit_req).await.unwrap();
    assert_eq!(replay_explicit.edit_status, EditStatus::Committed);
    let a_content = fs::read_to_string(ws.join("a.txt")).unwrap();
    assert_eq!(
        a_content.matches("inserted-once-a").count(),
        1,
        "explicit op_id retry after upgrade must not edit twice: {a_content:?}"
    );

    // Retrying implicit fingerprint must also replay idempotently without inserting a second line.
    let replay_implicit = upgraded.apply(implicit_req).await.unwrap();
    assert_eq!(replay_implicit.edit_status, EditStatus::Committed);
    let b_content = fs::read_to_string(ws.join("b.txt")).unwrap();
    assert_eq!(
        b_content.matches("inserted-once-b").count(),
        1,
        "implicit fingerprint retry after upgrade must not edit twice: {b_content:?}"
    );
    upgraded.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn readonly_sibling_workspace_does_not_lose_committed_op_id_in_other_workspace() {
    use std::os::unix::fs::PermissionsExt;

    let dir = short_tempdir("olem-sib-ro-");
    let ws_a = dir.path().join("ws_a");
    let ws_b = dir.path().join("ws_b");
    fs::create_dir_all(&ws_a).unwrap();
    fs::create_dir_all(&ws_b).unwrap();
    fs::write(ws_a.join("a.txt"), "a\n").unwrap();
    fs::write(ws_b.join("b.txt"), "header\n").unwrap();

    // Commit an op in workspace B under its normal state directory.
    let req_b = ApplyRequest {
        worktree_root: Some(ws_b.clone()),
        op_id: Some("ws-b-committed-op".into()),
        edits: vec![FileEdit::ReplaceBlocks {
            path: "b.txt".into(),
            blocks: vec![olem_proto::TextBlock {
                target: "header\n".into(),
                replacement: "header\nkeep-once-b\n".into(),
                start_line: None,
                end_line: None,
                replace_all: false,
            }],
            rev: None,
        }],
        verify: None,
        best_effort: false,
    };
    let eng_b1 = OlemEngine::open(&ws_b).unwrap();
    let b_state_before = eng_b1.repo.common_dir.clone();
    let res_b1 = eng_b1.apply(req_b.clone()).await.unwrap();
    assert_eq!(res_b1.edit_status, EditStatus::Committed);
    eng_b1.shutdown().await;

    // Make ONLY workspace A's external state subdirectory read-only.
    let mut repo_a = olem_proto::discover_repo(&ws_a);
    let olem_a = repo_a.ensure_olem_data_dir_in_place().unwrap();
    fs::set_permissions(&olem_a, fs::Permissions::from_mode(0o555)).unwrap();
    struct RestorePerms(std::path::PathBuf);
    impl Drop for RestorePerms {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
        }
    }
    let _restore = RestorePerms(olem_a.clone());

    if fs::write(olem_a.join(".root_check"), b"x").is_ok() {
        let _ = fs::remove_file(olem_a.join(".root_check"));
        return;
    }

    // Opening workspace A in the same process falls back ONLY workspace A.
    let eng_a = OlemEngine::open(&ws_a).unwrap();
    assert!(
        eng_a
            .repo
            .common_dir
            .starts_with(std::env::temp_dir().join("olem-workspaces")),
        "workspace A must fall back to temp dir, got {}",
        eng_a.repo.common_dir.display()
    );
    eng_a.shutdown().await;

    // Re-opening workspace B in the same process must retain its original DB and op_id receipt!
    let eng_b2 = OlemEngine::open(&ws_b).unwrap();
    assert_eq!(
        eng_b2.repo.common_dir, b_state_before,
        "workspace B must keep its original writable state directory"
    );
    let res_b2 = eng_b2.apply(req_b).await.unwrap();
    assert_eq!(res_b2.edit_status, EditStatus::Committed);
    let b_content = fs::read_to_string(ws_b.join("b.txt")).unwrap();
    assert_eq!(
        b_content.matches("keep-once-b").count(),
        1,
        "retrying committed op_id on workspace B must not write twice: {b_content:?}"
    );
    eng_b2.shutdown().await;
}
