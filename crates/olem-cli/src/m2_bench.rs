use anyhow::{Context, Result};
use olem_edit::{apply_edits_with_tx_and_hook, recover_pending_journals};
use olem_host::{DaemonClient, DaemonServer, OlemEngine};
use olem_proto::{
    ApplyRequest, DaemonRequest, DaemonResponse, EditStatus, ExploreQuery, ExploreRequest,
    ExploreResultItem, FileEdit, VerifyRequest, VerifyScope, VerifyStatus, discover_repo,
};
use olem_verify::run_verify_with_hook;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};
use tempfile::tempdir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LatencyDistribution {
    pub samples: usize,
    pub min_ms: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub max_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryCheckReport {
    pub online_b_conflict_restored_a: bool,
    pub online_both_a_b_preserved_user_edits: bool,
    pub online_chmod_conflict_detected: bool,
    pub crash_restart_preserved_user_b_and_restored_a: bool,
    pub executable_0755_preserved: bool,
    pub tainted_by_concurrent_edit_detected: bool,
    pub seatbelt_blocked_orig_repo_and_git_writes: bool,
    pub sandbox_backend: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConcurrencyCheckReport {
    pub worktree_count: usize,
    pub linked_dot_git_file_startup_ok: bool,
    pub dual_host_detach_survival_ok: bool,
    pub concurrent_ops_completed: usize,
    pub lock_timeouts: usize,
    pub other_errors: usize,
    pub avg_worktree_ast_reuse_ratio: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LargeRepoResourceReport {
    pub generated_files: usize,
    pub total_lines_of_code: usize,
    pub l1_available_before_l2_ms: f64,
    pub cold_hook_latency: LatencyDistribution,
    pub warm_hook_latency: LatencyDistribution,
    pub cold_first_search_ms: f64,
    pub warm_search_latency: LatencyDistribution,
    pub warm_batched_20_search_latency: LatencyDistribution,
    pub concurrent_8_distinct_batched_20_search_latency: LatencyDistribution,
    pub daemon_idle_rss_mb: Option<f64>,
    pub daemon_peak_index_rss_mb: Option<f64>,
    pub index_wall_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct M2BenchmarkReport {
    pub machine: String,
    pub recovery_and_isolation: RecoveryCheckReport,
    pub concurrency_8_worktrees: ConcurrencyCheckReport,
    pub large_repo_100k_loc: LargeRepoResourceReport,
    pub sla_checks: BTreeMap<String, bool>,
    pub all_slas_passed: bool,
}

pub async fn run_m2_suite(olem_bin: &Path) -> Result<M2BenchmarkReport> {
    let machine = detect_machine_summary();
    let recovery = run_recovery_and_isolation_checks().await?;
    let concurrency = run_8_worktree_concurrency_checks().await?;
    let large_repo = run_100k_loc_sla_checks(olem_bin).await?;

    let mut sla_checks = BTreeMap::new();
    sla_checks.insert(
        "recovery_three_state_all_passed".into(),
        recovery.online_b_conflict_restored_a
            && recovery.online_both_a_b_preserved_user_edits
            && recovery.online_chmod_conflict_detected
            && recovery.crash_restart_preserved_user_b_and_restored_a
            && recovery.executable_0755_preserved,
    );
    sla_checks.insert(
        "snapshot_taint_and_os_write_fence".into(),
        recovery.tainted_by_concurrent_edit_detected
            && recovery.seatbelt_blocked_orig_repo_and_git_writes,
    );
    sla_checks.insert(
        "8_worktrees_zero_lock_timeouts_and_95pct_reuse".into(),
        concurrency.linked_dot_git_file_startup_ok
            && concurrency.dual_host_detach_survival_ok
            && concurrency.lock_timeouts == 0
            && concurrency.other_errors == 0
            && concurrency.avg_worktree_ast_reuse_ratio >= 0.95,
    );
    sla_checks.insert(
        "daemon_idle_rss_lt_80mb".into(),
        large_repo
            .daemon_idle_rss_mb
            .is_some_and(|mb| mb > 0.0 && mb < 80.0),
    );
    sla_checks.insert(
        "100k_loc_peak_rss_lt_250mb".into(),
        large_repo
            .daemon_peak_index_rss_mb
            .is_some_and(|mb| mb > 0.0 && mb < 250.0),
    );
    sla_checks.insert(
        "search_p95_lt_35ms".into(),
        large_repo.warm_search_latency.p95_ms < 35.0,
    );
    sla_checks.insert(
        "batched_20_search_p95_lt_35ms".into(),
        large_repo.warm_batched_20_search_latency.p95_ms < 35.0,
    );
    sla_checks.insert(
        "concurrent_8_distinct_batched_20_p95_lt_35ms".into(),
        large_repo
            .concurrent_8_distinct_batched_20_search_latency
            .p95_ms
            < 35.0,
    );
    sla_checks.insert(
        "hook_cold_and_warm_p95_lt_12ms".into(),
        large_repo.cold_hook_latency.p95_ms < 12.0 && large_repo.warm_hook_latency.p95_ms < 12.0,
    );

    let all_slas_passed = sla_checks.values().all(|v| *v);

    Ok(M2BenchmarkReport {
        machine,
        recovery_and_isolation: recovery,
        concurrency_8_worktrees: concurrency,
        large_repo_100k_loc: large_repo,
        sla_checks,
        all_slas_passed,
    })
}

async fn run_recovery_and_isolation_checks() -> Result<RecoveryCheckReport> {
    let dir = tempdir()?;
    let root = dir.path().join("rec-repo");
    fs::create_dir_all(root.join("src"))?;
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(&root)
        .status()?;
    let canon_root = fs::canonicalize(&root)?;
    let tx_dir = discover_repo(&canon_root).tx_dir();

    let a_path = canon_root.join("src/a.rs");
    let b_path = canon_root.join("src/b.rs");
    let req = ApplyRequest {
        worktree_root: None,
        op_id: None,
        edits: vec![
            FileEdit::ReplaceSymbolBody {
                path: "src/a.rs".into(),
                symbol: "a".into(),
                replacement: "pub fn a() -> i32 { 2 }".into(),
            },
            FileEdit::ReplaceSymbolBody {
                path: "src/b.rs".into(),
                symbol: "b".into(),
                replacement: "pub fn b() -> i32 { 20 }".into(),
            },
        ],
        verify: Some(VerifyScope::Affected),
        best_effort: false,
    };

    // 1. Online B conflict -> restores A, keeps user B, returns SkippedEditAborted
    fs::write(&a_path, "pub fn a() -> i32 { 1 }\n")?;
    fs::write(&b_path, "pub fn b() -> i32 { 10 }\n")?;
    let b_ref = b_path.clone();
    let out1 = apply_edits_with_tx_and_hook(
        &canon_root,
        Some(&tx_dir),
        &req,
        Some(&move |idx, _| {
            if idx == 0 {
                fs::write(&b_ref, "pub fn b() -> i32 { 555 }\n")?;
            }
            Ok(())
        }),
    )?;
    let online_b_conflict_restored_a = out1.response.edit_status == EditStatus::AbortedConflict
        && out1.response.verify_status == VerifyStatus::SkippedEditAborted
        && fs::read_to_string(&a_path)? == "pub fn a() -> i32 { 1 }\n"
        && fs::read_to_string(&b_path)? == "pub fn b() -> i32 { 555 }\n";

    // 2. Online A+B concurrent user edits -> preserves BOTH user A and user B!
    fs::write(&a_path, "pub fn a() -> i32 { 1 }\n")?;
    fs::write(&b_path, "pub fn b() -> i32 { 10 }\n")?;
    let a_ref = a_path.clone();
    let b_ref2 = b_path.clone();
    let out2 = apply_edits_with_tx_and_hook(
        &canon_root,
        Some(&tx_dir),
        &req,
        Some(&move |idx, _| {
            if idx == 0 {
                fs::write(&a_ref, "pub fn a() -> i32 { 888 }\n")?;
                fs::write(&b_ref2, "pub fn b() -> i32 { 999 }\n")?;
            }
            Ok(())
        }),
    )?;
    let online_both_a_b_preserved_user_edits = out2.response.edit_status
        == EditStatus::AbortedConflict
        && fs::read_to_string(&a_path)? == "pub fn a() -> i32 { 888 }\n"
        && fs::read_to_string(&b_path)? == "pub fn b() -> i32 { 999 }\n";

    // 3. Chmod-only conflict + 0755 preservation
    #[cfg(unix)]
    let (online_chmod_conflict_detected, executable_0755_preserved) = {
        use std::os::unix::fs::PermissionsExt;
        fs::write(&a_path, "pub fn a() -> i32 { 1 }\n")?;
        fs::write(&b_path, "pub fn b() -> i32 { 10 }\n")?;
        fs::set_permissions(&a_path, fs::Permissions::from_mode(0o755))?;
        fs::set_permissions(&b_path, fs::Permissions::from_mode(0o755))?;
        let b_chmod = b_path.clone();
        let out3 = apply_edits_with_tx_and_hook(
            &canon_root,
            Some(&tx_dir),
            &req,
            Some(&move |idx, _| {
                if idx == 0 {
                    fs::set_permissions(&b_chmod, fs::Permissions::from_mode(0o644))?;
                }
                Ok(())
            }),
        )?;
        let chmod_ok = out3.response.edit_status == EditStatus::AbortedConflict
            && fs::read_to_string(&a_path)? == "pub fn a() -> i32 { 1 }\n";

        fs::set_permissions(&b_path, fs::Permissions::from_mode(0o755))?;
        let out_clean = apply_edits_with_tx_and_hook(&canon_root, Some(&tx_dir), &req, None)?;
        let mode_after = fs::metadata(&a_path)?.permissions().mode() & 0o777;
        let exec_ok =
            out_clean.response.edit_status == EditStatus::Committed && mode_after == 0o755;
        (chmod_ok, exec_ok)
    };
    #[cfg(not(unix))]
    let (online_chmod_conflict_detected, executable_0755_preserved) = (true, true);

    // 4. Simulated mid-tx crash leaving journal -> user edits B offline -> restart recovery!
    fs::write(&a_path, "pub fn a() -> i32 { 1 }\n")?;
    fs::write(&b_path, "pub fn b() -> i32 { 10 }\n")?;
    let crash_res = apply_edits_with_tx_and_hook(
        &canon_root,
        Some(&tx_dir),
        &req,
        Some(&|idx, _| {
            if idx == 0 {
                anyhow::bail!("simulated SIGKILL after renaming A");
            }
            Ok(())
        }),
    );
    assert!(crash_res.is_err());
    // While daemon is dead, user saves a brand new B!
    fs::write(&b_path, "pub fn b() -> i32 { 4242 }\n")?;
    let _notes = recover_pending_journals(&tx_dir)?;
    let crash_restart_preserved_user_b_and_restored_a = fs::read_to_string(&a_path)?
        == "pub fn a() -> i32 { 1 }\n"
        && fs::read_to_string(&b_path)? == "pub fn b() -> i32 { 4242 }\n";

    // 5. Snapshot taint check + Seatbelt write fence
    let expected_b = blake3::hash(b"pub fn b() -> i32 { 4242 }\n")
        .to_hex()
        .to_string();
    let mut expected_map = BTreeMap::new();
    expected_map.insert("src/b.rs".to_string(), expected_b);

    let taint_resp = run_verify_with_hook(
        &canon_root,
        &VerifyRequest {
            worktree_root: None,
            scope: VerifyScope::Affected,
            changed_files: vec!["src/b.rs".into()],
            commands: vec!["echo ok".into()],
            expected_post_apply_hashes: expected_map,
            ..Default::default()
        },
        None,
        Some(&|r| {
            let _ = fs::write(r.join("src/b.rs"), "pub fn b() -> i32 { 9999 }\n");
        }),
    )
    .await?;
    let tainted_by_concurrent_edit_detected = taint_resp.tainted_by_concurrent_edit;

    let pwn_repo = canon_root.join("pwn_repo.txt");
    let pwn_git = canon_root.join(".git/pwn_git.txt");
    let sb_resp = olem_verify::run_verify(
        &canon_root,
        &VerifyRequest {
            worktree_root: None,
            scope: VerifyScope::Full,
            changed_files: vec![],
            commands: vec![format!(
                "echo x > '{}' || echo x > '{}'",
                pwn_repo.display(),
                pwn_git.display()
            )],
            expected_post_apply_hashes: BTreeMap::new(),
            ..Default::default()
        },
        None,
    )
    .await?;

    let seatbelt_blocked_orig_repo_and_git_writes =
        !sb_resp.passed && !pwn_repo.exists() && !pwn_git.exists();

    Ok(RecoveryCheckReport {
        online_b_conflict_restored_a,
        online_both_a_b_preserved_user_edits,
        online_chmod_conflict_detected,
        crash_restart_preserved_user_b_and_restored_a,
        executable_0755_preserved,
        tainted_by_concurrent_edit_detected,
        seatbelt_blocked_orig_repo_and_git_writes,
        sandbox_backend: sb_resp.sandbox_backend,
    })
}

async fn run_8_worktree_concurrency_checks() -> Result<ConcurrencyCheckReport> {
    let dir = tempdir()?;
    let main_ws = dir.path().join("wt-0");
    fs::create_dir_all(main_ws.join("src"))?;

    Command::new("git")
        .args(["init", "-q"])
        .current_dir(&main_ws)
        .status()?;
    Command::new("git")
        .args(["config", "user.name", "Bench"])
        .current_dir(&main_ws)
        .status()?;
    Command::new("git")
        .args(["config", "user.email", "b@local"])
        .current_dir(&main_ws)
        .status()?;

    for i in 0..25 {
        fs::write(
            main_ws.join(format!("src/mod_{i}.rs")),
            format!("pub fn compute_{i}(x: i64) -> i64 {{\n    x + {i}\n}}\n"),
        )?;
    }
    Command::new("git")
        .args(["add", "."])
        .current_dir(&main_ws)
        .status()?;
    Command::new("git")
        .args(["commit", "-q", "-m", "base"])
        .current_dir(&main_ws)
        .status()?;

    let mut worktrees = vec![main_ws.clone()];
    for k in 1..8 {
        let wt = dir.path().join(format!("wt-{k}"));
        Command::new("git")
            .args([
                "worktree",
                "add",
                "-q",
                "-b",
                &format!("branch-{k}"),
                wt.to_str().unwrap(),
            ])
            .current_dir(&main_ws)
            .status()?;
        worktrees.push(wt);
    }

    let linked_dot_git_file_startup_ok = worktrees[1].join(".git").is_file();
    let sock = dir.path().join("m2-8wt.sock");

    // Start single shared daemon from linked `.git`-file worktree `wt-1`!
    let engine = OlemEngine::open(&worktrees[1])?;
    let server = DaemonServer::new(engine, sock.clone());
    let server_handle = tokio::spawn(async move { server.serve().await });

    for _ in 0..50 {
        if DaemonClient::send(&sock, &DaemonRequest::Ping)
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Prime main worktree AST cache first so 7 sibling worktrees measure true delta reuse
    let _ = DaemonClient::send(
        &sock,
        &DaemonRequest::IndexWorktree {
            worktree_root: worktrees[0].clone(),
        },
    )
    .await?;

    // Dual-host attach & detach survival check
    let _ = DaemonClient::send(
        &sock,
        &DaemonRequest::AttachSession {
            session_id: "h1".into(),
            worktree_root: worktrees[0].clone(),
            client_pid: None,
            parent_pid: None,
            host_session_id: None,
        },
    )
    .await?;
    let _ = DaemonClient::send(
        &sock,
        &DaemonRequest::AttachSession {
            session_id: "h2".into(),
            worktree_root: worktrees[1].clone(),
            client_pid: None,
            parent_pid: None,
            host_session_id: None,
        },
    )
    .await?;
    let det = DaemonClient::send(
        &sock,
        &DaemonRequest::DetachSession {
            session_id: "h1".into(),
        },
    )
    .await?;
    let dual_host_detach_survival_ok =
        matches!(det, DaemonResponse::SessionAck { active_sessions: 1 })
            && DaemonClient::send(&sock, &DaemonRequest::Ping)
                .await
                .is_ok();

    // Launch 8 concurrent worktree tasks doing Index + Explore + Apply simultaneously!
    let mut join_handles = Vec::new();
    for (idx, wt) in worktrees.iter().cloned().enumerate() {
        let sock_c = sock.clone();
        join_handles.push(tokio::spawn(async move {
            let mut ops = 0usize;
            let mut timeouts = 0usize;
            let mut other_errs = 0usize;
            let mut classify_err = |msg: &str| {
                let lower = msg.to_ascii_lowercase();
                if lower.contains("lock") || lower.contains("timed out") || lower.contains("busy") {
                    timeouts += 1;
                } else {
                    other_errs += 1;
                }
            };

            // 1. Apply an isolated edit in this worktree
            let target_file = format!("src/mod_{idx}.rs");
            let apply_res = DaemonClient::send(
                &sock_c,
                &DaemonRequest::Apply(ApplyRequest {
                    worktree_root: Some(wt.clone()),
                    op_id: None,
                    edits: vec![FileEdit::ReplaceSymbolBody {
                        path: target_file.clone(),
                        symbol: format!("compute_{idx}"),
                        replacement: format!(
                            "pub fn compute_{idx}(x: i64) -> i64 {{\n    x + {}\n}}",
                            idx + 100
                        ),
                    }],
                    verify: None,
                    best_effort: false,
                }),
            )
            .await;
            match apply_res {
                Ok(DaemonResponse::Apply(r)) if r.edit_status == EditStatus::Committed => ops += 1,
                Ok(DaemonResponse::Apply(r)) => {
                    classify_err(r.error.as_deref().unwrap_or("apply rejected"))
                }
                Ok(DaemonResponse::Error { message }) => classify_err(&message),
                Ok(_) => classify_err("unexpected daemon response variant"),
                Err(e) => classify_err(&e.to_string()),
            }

            // 2. Index worktree and record AST cache reuse ratio
            let mut reuse = 0.0;
            match DaemonClient::send(
                &sock_c,
                &DaemonRequest::IndexWorktree {
                    worktree_root: wt.clone(),
                },
            )
            .await
            {
                Ok(DaemonResponse::WorktreeIndexed(stats)) => {
                    ops += 1;
                    reuse = stats.reuse_ratio;
                }
                Ok(DaemonResponse::Error { message }) => classify_err(&message),
                Ok(_) => classify_err("unexpected daemon response variant"),
                Err(e) => classify_err(&e.to_string()),
            }

            // 3. Concurrent Explore (lexical + read_files) with actual content verification
            match DaemonClient::send(
                &sock_c,
                &DaemonRequest::Explore(ExploreRequest {
                    worktree_root: Some(wt.clone()),
                    queries: vec![ExploreQuery::Lexical {
                        pattern: format!("compute_{idx}"),
                        path: None,
                        glob: None,
                        case_sensitive: Some(true),
                        word: None,
                        output_mode: None,
                        max_results: Some(5),
                    }],
                    read_files: vec![target_file],
                    ..Default::default()
                }),
            )
            .await
            {
                Ok(DaemonResponse::Explore(er)) if er.results.len() == 2 => ops += 1,
                Ok(DaemonResponse::Error { message }) => classify_err(&message),
                Ok(_) => classify_err("unexpected daemon response variant"),
                Err(e) => classify_err(&e.to_string()),
            }

            (idx, ops, timeouts, other_errs, reuse)
        }));
    }

    let mut concurrent_ops_completed = 0usize;
    let mut lock_timeouts = 0usize;
    let mut other_errors = 0usize;
    let mut reuse_sum = 0.0;
    let mut reuse_count = 0usize;

    for h in join_handles {
        let (idx, ops, tmo, oerr, reuse) = h.await?;
        concurrent_ops_completed += ops;
        lock_timeouts += tmo;
        other_errors += oerr;
        if idx >= 1 {
            reuse_sum += reuse;
            reuse_count += 1;
        }
    }

    let _ = DaemonClient::send(&sock, &DaemonRequest::Shutdown).await;
    let _ = server_handle.await?;

    Ok(ConcurrencyCheckReport {
        worktree_count: 8,
        linked_dot_git_file_startup_ok,
        dual_host_detach_survival_ok,
        concurrent_ops_completed,
        lock_timeouts,
        other_errors,
        avg_worktree_ast_reuse_ratio: if reuse_count > 0 {
            reuse_sum / reuse_count as f64
        } else {
            1.0
        },
    })
}

async fn run_100k_loc_sla_checks(olem_bin: &Path) -> Result<LargeRepoResourceReport> {
    let dir = tempdir()?;
    let repo_root = dir.path().join("large-105k-repo");
    fs::create_dir_all(&repo_root)?;

    Command::new("git")
        .args(["init", "-q"])
        .current_dir(&repo_root)
        .status()?;

    // Generate 250 files x ~420 lines = 105,000+ LOC across 10 subdirectories!
    let file_count = 250usize;
    let mut total_loc = 0usize;
    for i in 0..file_count {
        let sub = repo_root.join("src").join(format!("pkg_{}", i % 10));
        fs::create_dir_all(&sub)?;
        let mut buf = String::with_capacity(14_000);
        for f in 0..35 {
            buf.push_str(&format!(
                "pub struct Service_{i}_{f} {{\n    pub id: u64,\n    pub factor: i64,\n}}\n\n\
                 impl Service_{i}_{f} {{\n    pub fn execute_{i}_{f}(&self, input: i64) -> i64 {{\n        \
                 let step1 = input.wrapping_mul(self.factor);\n        \
                 let step2 = step1.wrapping_add(self.id as i64);\n        \
                 step2 ^ 0x5A5A\n    }}\n}}\n"
            ));
            total_loc += 12;
        }
        fs::write(sub.join(format!("module_{i}.rs")), buf)?;
    }

    let payload = serde_json::json!({
        "workspacePaths": [repo_root.to_string_lossy()],
        "hookEventName": "SessionStart"
    })
    .to_string();

    // Warm OS dyld binary pages once on an empty dir so we measure repo cold vs warm cleanly
    let dummy = tempdir()?;
    let _ = run_hook_once(olem_bin, dummy.path(), "{}");

    // 1. Cold Hook Latency (N = 60): wait for single background prewarm to finish before
    // resetting `.git/olem` so each sample measures an isolated true cold-repo SessionStart!
    let mut cold_hook_samples = Vec::with_capacity(60);
    for _ in 0..60 {
        wait_prewarm_locks(&repo_root.join(".git/olem")).await;
        let _ = fs::remove_dir_all(repo_root.join(".git/olem"));
        let dt = run_hook_once(olem_bin, &repo_root, &payload)?;
        cold_hook_samples.push(dt);
    }
    wait_prewarm_locks(&repo_root.join(".git/olem")).await;
    let _ = fs::remove_dir_all(repo_root.join(".git/olem"));

    // 2. Verify L1 search is immediately queryable on cold 105k-LOC repo BEFORE L2 indexing!
    let t_l1 = Instant::now();
    let l1_res = olem_graph::execute_explore(
        &repo_root,
        &ExploreRequest {
            queries: vec![ExploreQuery::Lexical {
                pattern: "execute_249_34".into(),
                path: None,
                glob: None,
                case_sensitive: Some(true),
                word: None,
                output_mode: None,
                max_results: Some(5),
            }],
            ..Default::default()
        },
    )?;
    let l1_available_before_l2_ms = t_l1.elapsed().as_secs_f64() * 1000.0;
    assert!(!l1_res.results.is_empty());

    // 3. Spawn real external `olem daemon` process to measure true OS Idle RSS & Peak Index RSS!
    let sock = dir.path().join("large-daemon.sock");
    let mut daemon_child = Command::new(olem_bin)
        .arg("daemon")
        .arg("--root")
        .arg(&repo_root)
        .arg("--socket")
        .arg(&sock)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .context("failed to spawn external olem daemon for RSS measurement")?;

    let daemon_pid = daemon_child.id();
    for _ in 0..100 {
        if DaemonClient::send(&sock, &DaemonRequest::Ping)
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let daemon_idle_rss_mb = sample_process_rss_mb(daemon_pid);

    // Cold first search over UDS
    let t_cold_s = Instant::now();
    let _ = DaemonClient::send(
        &sock,
        &DaemonRequest::Explore(ExploreRequest {
            worktree_root: Some(repo_root.clone()),
            queries: vec![ExploreQuery::Lexical {
                pattern: "execute_120_15".into(),
                path: None,
                glob: None,
                case_sensitive: Some(true),
                word: None,
                output_mode: None,
                max_results: Some(10),
            }],
            ..Default::default()
        }),
    )
    .await?;
    let cold_first_search_ms = t_cold_s.elapsed().as_secs_f64() * 1000.0;

    // Index all 105,000 LOC while polling daemon RSS every 10ms to capture Peak RSS!
    let stop_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_clone = std::sync::Arc::clone(&stop_flag);
    let rss_sampler = std::thread::spawn(move || {
        let mut peak: Option<f64> = sample_process_rss_mb(daemon_pid);
        while !stop_clone.load(std::sync::atomic::Ordering::Relaxed) {
            if let Some(cur) = sample_process_rss_mb(daemon_pid) {
                peak = Some(peak.map_or(cur, |p| p.max(cur)));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        peak
    });

    let t_idx = Instant::now();
    let idx_resp = DaemonClient::send(
        &sock,
        &DaemonRequest::IndexWorktree {
            worktree_root: repo_root.clone(),
        },
    )
    .await?;
    let index_wall_ms = t_idx.elapsed().as_millis() as u64;
    stop_flag.store(true, std::sync::atomic::Ordering::Relaxed);
    let sampled_peak = rss_sampler.join().ok().flatten();
    let post_index_rss = sample_process_rss_mb(daemon_pid);
    let daemon_peak_index_rss_mb = match (sampled_peak, post_index_rss) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => daemon_idle_rss_mb,
    };
    assert!(matches!(idx_resp, DaemonResponse::WorktreeIndexed(_)));

    // 4. Warm Hook Latency (N = 30, hitting `.git/olem/l0-*.cache` + validating stamp)
    let mut warm_hook_samples = Vec::with_capacity(30);
    for _ in 0..30 {
        warm_hook_samples.push(run_hook_once(olem_bin, &repo_root, &payload)?);
    }

    // 5. Warm Single-Query Search P95 Latency across 105,000 LOC (N = 50 queries over UDS, verifying match content!)
    let mut warm_search_samples = Vec::with_capacity(50);
    for i in 0..50 {
        let pat = format!("fn execute_{}_{}(", (i * 5) % file_count, i % 35);
        let t0 = Instant::now();
        let r = DaemonClient::send(
            &sock,
            &DaemonRequest::Explore(ExploreRequest {
                worktree_root: Some(repo_root.clone()),
                queries: vec![ExploreQuery::Lexical {
                    pattern: pat,
                    path: None,
                    glob: None,
                    case_sensitive: Some(true),
                    word: None,
                    output_mode: None,
                    max_results: Some(10),
                }],
                ..Default::default()
            }),
        )
        .await?;
        match r {
            DaemonResponse::Explore(er) => match er.results.first() {
                Some(ExploreResultItem::Matches {
                    total_matches,
                    matches,
                    ..
                }) => {
                    assert_eq!(*total_matches, 1);
                    assert_eq!(matches.len(), 1);
                }
                other => anyhow::bail!("expected Explore Matches item, got {other:?}"),
            },
            other => anyhow::bail!("expected Explore response, got {other:?}"),
        }
        warm_search_samples.push(t0.elapsed().as_secs_f64() * 1000.0);
    }

    // 6. Warm Batched 20-Query Search P95 Latency across 105,000 LOC (N = 30 batches x 20 queries, verifying all 20 results!)
    let mut warm_batched_20_samples = Vec::with_capacity(30);
    for b in 0..30 {
        let queries: Vec<ExploreQuery> = (0..20)
            .map(|q| ExploreQuery::Lexical {
                pattern: format!(
                    "fn execute_{}_{}(",
                    ((b * 7 + q * 11) % file_count),
                    (b + q) % 35
                ),
                path: None,
                glob: None,
                case_sensitive: Some(true),
                word: None,
                output_mode: None,
                max_results: Some(1),
            })
            .collect();
        let t0 = Instant::now();
        let r = DaemonClient::send(
            &sock,
            &DaemonRequest::Explore(ExploreRequest {
                worktree_root: Some(repo_root.clone()),
                queries,
                ..Default::default()
            }),
        )
        .await?;
        match r {
            DaemonResponse::Explore(er) => {
                assert_eq!(er.results.len(), 20);
                for (qi, item) in er.results.iter().enumerate() {
                    match item {
                        ExploreResultItem::Matches {
                            query_index,
                            total_matches,
                            matches,
                            ..
                        } => {
                            assert_eq!(*query_index, qi);
                            assert_eq!(*total_matches, 1);
                            assert_eq!(matches.len(), 1);
                        }
                        other => anyhow::bail!("expected batch Matches at #{qi}, got {other:?}"),
                    }
                }
            }
            other => anyhow::bail!("expected batched Explore response, got {other:?}"),
        }
        warm_batched_20_samples.push(t0.elapsed().as_secs_f64() * 1000.0);
    }

    // 7. Concurrent 8-Client Distinct 20-Query Batches (10 waves x 8 clients = 80 requests, 1,600 unique patterns!)
    // Mixes distinct high-frequency substrings (matching 8,750 lines each) with distinct per-function patterns
    // so every request exercises the uncached multi-literal merged scan path under 8-way concurrency!
    let mut high_freq_pool: Vec<String> = Vec::with_capacity(200);
    for base in [
        "let step1 = input.wrapping_mul(self.factor);",
        "let step2 = step1.wrapping_add(self.id as i64);",
    ] {
        for len in 10..=26 {
            for start in 0..=(base.len() - len) {
                let sub = &base[start..start + len];
                if !high_freq_pool.iter().any(|s| s == sub) {
                    high_freq_pool.push(sub.to_string());
                    if high_freq_pool.len() >= 200 {
                        break;
                    }
                }
            }
            if high_freq_pool.len() >= 200 {
                break;
            }
        }
    }
    let mut concurrent_8_distinct_samples = Vec::with_capacity(80);
    let mut hf_cursor = 0usize;
    let mut sym_cursor = 0usize;
    for _wave in 0..10 {
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(8));
        let mut handles = Vec::with_capacity(8);
        for _client in 0..8 {
            let mut queries = Vec::with_capacity(20);
            for q in 0..20 {
                let pat = if q < 2 {
                    let p = high_freq_pool[hf_cursor].clone();
                    hf_cursor += 1;
                    p
                } else {
                    let fi = sym_cursor % file_count;
                    let fn_i = (sym_cursor / file_count) % 35;
                    sym_cursor += 1;
                    format!("pub struct Service_{fi}_{fn_i} {{")
                };
                queries.push(ExploreQuery::Lexical {
                    pattern: pat,
                    path: None,
                    glob: None,
                    case_sensitive: Some(true),
                    word: None,
                    output_mode: None,
                    max_results: Some(1),
                });
            }
            let sock_c = sock.clone();
            let root_c = repo_root.clone();
            let bar_c = std::sync::Arc::clone(&barrier);
            handles.push(tokio::spawn(async move {
                bar_c.wait().await;
                let t0 = Instant::now();
                let r = DaemonClient::send(
                    &sock_c,
                    &DaemonRequest::Explore(ExploreRequest {
                        worktree_root: Some(root_c),
                        queries,
                        ..Default::default()
                    }),
                )
                .await?;
                let ms = t0.elapsed().as_secs_f64() * 1000.0;
                match r {
                    DaemonResponse::Explore(er) => {
                        if er.results.len() != 20 {
                            anyhow::bail!("expected 20 distinct batch results, got {}", er.results.len());
                        }
                        for (qi, item) in er.results.iter().enumerate() {
                            match item {
                                ExploreResultItem::Matches {
                                    query_index,
                                    total_matches,
                                    matches,
                                    ..
                                } => {
                                    if *query_index != qi || *total_matches == 0 || matches.len() != 1 {
                                        anyhow::bail!(
                                            "distinct batch mismatch at #{qi}: total={total_matches} len={}",
                                            matches.len()
                                        );
                                    }
                                }
                                other => anyhow::bail!("expected Matches at #{qi}, got {other:?}"),
                            }
                        }
                    }
                    other => anyhow::bail!("expected Explore response, got {other:?}"),
                }
                Ok::<f64, anyhow::Error>(ms)
            }));
        }
        for h in handles {
            concurrent_8_distinct_samples.push(h.await??);
        }
    }

    let _ = DaemonClient::send(&sock, &DaemonRequest::Shutdown).await;
    let _ = daemon_child.wait();

    Ok(LargeRepoResourceReport {
        generated_files: file_count,
        total_lines_of_code: total_loc,
        l1_available_before_l2_ms,
        cold_hook_latency: summarize_latencies(cold_hook_samples),
        warm_hook_latency: summarize_latencies(warm_hook_samples),
        cold_first_search_ms,
        warm_search_latency: summarize_latencies(warm_search_samples),
        warm_batched_20_search_latency: summarize_latencies(warm_batched_20_samples),
        concurrent_8_distinct_batched_20_search_latency: summarize_latencies(
            concurrent_8_distinct_samples,
        ),
        daemon_idle_rss_mb,
        daemon_peak_index_rss_mb,
        index_wall_ms,
    })
}

async fn wait_prewarm_locks(olem_dir: &Path) {
    for _ in 0..50 {
        let has_lock = fs::read_dir(olem_dir).ok().is_some_and(|rd| {
            rd.flatten()
                .any(|e| e.file_name().to_string_lossy().starts_with("prewarm"))
        });
        if !has_lock {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn run_hook_once(olem_bin: &Path, root: &Path, stdin_json: &str) -> Result<f64> {
    use std::io::Write;
    let t0 = Instant::now();
    let mut child = Command::new(olem_bin)
        .arg("hook")
        .arg("session-start")
        .arg("--host")
        .arg("agy")
        .arg("--root")
        .arg(root)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()?;
    if let Some(mut sin) = child.stdin.take() {
        let _ = sin.write_all(stdin_json.as_bytes());
    }
    let out = child.wait_with_output()?;
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    if !out.status.success() {
        anyhow::bail!("hook failed");
    }
    Ok(ms)
}

fn sample_process_rss_mb(pid: u32) -> Option<f64> {
    let out = Command::new("ps")
        .args(["-o", "rss=", "-p", &pid.to_string()])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let kb: f64 = String::from_utf8_lossy(&out.stdout).trim().parse().ok()?;
    if kb <= 0.0 {
        return None;
    }
    Some((kb / 1024.0 * 100.0).round() / 100.0)
}

fn summarize_latencies(mut samples: Vec<f64>) -> LatencyDistribution {
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let n = samples.len();
    if n == 0 {
        return LatencyDistribution {
            samples: 0,
            min_ms: 0.0,
            p50_ms: 0.0,
            p95_ms: 0.0,
            max_ms: 0.0,
        };
    }
    let round2 = |v: f64| (v * 100.0).round() / 100.0;
    let p50_idx = n / 2;
    let p95_idx = ((n as f64 * 0.95).floor() as usize).min(n - 1);
    LatencyDistribution {
        samples: n,
        min_ms: round2(samples[0]),
        p50_ms: round2(samples[p50_idx]),
        p95_ms: round2(samples[p95_idx]),
        max_ms: round2(samples[n - 1]),
    }
}

fn detect_machine_summary() -> String {
    let uname = Command::new("uname")
        .args(["-srm"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| "unknown".into());
    let cpu = Command::new("sysctl")
        .args(["-n", "machdep.cpu.brand_string"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    if cpu.is_empty() {
        uname
    } else {
        format!("{uname} ({cpu})")
    }
}
