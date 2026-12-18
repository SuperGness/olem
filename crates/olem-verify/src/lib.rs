pub mod dap;
pub mod mutation;

use anyhow::{Context, Result};
use ignore::WalkBuilder;
use olem_firewall::process_output;
use olem_graph::outline::walk_preorder;
use olem_graph::{extract_outline, is_sensitive_path, parse_tree};
use olem_proto::TempDirGuard;
use olem_proto::{
    DecodedFile, GrammarId, ShellCheckResult, VerifyPhaseTimings, VerifyRequest, VerifyResponse,
    VerifyScope, discover_repo,
};
use olem_store::StoreHandle;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::ffi::OsStr;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::sync::Semaphore;

const DEFAULT_VERIFY_TIMEOUT_SECS: u64 = 120;
const MAX_CONCURRENT_SNAPSHOTS: usize = 4;
const MAX_STREAM_CAPTURE_BYTES: usize = 2 * 1024 * 1024;

static VERIFY_FSWATCH_FASTPATH_HITS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Returns how many `olem_verify` runs skipped redundant pre/post full-tree walks via `fswatch`.
pub fn verify_fswatch_fastpath_hits() -> u64 {
    VERIFY_FSWATCH_FASTPATH_HITS.load(std::sync::atomic::Ordering::Relaxed)
}

fn snapshot_semaphore() -> &'static Arc<Semaphore> {
    static SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEM.get_or_init(|| Arc::new(Semaphore::new(MAX_CONCURRENT_SNAPSHOTS)))
}

fn verify_command_timeout() -> Duration {
    Duration::from_secs(
        std::env::var("OLEM_VERIFY_TIMEOUT_SECS")
            .ok()
            .and_then(|s| s.parse().ok())
            .filter(|&n| n >= 1)
            .unwrap_or(DEFAULT_VERIFY_TIMEOUT_SECS),
    )
}

/// Optional deterministic hook invoked during snapshot freeze (before hashing/ownership check)
/// so tests can deterministically inject concurrent edits during the copy window.
pub type FreezeWindowHook<'a> = Option<&'a (dyn Fn(&Path) + Send + Sync)>;

/// Validates shell command syntax via `tree-sitter-bash` before execution.
pub fn check_shell_syntax(cmd: &str) -> ShellCheckResult {
    check_shell_syntax_for_platform(cmd, cfg!(windows))
}

fn check_shell_syntax_for_platform(cmd: &str, windows: bool) -> ShellCheckResult {
    if cmd.contains('\0') {
        return ShellCheckResult {
            command: cmd.into(),
            valid: false,
            error: Some("shell command contains NUL byte".into()),
        };
    }
    if windows && cmd.contains(['\r', '\n']) {
        return ShellCheckResult {
            command: cmd.into(),
            valid: false,
            error: Some(
                "multiline shell commands are not supported on Windows cmd.exe; pass separate commands or join with '&&'"
                    .into(),
            ),
        };
    }
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return ShellCheckResult {
            command: cmd.into(),
            valid: false,
            error: Some("empty shell command".into()),
        };
    }
    if windows {
        // Windows verification commands run under `cmd.exe /d /s /c`, not bash;
        // running tree-sitter-bash here false-positives on valid cmd syntax
        // (e.g. `if exist ...`, `for %i`, single quotes like `it's`, backslashes).
        return ShellCheckResult {
            command: cmd.into(),
            valid: true,
            error: None,
        };
    }
    let Some(tree) = parse_tree(GrammarId::Bash, trimmed) else {
        return ShellCheckResult {
            command: cmd.into(),
            valid: false,
            error: Some("failed to initialize bash parser".into()),
        };
    };
    let mut err_msg = None;
    walk_preorder(tree.root_node(), |node, _| {
        if err_msg.is_some() {
            return false;
        }
        let pos = node.start_position();
        if node.is_missing() {
            err_msg = Some(format!(
                "shell syntax error: MISSING({}) at L{}:C{}",
                node.kind(),
                pos.row + 1,
                pos.column + 1
            ));
        } else if node.is_error() {
            err_msg = Some(format!(
                "shell syntax error: unexpected syntax at L{}:C{}",
                pos.row + 1,
                pos.column + 1
            ));
        }
        err_msg.is_none() && node.has_error()
    });
    ShellCheckResult {
        command: cmd.into(),
        valid: err_msg.is_none(),
        error: err_msg,
    }
}

/// Runs verification in a frozen CoW snapshot with OS write-blocking on the source repo and Git common dir.
pub async fn run_verify(
    root: &Path,
    request: &VerifyRequest,
    store: Option<&StoreHandle>,
) -> Result<VerifyResponse> {
    run_verify_with_hook(root, request, store, None).await
}

#[allow(clippy::too_many_arguments)]
fn aborted_verify_response(
    scope: VerifyScope,
    exit_code: i32,
    toolchain: &str,
    rationale: String,
    uncovered: &str,
    shell_checks: Vec<ShellCheckResult>,
    output: String,
    input_snapshot_id: String,
    sandbox_backend: String,
    tainted: bool,
    workspace_cloned: bool,
    write_fenced: bool,
    network_isolated: bool,
    snapshot_isolated: bool,
    queue_wait_ms: u64,
    started: Instant,
) -> VerifyResponse {
    let raw_bytes = output.len();
    VerifyResponse {
        passed: false,
        commands_succeeded: false,
        exit_code,
        scope,
        verified_scope: olem_proto::VerifiedCoverage::Uncovered,
        toolchain: toolchain.into(),
        executed_targets: vec![],
        executed_test_count: None,
        zero_tests_executed: false,
        selection_rationale: rationale,
        uncovered_scope: vec![uncovered.into()],
        shell_checks,
        raw_bytes,
        folded_bytes: raw_bytes,
        output,
        spill_id: None,
        input_snapshot_id,
        plan_id: String::new(),
        sandbox_backend,
        tainted_by_concurrent_edit: tainted,
        workspace_cloned,
        write_fenced,
        network_isolated,
        snapshot_isolated,
        queue_wait_ms,
        duration_ms: started.elapsed().as_millis() as u64,
        diagnostic_snapshot: None,
        mutation_report: None,
        persistence_warning: None,
        phase_timings: None,
    }
}

fn current_process_live_rss_bytes() -> u64 {
    olem_proto::current_live_rss_bytes()
}

fn current_process_peak_rss_bytes() -> u64 {
    olem_proto::current_peak_rss_bytes()
}

struct ExecutedCmdSpan {
    cmd: String,
    out_start: usize,
    out_end: usize,
    exit_code: i32,
}

#[allow(clippy::too_many_arguments)]
async fn run_command_sequence(
    cmds: &[String],
    spec: &SandboxSpec,
    exec_dir: &Path,
    snap_path: &Path,
    canon_target_dir: &Path,
    overall_deadline: Instant,
    combined_raw: &mut String,
    actual_executed_targets: &mut Vec<String>,
    executed_spans: &mut Vec<ExecutedCmdSpan>,
    mut checks: Option<&mut Vec<ShellCheckResult>>,
    log_clean_ns: &mut u64,
) -> Result<(bool, i32)> {
    for cmd_str in cmds {
        if Instant::now() >= overall_deadline {
            combined_raw.push_str(&format!(
                "\n[olem_verify timeout] Verification deadline exceeded before launching command: {cmd_str}\n"
            ));
            return Ok((false, 124));
        }
        if let Some(ref mut sc) = checks {
            sc.push(check_shell_syntax(cmd_str));
        }
        actual_executed_targets.push(cmd_str.clone());
        let run_out = execute_command_with_deadline(
            spec,
            cmd_str,
            exec_dir,
            canon_target_dir,
            overall_deadline,
        )
        .await?;
        let clean_t0 = Instant::now();
        let out_start = combined_raw.len();
        append_cleaned_command_output(combined_raw, cmd_str, &run_out, canon_target_dir, snap_path);
        let out_end = combined_raw.len();
        executed_spans.push(ExecutedCmdSpan {
            cmd: cmd_str.clone(),
            out_start,
            out_end,
            exit_code: run_out.exit_code,
        });
        *log_clean_ns = log_clean_ns.saturating_add(clean_t0.elapsed().as_nanos() as u64);
        if !run_out.passed {
            return Ok((false, run_out.exit_code));
        }
    }
    Ok((true, 0))
}

pub async fn run_verify_with_hook(
    root: &Path,
    request: &VerifyRequest,
    store: Option<&StoreHandle>,
    freeze_hook: FreezeWindowHook<'_>,
) -> Result<VerifyResponse> {
    Box::pin(run_verify_with_hook_inner(root, request, store, freeze_hook)).await
}

async fn run_verify_with_hook_inner(
    root: &Path,
    request: &VerifyRequest,
    store: Option<&StoreHandle>,
    freeze_hook: FreezeWindowHook<'_>,
) -> Result<VerifyResponse> {
    let started = Instant::now();
    for (path, hash) in &request.expected_post_apply_hashes {
        anyhow::ensure!(
            hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()),
            "expected_post_apply_hashes[{path:?}] must be the full 64-digit BLAKE3 hex digest returned by apply"
        );
    }
    let canon_root = olem_proto::normalize_canon_path(root);
    let repo = discover_repo(&canon_root);
    let expected_keys = snapshot_paths(&canon_root, request.expected_post_apply_hashes.keys())?;

    let mut shell_checks = Vec::new();
    for cmd in &request.commands {
        let check = check_shell_syntax(cmd);
        let ok = check.valid;
        shell_checks.push(check);
        if !ok {
            let err_summary = shell_checks
                .iter()
                .filter_map(|c| c.error.as_deref())
                .collect::<Vec<_>>()
                .join("; ");
            return Ok(aborted_verify_response(
                request.scope,
                2,
                "shell-precheck",
                "aborted before execution due to shell syntax error".into(),
                "all tests skipped due to invalid shell command",
                shell_checks,
                err_summary,
                String::new(),
                "none".into(),
                false,
                false,
                false,
                false,
                false,
                0,
                started,
            ));
        }
    }

    // Only inotify drains pending events synchronously. FSEvents can still have
    // a write in flight when the snapshot finishes, even with zero latency.
    let use_watcher = cfg!(target_os = "linux") && freeze_hook.is_none();
    let r = canon_root.clone();
    let (
        watch_seq_before,
        pre_stamps,
        pre_deps,
        dependency_files,
        expected_keys,
        pre_scan_ms,
        pre_dep_ms,
    ) = olem_proto::spawn_blocking_with_disk_io(move || -> Result<_> {
        let scan_t0 = Instant::now();
        let seq = if use_watcher {
            olem_graph::ensure_verify_watch_seq(&r)
        } else {
            None
        };
        let stamps = seq
            .is_none()
            .then(|| collect_worktree_stamps(&r, &expected_keys));
        let pre_scan_ms = scan_t0.elapsed().as_millis() as u64;
        let dep_t0 = Instant::now();
        let mut files = Vec::new();
        let deps = inspect_node_dependencies(&r, Some(&mut files))?;
        let pre_dep_ms = dep_t0.elapsed().as_millis() as u64;
        Ok((
            seq,
            stamps,
            deps,
            files,
            expected_keys,
            pre_scan_ms,
            pre_dep_ms,
        ))
    })
    .await
    .context("pre-freeze stamp worker panicked")??;
    if let Some(hook) = freeze_hook {
        hook(&canon_root);
    }

    let queue_started = Instant::now();
    let _verify_permit = snapshot_semaphore()
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| anyhow::anyhow!("snapshot semaphore closed"))?;
    let queue_wait_ms = queue_started.elapsed().as_millis() as u64;

    let (
        frozen,
        post_stamps,
        (dependencies_changed, php_vendor_changed),
        _snapshot_total_ms,
        post_dep_ms,
        post_scan_ms,
    ) = {
        let (r, rp, k) = (canon_root.clone(), repo.clone(), expected_keys.clone());
        olem_proto::spawn_blocking_with_disk_io(move || -> Result<_> {
            let snap_t0 = Instant::now();
            let snap =
                create_frozen_snapshot_for_repo(&r, &rp, &k, true, &pre_deps, &dependency_files)?;
            let snapshot_total_ms = snap_t0.elapsed().as_millis() as u64;
            let dep_t0 = Instant::now();
            let dependencies_changed = pre_deps != inspect_node_dependencies(&r, None)?;
            let php_vendor_changed =
                php_vendor_mirror_stamps(&r, &snap.file_hashes) != snap.php_vendor_stamps;
            let post_dep_ms = dep_t0.elapsed().as_millis() as u64;
            let post_t0 = Instant::now();
            let fast_clean = !snap.has_out_of_walk_files
                && watch_seq_before
                    .and_then(|seq| olem_graph::verify_watch_window_clean(&r, seq))
                    .unwrap_or(false);
            let post = if fast_clean {
                VERIFY_FSWATCH_FASTPATH_HITS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                None
            } else {
                Some(collect_worktree_stamps(&r, &k))
            };
            let post_scan_ms = post_t0.elapsed().as_millis() as u64;
            Ok((
                snap,
                post,
                (dependencies_changed, php_vendor_changed),
                snapshot_total_ms,
                post_dep_ms,
                post_scan_ms,
            ))
        })
        .await
        .context("snapshot worker task panicked")??
    };
    let snap_path = olem_proto::normalize_canon_path(frozen.temp_dir.path());

    let mut taint_msg: Option<(String, &'static str)> = None;
    for (rel_path, expected_hash) in expected_keys
        .iter()
        .zip(request.expected_post_apply_hashes.values())
    {
        let actual = frozen.file_hashes.get(rel_path);
        if !actual.is_some_and(|hash| hash.eq_ignore_ascii_case(expected_hash)) {
            taint_msg = Some((
                format!(
                    "[Verify Aborted: tainted_by_concurrent_edit] Concurrent external edit modified '{}' before verification snapshot '{}' froze (expected={}, actual={:?}). Committed edits remain on disk; re-run olem_verify to verify current workspace.",
                    rel_path,
                    frozen.input_snapshot_id,
                    &expected_hash[..16],
                    actual.map(|s| &s[..16.min(s.len())])
                ),
                "aborted because frozen snapshot diverged from expected_post_apply_hashes",
            ));
            break;
        }
    }
    if taint_msg.is_none()
        && let Some(ref post) = post_stamps
        && let Some(drift_path) =
            first_worktree_stamp_drift(pre_stamps.as_ref().unwrap_or(&frozen.file_stamps), post)
    {
        taint_msg = Some((
            format!(
                "[Verify Aborted: tainted_by_concurrent_edit] Concurrent external edit modified '{}' during verification snapshot '{}' freeze window. Re-run olem_verify to verify current workspace.",
                drift_path, frozen.input_snapshot_id
            ),
            "aborted because worktree file mutated during snapshot freeze window",
        ));
    }
    if taint_msg.is_none() && dependencies_changed {
        taint_msg = Some((
            format!(
                "[Verify Aborted: tainted_by_concurrent_edit] Concurrent external edit modified 'node_modules' dependencies during verification snapshot '{}' freeze window. Re-run olem_verify to verify current workspace.",
                frozen.input_snapshot_id
            ),
            "aborted because node_modules dependencies mutated during snapshot freeze window",
        ));
    }
    if taint_msg.is_none() && php_vendor_changed {
        taint_msg = Some((
            format!(
                "[Verify Aborted: tainted_by_concurrent_edit] Concurrent external edit modified Composer 'vendor' dependencies during verification snapshot '{}' freeze window. Re-run olem_verify to verify current workspace.",
                frozen.input_snapshot_id
            ),
            "aborted because Composer vendor dependencies mutated during snapshot freeze window",
        ));
    }
    if let Some((msg, rationale)) = taint_msg {
        return Ok(aborted_verify_response(
            request.scope,
            75,
            "snapshot-guard",
            rationale.into(),
            "entire verification skipped due to concurrent edit",
            shell_checks,
            msg,
            frozen.input_snapshot_id,
            frozen.cow_backend,
            true,
            true,
            false,
            false,
            false,
            queue_wait_ms,
            started,
        ));
    }

    let target_cache = prepare_verify_target_cache_dir(&repo)?;
    let canon_target_dir = olem_proto::normalize_canon_path(target_cache.path());
    let effective_allow_network = request.allow_network || resolve_user_verify_allow_network();
    let mut sandbox_spec = build_sandbox_spec_with_network(
        &canon_root,
        &repo.common_dir,
        &snap_path,
        &canon_target_dir,
        &frozen.cow_backend,
        effective_allow_network,
        request.client_env.get("HOME").map(String::as_str),
    );
    sandbox_spec.client_env = request.client_env.clone();

    let (frozen, _verify_permit, plan_opt) = {
        let (r, s, req) = (canon_root.clone(), snap_path.clone(), request.clone());
        olem_proto::spawn_blocking_with_disk_io(move || {
            let plan = resolve_verify_plan_with_hashes(
                &r,
                &s,
                &req,
                effective_allow_network,
                Some(&frozen.file_hashes),
            );
            (frozen, _verify_permit, plan)
        })
        .await
        .context("verify planner panicked")?
    };
    let Some(mut plan) = plan_opt else {
        return Ok(aborted_verify_response(
            request.scope, 1, "unknown",
            "no supported toolchain manifest (Cargo.toml / package.json / pyproject.toml / go.mod / pom.xml / build.gradle / CMakeLists.txt) found".into(),
            "entire repository", shell_checks,
            "Unable to detect verification toolchain; provide explicit `commands`.".into(),
            frozen.input_snapshot_id, sandbox_spec.label,
            false, true, sandbox_spec.write_fenced, sandbox_spec.network_isolated, frozen.shared_dependencies.is_none(), queue_wait_ms, started,
        ));
    };
    let plan_id = hash_verify_plan_id(request.scope, &plan);
    if request.commands.is_empty() {
        shell_checks.extend(plan.commands.iter().map(|c| check_shell_syntax(c)));
    }

    let exec_dir = plan
        .work_subdir
        .as_ref()
        .map(|sub| snap_path.join(sub))
        .unwrap_or_else(|| snap_path.clone());
    let timeout_dur = verify_command_timeout();
    let overall_deadline = Instant::now() + timeout_dur;
    let mut combined_raw = String::new();
    let mut actual_executed_targets = Vec::new();
    let mut executed_spans = Vec::new();
    let mut log_clean_ns = 0u64;
    let baseline_exec_started = Instant::now();
    let explicit_cmds = !request.commands.is_empty();

    let mut all_passed = true;
    let mut commands_succeeded = true;
    let mut final_exit = 0i32;
    let executed_test_count: Option<usize>;
    let mut zero_tests_executed = false;
    let all_subplans_counted_nonzero: bool;
    let mut failed_diag_ctx: Option<(String, PathBuf, Vec<String>)> = None;
    let mut executed_subplans: Vec<ExecutedSubplan> = Vec::new();

    if explicit_cmds {
        (all_passed, final_exit) = run_command_sequence(
            &plan.commands,
            &sandbox_spec,
            &exec_dir,
            &snap_path,
            &canon_target_dir,
            overall_deadline,
            &mut combined_raw,
            &mut actual_executed_targets,
            &mut executed_spans,
            None,
            &mut log_clean_ns,
        )
        .await?;
        commands_succeeded = all_passed;
        let (cnt, trailing_zero_test_exit) =
            parse_explicit_commands_test_count(&executed_spans, &combined_raw);
        executed_test_count = cnt;
        let zero_test_exit = all_passed || trailing_zero_test_exit;
        if zero_test_exit && executed_test_count == Some(0) {
            all_passed = false;
            zero_tests_executed = true;
            if final_exit == 0 {
                final_exit = 68;
            }
            if plan.uncovered_scope.is_empty() {
                plan.uncovered_scope.push(
                    "explicit test command matched 0 test cases; automatic workspace test suite was not verified".into(),
                );
            }
            combined_raw.push_str(
                "\n[olem_verify] 0 test cases were executed; refusing to report behavioral verification PASS.\n",
            );
        } else {
            plan.uncovered_scope.push(
                "only explicit commands were executed; automatic workspace test suite was not run"
                    .into(),
            );
        }
        all_subplans_counted_nonzero = false;
    } else {
        let mut active_subplans = if plan.subplans.is_empty() {
            vec![VerifySubPlan {
                toolchain: plan.toolchain.clone(),
                commands: plan.commands.clone(),
                fallback_commands: plan.fallback_commands.clone(),
                fallback_uncovered: plan.fallback_uncovered.clone(),
                selection_rationale: plan.selection_rationale.clone(),
                uncovered_scope: plan.uncovered_scope.clone(),
                work_subdir: plan.work_subdir.clone(),
            }]
        } else {
            std::mem::take(&mut plan.subplans)
        };
        let mut any_count_known = false;
        let mut total_tests = 0usize;
        let mut all_nonzero = !active_subplans.is_empty();

        let total_subplans = active_subplans.len();
        for (sub_idx, sub) in active_subplans.iter_mut().enumerate() {
            if Instant::now() >= overall_deadline {
                all_passed = false;
                commands_succeeded = false;
                all_nonzero = false;
                if final_exit == 0 {
                    final_exit = 124;
                }
                for rem_sub in &active_subplans[sub_idx..total_subplans] {
                    plan.extra_uncovered.push(format!(
                        "{} test suite was not executed because verification timeout expired",
                        rem_sub.toolchain
                    ));
                }
                break;
            }
            let sub_exec_dir = sub
                .work_subdir
                .as_ref()
                .or(plan.work_subdir.as_ref())
                .map(|s| snap_path.join(s))
                .unwrap_or_else(|| snap_path.clone());
            let sub_out_start = combined_raw.len();
            let mut sub_targets = Vec::new();
            let (mut sub_passed, mut sub_exit) = run_command_sequence(
                &sub.commands,
                &sandbox_spec,
                &sub_exec_dir,
                &snap_path,
                &canon_target_dir,
                overall_deadline,
                &mut combined_raw,
                &mut sub_targets,
                &mut executed_spans,
                None,
                &mut log_clean_ns,
            )
            .await?;
            let mut sub_cnt =
                parse_executed_test_count(&sub.toolchain, &combined_raw[sub_out_start..]);
            let mut sub_zero_exit =
                sub_exit == 5 && matches!(sub.toolchain.as_str(), "pytest" | "unittest");

            if sub_passed && sub_cnt == Some(0) && !sub.fallback_commands.is_empty() {
                combined_raw.push_str("\n[olem_verify] Targeted affected filter executed 0 tests; escalating to package/workspace test targets...\n");
                let fb_start = combined_raw.len();
                (sub_passed, sub_exit) = run_command_sequence(
                    &sub.fallback_commands,
                    &sandbox_spec,
                    &sub_exec_dir,
                    &snap_path,
                    &canon_target_dir,
                    overall_deadline,
                    &mut combined_raw,
                    &mut sub_targets,
                    &mut executed_spans,
                    Some(&mut shell_checks),
                    &mut log_clean_ns,
                )
                .await?;
                sub.selection_rationale = format!(
                    "{} -> escalated to package/workspace targets after 0 isolated tests matched",
                    sub.selection_rationale
                );
                sub.uncovered_scope = std::mem::take(&mut sub.fallback_uncovered);
                sub_cnt = parse_executed_test_count(&sub.toolchain, &combined_raw[fb_start..]);
                sub_zero_exit =
                    sub_exit == 5 && matches!(sub.toolchain.as_str(), "pytest" | "unittest");
            }

            actual_executed_targets.extend(sub_targets.iter().cloned());
            executed_subplans.push(ExecutedSubplan {
                toolchain: sub.toolchain.clone(),
                work_subdir: sub.work_subdir.clone().or_else(|| plan.work_subdir.clone()),
                targets: sub_targets.clone(),
            });

            if (sub_passed || sub_zero_exit) && sub_cnt == Some(0) {
                all_passed = false;
                zero_tests_executed = true;
                all_nonzero = false;
                if final_exit == 0 {
                    final_exit = 68;
                }
                sub.uncovered_scope.push(format!(
                    "0 test cases executed in {} test command(s)",
                    sub.toolchain
                ));
                combined_raw.push_str("\n[olem_verify] 0 test cases were executed; refusing to report behavioral verification PASS.\n");
            } else if !sub_passed {
                all_passed = false;
                commands_succeeded = false;
                all_nonzero = false;
                if failed_diag_ctx.is_none() {
                    final_exit = if sub_exit != 0 { sub_exit } else { 1 };
                    failed_diag_ctx = Some((sub.toolchain.clone(), sub_exec_dir, sub_targets));
                }
            }

            match sub_cnt {
                Some(n) => {
                    any_count_known = true;
                    total_tests = total_tests.saturating_add(n);
                    if n == 0 {
                        all_nonzero = false;
                    }
                }
                None => {
                    all_nonzero = false;
                }
            }
        }

        all_subplans_counted_nonzero = all_nonzero;
        executed_test_count = any_count_known.then_some(total_tests);
        plan.selection_rationale = active_subplans
            .iter()
            .map(|s| s.selection_rationale.as_str())
            .collect::<Vec<_>>()
            .join("; ");
        let mut rebuilt_uncovered = Vec::new();
        let mut seen_uncov = HashSet::new();
        for item in active_subplans
            .iter()
            .flat_map(|s| s.uncovered_scope.iter())
            .chain(plan.extra_uncovered.iter())
        {
            if seen_uncov.insert(item.clone()) {
                rebuilt_uncovered.push(item.clone());
            }
        }
        if zero_tests_executed && rebuilt_uncovered.is_empty() {
            rebuilt_uncovered
                .push("0 test cases executed across discovered test command(s)".into());
        }
        plan.uncovered_scope = rebuilt_uncovered;
        plan.subplans = active_subplans;
    }
    let baseline_exec_ms = baseline_exec_started.elapsed().as_millis() as u64;

    let diagnostic_snapshot = if !all_passed && !zero_tests_executed && final_exit != 124 {
        let (diag_tc, diag_dir, diag_targets) = failed_diag_ctx
            .as_ref()
            .map(|(tc, dir, t)| (tc.as_str(), dir.as_path(), t.as_slice()))
            .unwrap_or((
                plan.toolchain.as_str(),
                exec_dir.as_path(),
                actual_executed_targets.as_slice(),
            ));
        Some(
            dap::capture_failure_diagnostic(
                &sandbox_spec,
                diag_dir,
                &canon_target_dir,
                diag_tc,
                &combined_raw,
                diag_targets,
            )
            .await,
        )
    } else {
        None
    };

    let (mut_tc, mut_targets, selected_mut_subdir) = select_mutation_subplan(
        &plan.toolchain,
        &actual_executed_targets,
        plan.work_subdir.as_deref(),
        &executed_subplans,
        &request.changed_files,
    );
    let mutation_changed_files: Vec<String> = match selected_mut_subdir {
        Some(sub) => {
            let prefix = format!(
                "{}/",
                sub.to_string_lossy().replace('\\', "/").trim_end_matches('/')
            );
            request
                .changed_files
                .iter()
                .filter_map(|p| {
                    let norm = p.replace('\\', "/");
                    norm.trim_start_matches("./")
                        .strip_prefix(&prefix)
                        .map(str::to_string)
                })
                .collect()
        }
        None => request.changed_files.clone(),
    };
    let mutation_orig_root = selected_mut_subdir
        .map(|sub| canon_root.join(sub))
        .unwrap_or_else(|| canon_root.clone());
    let mutation_exec_dir = selected_mut_subdir
        .map(|sub| snap_path.join(sub))
        .unwrap_or_else(|| exec_dir.clone());
    let mut_trigger = if all_passed {
        let mut sub_req = request.clone();
        sub_req.changed_files = mutation_changed_files.clone();
        mutation::resolve_mutation_trigger(&mutation_orig_root, &sub_req).or_else(|| {
            mutation::resolve_mutation_trigger(&canon_root, request).map(|(trig, filters)| {
                let adj_filters = match selected_mut_subdir {
                    Some(sub) => {
                        let prefix = format!(
                            "{}/",
                            sub.to_string_lossy().replace('\\', "/").trim_end_matches('/')
                        );
                        filters
                            .into_iter()
                            .filter_map(|f| {
                                let norm = f.replace('\\', "/");
                                norm.trim_start_matches("./")
                                    .strip_prefix(&prefix)
                                    .map(str::to_string)
                            })
                            .collect()
                    }
                    None => filters,
                };
                (trig, adj_filters)
            })
        })
    } else {
        None
    };
    let mutation_report = if let Some((trigger, core_filters)) = mut_trigger {
        mutation::run_mutation_testing(
            &mutation_orig_root,
            &repo.common_dir,
            &mutation_exec_dir,
            &canon_target_dir,
            &frozen.cow_backend,
            mut_tc,
            mut_targets,
            &mutation_changed_files,
            &core_filters,
            trigger,
            baseline_exec_ms,
            &sandbox_spec.client_env,
        )
        .await
        .ok()
    } else {
        None
    };

    drop(frozen.temp_dir);
    drop(_verify_permit);

    if let Some(reason) = frozen.shared_dependencies {
        let detail = format!(
            "node_modules uses live workspace dependencies ({reason}). Changes during verification can affect results."
        );
        olem_proto::log_daemon_event(
            "warn",
            "verify_shared_dependencies",
            &format!("snapshot={} {detail}", frozen.input_snapshot_id),
        );
        plan.uncovered_scope.push(detail);
    }
    let proc_t0 = Instant::now();
    let processed = process_output(
        store,
        "olem_verify",
        &combined_raw,
        Some("error FAILED panicked assertion timeout"),
    )
    .await?;
    let log_clean_ms = log_clean_ns / 1_000_000;
    let log_process_ms = log_clean_ms.saturating_add(proc_t0.elapsed().as_millis() as u64);
    let phase_timings = VerifyPhaseTimings {
        queue_wait_ms,
        pre_scan_ms,
        dep_check_ms: pre_dep_ms.saturating_add(post_dep_ms),
        dep_sync_ms: frozen.dep_sync_ms,
        snapshot_sync_ms: frozen.reg_sync_ms,
        hash_ms: frozen.hash_ms,
        post_scan_ms,
        command_ms: baseline_exec_ms.saturating_sub(log_clean_ms),
        log_process_ms,
        scanned_files: frozen.scanned_files,
        reused_files: frozen.reused_files,
        dep_scanned_files: frozen.dep_scanned_files,
        dep_reused_files: frozen.dep_reused_files,
        rehashed_bytes: frozen.rehashed_bytes,
        self_current_rss_bytes: current_process_live_rss_bytes(),
        peak_rss_bytes: current_process_peak_rss_bytes(),
    };
    let verified_scope = if !all_passed || zero_tests_executed {
        olem_proto::VerifiedCoverage::Uncovered
    } else if explicit_cmds {
        olem_proto::VerifiedCoverage::ExplicitCommands
    } else if plan.uncovered_scope.is_empty()
        && all_subplans_counted_nonzero
        && executed_test_count.is_some_and(|n| n > 0)
    {
        olem_proto::VerifiedCoverage::FullSuite
    } else {
        olem_proto::VerifiedCoverage::AffectedTargets
    };
    let verified_label = match verified_scope {
        olem_proto::VerifiedCoverage::FullSuite => "full_suite",
        olem_proto::VerifiedCoverage::AffectedTargets => "affected_targets",
        olem_proto::VerifiedCoverage::ExplicitCommands => "explicit_commands",
        olem_proto::VerifiedCoverage::Uncovered => "uncovered",
    };
    let banner = if all_passed {
        let coverage_note = if verified_scope == olem_proto::VerifiedCoverage::ExplicitCommands {
            "Only explicit command(s) executed; automatic workspace test suite was not run."
        } else if frozen.shared_dependencies.is_some() {
            "Tests used live node_modules. Dependency isolation was unavailable."
        } else if verified_scope == olem_proto::VerifiedCoverage::FullSuite {
            "Workspace changes verified; no need to re-run tests."
        } else {
            "Targeted affected tests passed (review `uncovered_scope` if public cross-module APIs changed)."
        };
        let tests_label = executed_test_count.map_or_else(|| "unknown".into(), |n| n.to_string());
        let mut_line = mutation_report
            .as_ref()
            .map(mutation::format_mutation_summary_line)
            .unwrap_or_default();
        format!(
            "[Verified PASS | scope={:?} | verified={verified_label} | tests={} | snapshot={} | sandbox={}] {}\n{mut_line}",
            request.scope, tests_label, frozen.input_snapshot_id, sandbox_spec.label, coverage_note
        )
    } else if zero_tests_executed {
        format!(
            "[Verified UNCOVERED | scope={:?} | verified=uncovered | tests=0 | snapshot={}] Command exited {}, but 0 tests executed; cannot certify PASS.\n",
            request.scope,
            frozen.input_snapshot_id,
            if commands_succeeded { 0 } else { final_exit }
        )
    } else {
        let diag_line = diagnostic_snapshot
            .as_ref()
            .map(dap::format_snapshot_summary_line)
            .unwrap_or_default();
        format!(
            "[Verified FAIL | scope={:?} | verified=uncovered | snapshot={} | exit={}]\n{diag_line}",
            request.scope, frozen.input_snapshot_id, final_exit
        )
    };

    Ok(VerifyResponse {
        passed: all_passed,
        commands_succeeded,
        exit_code: final_exit,
        scope: request.scope,
        verified_scope,
        toolchain: plan.toolchain,
        executed_targets: actual_executed_targets,
        executed_test_count,
        zero_tests_executed,
        selection_rationale: plan.selection_rationale,
        uncovered_scope: plan.uncovered_scope,
        shell_checks,
        raw_bytes: processed.raw_bytes,
        folded_bytes: processed.folded_bytes,
        output: format!("{banner}{}", processed.text),
        spill_id: processed.spill_id,
        input_snapshot_id: frozen.input_snapshot_id,
        plan_id,
        sandbox_backend: sandbox_spec.label,
        tainted_by_concurrent_edit: false,
        workspace_cloned: true,
        write_fenced: sandbox_spec.write_fenced,
        network_isolated: sandbox_spec.network_isolated,
        snapshot_isolated: frozen.shared_dependencies.is_none(),
        queue_wait_ms,
        duration_ms: started.elapsed().as_millis() as u64,
        diagnostic_snapshot,
        mutation_report,
        persistence_warning: None,
        phase_timings: Some(phase_timings),
    })
}

enum SnapshotBacking {
    Ephemeral(TempDirGuard),
    Persistent {
        work_dir: PathBuf,
        meta_dir: PathBuf,
        _lock: CacheLease,
    },
}

struct SnapshotTempDir {
    backing: SnapshotBacking,
    #[cfg_attr(not(unix), allow(dead_code))]
    restricted_dirs: Vec<PathBuf>,
}

impl SnapshotTempDir {
    fn path(&self) -> &Path {
        match &self.backing {
            SnapshotBacking::Ephemeral(t) => t.path(),
            SnapshotBacking::Persistent { work_dir, .. } => work_dir.as_path(),
        }
    }
}

impl Drop for SnapshotTempDir {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Restore owner rwx in shallowest-first order before TempDir::drop or next incremental sync
            // so read-only (0555/0500/0400) directories never cause cleanup EACCES or leaked temp dirs.
            for dir in &self.restricted_dirs {
                let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
            }
        }
        #[cfg(windows)]
        if let SnapshotBacking::Ephemeral(t) = &self.backing {
            // Clear FILE_ATTRIBUTE_READONLY on copied regular files before TempDir::drop removes them.
            make_tree_writable_for_remove(t.path());
        }
        if let SnapshotBacking::Persistent { meta_dir, .. } = &self.backing
            && let Some(mut meta) = read_cache_entry_meta(meta_dir)
        {
            meta.last_used_epoch_secs = current_epoch_secs().max(meta.last_used_epoch_secs);
            write_cache_entry_meta(meta_dir, &meta);
        }
    }
}

struct FrozenSnapshot {
    temp_dir: SnapshotTempDir,
    shared_dependencies: Option<&'static str>,
    input_snapshot_id: String,
    file_hashes: BTreeMap<String, String>,
    file_stamps: HashMap<String, FileStamp>,
    cow_backend: String,
    scanned_files: usize,
    reused_files: usize,
    dep_scanned_files: usize,
    dep_reused_files: usize,
    rehashed_bytes: u64,
    reg_sync_ms: u64,
    dep_sync_ms: u64,
    hash_ms: u64,
    /// Files captured outside the regular snapshot walk (git-tracked or explicitly expected paths
    /// under pruned dirs). The native watcher does not observe those dirs, so its "window clean"
    /// fast path cannot vouch for them and a full stamp re-scan is required.
    has_out_of_walk_files: bool,
    php_vendor_stamps: BTreeMap<String, String>,
}

fn resolve_verify_plan(
    orig_root: &Path,
    work_root: &Path,
    request: &VerifyRequest,
) -> Option<VerifyPlan> {
    resolve_verify_plan_with_net(orig_root, work_root, request, false)
}

fn resolve_verify_plan_with_net(
    orig_root: &Path,
    work_root: &Path,
    request: &VerifyRequest,
    allow_network: bool,
) -> Option<VerifyPlan> {
    resolve_verify_plan_with_hashes(orig_root, work_root, request, allow_network, None)
}

fn has_supported_verify_manifest(dir: &Path) -> bool {
    dir.join("Cargo.toml").is_file()
        || dir.join("package.json").is_file()
        || dir.join("pyproject.toml").is_file()
        || dir.join("pytest.ini").is_file()
        || dir.join("go.mod").is_file()
        || dir.join("pom.xml").is_file()
        || dir.join("build.gradle").is_file()
        || dir.join("build.gradle.kts").is_file()
        || dir.join("CMakeLists.txt").is_file()
        || dir.join("phpunit.xml").is_file()
        || dir.join("phpunit.xml.dist").is_file()
        || (dir.join("composer.json").is_file()
            && (dir.join("tests").is_dir()
                || dir.join("vendor/bin/phpunit").is_file()
                || dir.join("vendor/bin/pest").is_file()
                || composer_has_test_script(dir)))
}

fn enclosing_manifest_subdir(work_root: &Path, rel_file: &str) -> Option<String> {
    let norm = rel_file.replace('\\', "/");
    let trimmed = norm.trim_start_matches("./");
    let full = work_root.join(trimmed);
    let mut cur = full.parent();
    while let Some(dir) = cur {
        if dir == work_root {
            break;
        }
        if has_supported_verify_manifest(dir)
            && let Ok(rel) = dir.strip_prefix(work_root)
        {
            let s = rel.to_string_lossy().replace('\\', "/");
            if !s.is_empty() {
                return Some(s);
            }
        }
        cur = dir.parent();
    }
    None
}

#[derive(Debug, Clone)]
struct ExecutedSubplan {
    toolchain: String,
    work_subdir: Option<PathBuf>,
    targets: Vec<String>,
}

fn select_mutation_subplan<'a>(
    default_tc: &'a str,
    default_targets: &'a [String],
    default_subdir: Option<&'a Path>,
    executed_subplans: &'a [ExecutedSubplan],
    changed_files: &[String],
) -> (&'a str, &'a [String], Option<&'a Path>) {
    if executed_subplans.is_empty() {
        return (default_tc, default_targets, default_subdir);
    }
    if executed_subplans.len() == 1 {
        let s = &executed_subplans[0];
        return (
            s.toolchain.as_str(),
            s.targets.as_slice(),
            s.work_subdir.as_deref().or(default_subdir),
        );
    }
    if !changed_files.is_empty() {
        let mut best: Option<(usize, &'a ExecutedSubplan)> = None;
        for s in executed_subplans {
            let Some(ref sub) = s.work_subdir else {
                continue;
            };
            let prefix = format!(
                "{}/",
                sub.to_string_lossy().replace('\\', "/").trim_end_matches('/')
            );
            let hits = changed_files
                .iter()
                .filter(|cf| {
                    let norm = cf.replace('\\', "/");
                    norm.trim_start_matches("./").starts_with(&prefix)
                })
                .count();
            if hits > 0 && best.is_none_or(|(b_hits, _)| hits > b_hits) {
                best = Some((hits, s));
            }
        }
        if let Some((_, s)) = best {
            return (
                s.toolchain.as_str(),
                s.targets.as_slice(),
                s.work_subdir.as_deref(),
            );
        }
    }
    let (families, _) = classify_changed_file_families(changed_files);
    for s in executed_subplans {
        let fam = toolchain_language_family(&s.toolchain);
        if families.contains(fam) {
            return (
                s.toolchain.as_str(),
                s.targets.as_slice(),
                s.work_subdir.as_deref(),
            );
        }
    }
    if let Some(s) = executed_subplans.iter().find(|s| s.toolchain == "cargo") {
        return (
            s.toolchain.as_str(),
            s.targets.as_slice(),
            s.work_subdir.as_deref(),
        );
    }
    let s = &executed_subplans[0];
    (
        s.toolchain.as_str(),
        s.targets.as_slice(),
        s.work_subdir.as_deref(),
    )
}

fn toolchain_language_family(tc: &str) -> &'static str {
    match tc {
        "cargo" => "rust",
        "node" => "node",
        "pytest" | "unittest" => "python",
        "go" => "go",
        "maven" | "gradle" => "java",
        "ctest" | "make" => "cpp",
        "phpunit" | "pest" | "composer" | "php" => "php",
        _ => "other",
    }
}

fn classify_changed_file_families(changed_files: &[String]) -> (BTreeSet<&'static str>, bool) {
    let mut families = BTreeSet::new();
    let mut has_shared_or_unknown = false;
    for raw in changed_files {
        let norm = raw.replace('\\', "/");
        let base = norm.rsplit('/').next().unwrap_or(&norm);
        let ext = Path::new(base)
            .extension()
            .and_then(OsStr::to_str)
            .map(|e| e.to_ascii_lowercase());
        let fam = match (base, ext.as_deref()) {
            ("Cargo.toml" | "Cargo.lock" | "rust-toolchain.toml", _) | (_, Some("rs")) => {
                Some("rust")
            }
            (
                "package.json"
                | "package-lock.json"
                | "pnpm-lock.yaml"
                | "yarn.lock"
                | "bun.lockb"
                | "tsconfig.json",
                _,
            )
            | (
                _,
                Some("js" | "mjs" | "cjs" | "ts" | "mts" | "cts" | "jsx" | "tsx"),
            ) => Some("node"),
            (
                "pyproject.toml" | "pytest.ini" | "requirements.txt" | "setup.py" | "setup.cfg",
                _,
            )
            | (_, Some("py" | "pyi")) => Some("python"),
            ("go.mod" | "go.sum" | "go.work", _) | (_, Some("go")) => Some("go"),
            ("pom.xml" | "build.gradle" | "build.gradle.kts" | "settings.gradle", _)
            | (_, Some("java" | "kt" | "kts" | "groovy")) => Some("java"),
            ("CMakeLists.txt" | "CTestTestfile.cmake", _)
            | (_, Some("c" | "cc" | "cpp" | "cxx" | "h" | "hh" | "hpp" | "hxx")) => Some("cpp"),
            (
                "composer.json"
                | "composer.lock"
                | "phpunit.xml"
                | "phpunit.xml.dist"
                | "pest.php"
                | "phpstan.neon"
                | "phpstan.neon.dist"
                | "psalm.xml"
                | "psalm.xml.dist",
                _,
            )
            | (_, Some("php" | "phtml")) => Some("php"),
            _ => None,
        };
        if let Some(f) = fam {
            families.insert(f);
        } else {
            has_shared_or_unknown = true;
        }
    }
    (families, has_shared_or_unknown)
}

fn is_js_ts_test_rel_path(rel: &str) -> bool {
    let base = rel.rsplit('/').next().unwrap_or(rel);
    let Some(ext) = Path::new(base).extension().and_then(OsStr::to_str) else {
        return false;
    };
    if !matches!(
        ext,
        "js" | "mjs" | "cjs" | "ts" | "mts" | "cts" | "jsx" | "tsx"
    ) {
        return false;
    }
    let stem = &base[..base.len().saturating_sub(ext.len() + 1)];
    stem.ends_with(".test")
        || stem.ends_with(".spec")
        || stem.ends_with("_test")
        || stem.ends_with("_spec")
        || stem == "test"
        || stem.starts_with("test.")
        || stem.starts_with("test_")
        || stem.starts_with("test-")
        || rel.starts_with("test/")
        || rel.starts_with("tests/")
        || rel.starts_with("__tests__/")
        || rel.contains("/test/")
        || rel.contains("/tests/")
        || rel.contains("/__tests__/")
}

fn python_pytest_binary_available(orig_root: &Path, work_root: &Path) -> bool {
    for root in [work_root, orig_root] {
        for cand in [
            ".venv/bin/pytest",
            "venv/bin/pytest",
            ".venv/Scripts/pytest.exe",
            "venv/Scripts/pytest.exe",
        ] {
            if root.join(cand).is_file() {
                return true;
            }
        }
    }
    let Some(path_os) = std::env::var_os("PATH") else {
        return false;
    };
    let names: &[&str] = if cfg!(windows) {
        &["pytest.exe", "pytest.cmd", "pytest.bat", "pytest"]
    } else {
        &["pytest"]
    };
    std::env::split_paths(&path_os)
        .any(|dir| names.iter().any(|n| dir.join(n).is_file()))
}

fn detect_unexecuted_subprojects(work_root: &Path, rel_files: &[String]) -> Vec<String> {
    let root_node_has_workspaces = fs::read_to_string(work_root.join("package.json"))
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .is_some_and(|v| v.get("workspaces").is_some());
    let root_has_go_work = work_root.join("go.work").is_file();
    let root_has_pom = work_root.join("pom.xml").is_file();
    let root_has_gradle = work_root.join("settings.gradle").is_file()
        || work_root.join("settings.gradle.kts").is_file();

    let mut unexecuted = Vec::new();
    for rel in rel_files {
        let Some((dir, base)) = rel.rsplit_once('/') else {
            continue;
        };
        let depth = dir.split('/').count();
        if depth == 0 || depth > 3 {
            continue;
        }
        if dir.split('/').any(|seg| {
            matches!(
                seg,
                "fixtures"
                    | "fixture"
                    | "testdata"
                    | "examples"
                    | "example"
                    | "vendor"
                    | "third_party"
                    | "tests"
                    | "test"
                    | "benches"
            )
        }) {
            continue;
        }
        let dir_prefix = format!("{dir}/");
        match base {
            "package.json" if !root_node_has_workspaces => {
                let sub_path = work_root.join(dir);
                let has_script = node_package_has_test_script(&sub_path);
                let has_tests = rel_files.iter().any(|p| {
                    p.starts_with(&dir_prefix) && is_js_ts_test_rel_path(&p[dir_prefix.len()..])
                });
                if has_script || has_tests {
                    unexecuted.push(format!(
                        "subproject '{dir}/package.json' test suite was not executed by root runner"
                    ));
                }
            }
            "go.mod" if !root_has_go_work => {
                let has_tests = rel_files
                    .iter()
                    .any(|p| p.starts_with(&dir_prefix) && p.ends_with("_test.go"));
                if has_tests {
                    unexecuted.push(format!(
                        "subproject '{dir}/go.mod' test suite was not executed by root runner"
                    ));
                }
            }
            "pom.xml" if !root_has_pom => {
                let has_tests = rel_files.iter().any(|p| {
                    p.starts_with(&dir_prefix) && p.ends_with(".java") && p.contains("/test/")
                });
                if has_tests {
                    unexecuted.push(format!(
                        "subproject '{dir}/pom.xml' test suite was not executed by root runner"
                    ));
                }
            }
            "build.gradle" | "build.gradle.kts" if !root_has_gradle => {
                let has_tests = rel_files.iter().any(|p| {
                    p.starts_with(&dir_prefix)
                        && (p.ends_with(".java") || p.ends_with(".kt"))
                        && p.contains("/test/")
                });
                if has_tests {
                    unexecuted.push(format!(
                        "subproject '{rel}' test suite was not executed by root runner"
                    ));
                }
            }
            "composer.json" => {
                let sub_path = work_root.join(dir);
                let has_script = composer_has_test_script(&sub_path);
                let has_phpunit_cfg = sub_path.join("phpunit.xml").is_file()
                    || sub_path.join("phpunit.xml.dist").is_file();
                let has_tests = rel_files.iter().any(|p| {
                    p.starts_with(&dir_prefix) && is_php_test_rel_path(&p[dir_prefix.len()..])
                });
                if has_script || has_phpunit_cfg || has_tests {
                    unexecuted.push(format!(
                        "subproject '{dir}/composer.json' test suite was not executed by root runner"
                    ));
                }
            }
            _ => {}
        }
    }
    unexecuted
}

fn resolve_verify_plan_direct(
    orig_root: &Path,
    work_root: &Path,
    request: &VerifyRequest,
    allow_network: bool,
    file_hashes: Option<&BTreeMap<String, String>>,
) -> Option<VerifyPlan> {
    if !request.commands.is_empty() {
        return Some(VerifyPlan::simple(
            "custom-shell",
            request.commands.clone(),
            "explicit commands supplied by caller",
        ));
    }

    let rel_files = collect_verify_rel_files(work_root, file_hashes);
    let mut discovered: Vec<(&'static str, VerifySubPlan)> = Vec::new();
    let mut bare_node_fallback: Option<VerifySubPlan> = None;
    let mut bare_pyproject_fallback: Option<VerifySubPlan> = None;
    let mut bare_composer_fallback: Option<VerifySubPlan> = None;

    if work_root.join("Cargo.toml").is_file() {
        discovered.push((
            "rust",
            plan_cargo_verify(orig_root, work_root, request, file_hashes).into_subplan(),
        ));
    }

    if work_root.join("package.json").is_file() {
        let has_script = node_package_has_test_script(work_root);
        let has_js_tests = rel_files.iter().any(|p| is_js_ts_test_rel_path(p));
        let sub = plan_node_verify(work_root, request).into_subplan();
        if has_script || has_js_tests {
            discovered.push(("node", sub));
        } else {
            bare_node_fallback = Some(sub);
        }
    }

    let py_unittest_files = discover_python_unittest_files_from_list(&rel_files);
    let has_pytest_ini = work_root.join("pytest.ini").is_file();
    let has_pyproject = work_root.join("pyproject.toml").is_file();
    let pyproject_mentions_pytest = has_pyproject
        && fs::read_to_string(work_root.join("pyproject.toml"))
            .is_ok_and(|s| s.contains("pytest"));
    let has_conftest = rel_files
        .iter()
        .any(|p| p == "conftest.py" || p.ends_with("/conftest.py"));
    let pytest_avail = python_pytest_binary_available(orig_root, work_root);

    if has_pytest_ini || pyproject_mentions_pytest || (has_conftest && pytest_avail) {
        if pytest_avail || py_unittest_files.is_empty() {
            discovered.push(("python", plan_pytest_verify(work_root, request).into_subplan()));
        } else if let Some(p) =
            plan_python_unittest_verify_with_files(work_root, request, &py_unittest_files)
        {
            discovered.push(("python", p.into_subplan()));
        }
    } else if !py_unittest_files.is_empty() {
        if has_pyproject && pytest_avail {
            discovered.push(("python", plan_pytest_verify(work_root, request).into_subplan()));
        } else if let Some(p) =
            plan_python_unittest_verify_with_files(work_root, request, &py_unittest_files)
        {
            discovered.push(("python", p.into_subplan()));
        }
    } else if has_pyproject {
        bare_pyproject_fallback = Some(plan_pytest_verify(work_root, request).into_subplan());
    }

    if work_root.join("go.mod").is_file() {
        discovered.push(("go", plan_go_verify(request).into_subplan()));
    }
    if work_root.join("pom.xml").is_file() {
        discovered.push((
            "java",
            plan_maven_verify(work_root, request, allow_network).into_subplan(),
        ));
    } else if work_root.join("build.gradle").is_file()
        || work_root.join("build.gradle.kts").is_file()
    {
        discovered.push((
            "java",
            plan_gradle_verify(work_root, request, allow_network).into_subplan(),
        ));
    }
    if let Some(ctest_plan) = plan_ctest_verify(work_root) {
        discovered.push(("cpp", ctest_plan.into_subplan()));
    }
    let has_composer = work_root.join("composer.json").is_file();
    let has_phpunit_cfg =
        work_root.join("phpunit.xml").is_file() || work_root.join("phpunit.xml.dist").is_file();
    if has_composer || has_phpunit_cfg {
        let has_php_tests = rel_files.iter().any(|p| is_php_test_rel_path(p));
        let has_composer_script = has_composer && composer_has_test_script(work_root);
        let has_vendor_runner = php_local_runner(work_root, orig_root, "pest").is_some()
            || php_local_runner(work_root, orig_root, "phpunit").is_some();
        let sub = plan_php_verify(orig_root, work_root, request, &rel_files).into_subplan();
        if has_phpunit_cfg || has_composer_script || has_vendor_runner || has_php_tests {
            discovered.push(("php", sub));
        } else {
            bare_composer_fallback = Some(sub);
        }
    }

    if discovered.is_empty() {
        if let Some(node_fb) = bare_node_fallback {
            discovered.push(("node", node_fb));
        } else if let Some(py_fb) = bare_pyproject_fallback {
            discovered.push(("python", py_fb));
        } else if let Some(php_fb) = bare_composer_fallback {
            discovered.push(("php", php_fb));
        } else if let Some(mk_plan) = plan_makefile_verify(work_root) {
            discovered.push(("cpp", mk_plan.into_subplan()));
        }
    }

    if discovered.is_empty() {
        return None;
    }

    let mut extra_uncovered = detect_unexecuted_subprojects(work_root, &rel_files);

    let selected_subplans: Vec<VerifySubPlan> = if discovered.len() > 1
        && request.scope == VerifyScope::Affected
        && !request.changed_files.is_empty()
    {
        let (families, has_shared) = classify_changed_file_families(&request.changed_files);
        if !has_shared && !families.is_empty() && discovered.iter().any(|(f, _)| families.contains(f))
        {
            let mut active = Vec::new();
            for (fam, sub) in discovered {
                if families.contains(fam) {
                    active.push(sub);
                } else {
                    extra_uncovered.push(format!(
                        "{} test suite skipped in affected mode (no {fam} files in changed_files; run scope=\"full\" for complete polyglot coverage)",
                        sub.toolchain
                    ));
                }
            }
            active
        } else {
            discovered.into_iter().map(|(_, s)| s).collect()
        }
    } else {
        discovered.into_iter().map(|(_, s)| s).collect()
    };

    VerifyPlan::from_subplans(selected_subplans, extra_uncovered)
}

fn resolve_verify_plan_with_hashes(
    orig_root: &Path,
    work_root: &Path,
    request: &VerifyRequest,
    allow_network: bool,
    file_hashes: Option<&BTreeMap<String, String>>,
) -> Option<VerifyPlan> {
    if !request.commands.is_empty() || has_supported_verify_manifest(work_root) {
        return resolve_verify_plan_direct(
            orig_root,
            work_root,
            request,
            allow_network,
            file_hashes,
        );
    }

    // Container workspace drill-down: when root has no manifest, in affected mode prefer an
    // enclosing nested manifest subproject derived from `changed_files` (or a unique nested
    // manifest root). In `scope = full`, always plan ALL supported nested subprojects (plus any
    // loose Python unittest files outside them) even when `changed_files` is non-empty.
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    if request.scope == VerifyScope::Affected {
        for cf in &request.changed_files {
            if let Some(sub) = enclosing_manifest_subdir(work_root, cf) {
                *counts.entry(sub).or_insert(0) += 1;
            }
        }
    }

    let (chosen_sub, other_subs): (String, Vec<String>) = if !counts.is_empty() {
        let mut ranked: Vec<(String, usize)> = counts.into_iter().collect();
        ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let primary = ranked[0].0.clone();
        let others = ranked[1..].iter().map(|(s, _)| s.clone()).collect();
        (primary, others)
    } else {
        let nested: Vec<String> = olem_proto::discover_nested_manifest_roots(work_root)
            .into_iter()
            .filter(|(rel, _)| has_supported_verify_manifest(&work_root.join(rel)))
            .map(|(rel, _)| rel)
            .collect();
        if nested.len() == 1 && request.scope != VerifyScope::Full {
            (nested[0].clone(), Vec::new())
        } else if !nested.is_empty() {
            let mut multi_subplans = Vec::new();
            let mut extra_uncov = Vec::new();
            let rel_files = collect_verify_rel_files(work_root, file_hashes);
            for sub in &nested {
                let prefix = format!("{}/", sub.trim_end_matches('/'));
                let mut sub_req = request.clone();
                sub_req.changed_files = request
                    .changed_files
                    .iter()
                    .filter_map(|p| {
                        let norm = p.replace('\\', "/");
                        norm.trim_start_matches("./")
                            .strip_prefix(&prefix)
                            .map(str::to_string)
                    })
                    .collect();
                let sub_hashes: Option<BTreeMap<String, String>> = file_hashes.map(|map| {
                    map.iter()
                        .filter_map(|(k, v)| {
                            let norm = k.replace('\\', "/");
                            norm.trim_start_matches("./")
                                .strip_prefix(&prefix)
                                .map(|rest| (rest.to_string(), v.clone()))
                        })
                        .collect()
                });
                if let Some(mut sp) = resolve_verify_plan_direct(
                    &orig_root.join(sub),
                    &work_root.join(sub),
                    &sub_req,
                    allow_network,
                    sub_hashes.as_ref(),
                ) {
                    sp.set_work_subdir(PathBuf::from(sub));
                    if sp.subplans.is_empty() {
                        let mut one = sp.into_subplan();
                        one.selection_rationale =
                            format!("[subproject: {sub}/] {}", one.selection_rationale);
                        multi_subplans.push(one);
                    } else {
                        for mut one in sp.subplans {
                            one.selection_rationale =
                                format!("[subproject: {sub}/] {}", one.selection_rationale);
                            multi_subplans.push(one);
                        }
                        extra_uncov.extend(sp.extra_uncovered);
                    }
                }
            }
            let loose_py: Vec<String> = discover_python_unittest_files_from_list(&rel_files)
                .into_iter()
                .filter(|p| {
                    !nested
                        .iter()
                        .any(|sub| p.starts_with(&format!("{}/", sub.trim_end_matches('/'))))
                })
                .collect();
            let mut loose_req = request.clone();
            loose_req.changed_files = request
                .changed_files
                .iter()
                .filter(|p| {
                    let norm = p.replace('\\', "/");
                    let trimmed = norm.trim_start_matches("./");
                    !nested
                        .iter()
                        .any(|sub| trimmed.starts_with(&format!("{}/", sub.trim_end_matches('/'))))
                })
                .cloned()
                .collect();
            if let Some(py_plan) =
                plan_python_unittest_verify_with_files(work_root, &loose_req, &loose_py)
            {
                multi_subplans.push(py_plan.into_subplan());
            }
            if let Some(plan) = VerifyPlan::from_subplans(multi_subplans, extra_uncov) {
                return Some(plan);
            }
            return plan_cpp_verify(work_root)
                .or_else(|| plan_python_unittest_verify(work_root, request));
        } else {
            return plan_cpp_verify(work_root)
                .or_else(|| plan_python_unittest_verify(work_root, request));
        }
    };

    let prefix = format!("{}/", chosen_sub.trim_end_matches('/'));
    let mut sub_req = request.clone();
    sub_req.changed_files = request
        .changed_files
        .iter()
        .filter_map(|p| {
            let norm = p.replace('\\', "/");
            norm.trim_start_matches("./")
                .strip_prefix(&prefix)
                .map(str::to_string)
        })
        .collect();
    let sub_hashes: Option<BTreeMap<String, String>> = file_hashes.map(|map| {
        map.iter()
            .filter_map(|(k, v)| {
                let norm = k.replace('\\', "/");
                norm.trim_start_matches("./")
                    .strip_prefix(&prefix)
                    .map(|rest| (rest.to_string(), v.clone()))
            })
            .collect()
    });

    let mut plan = resolve_verify_plan_direct(
        &orig_root.join(&chosen_sub),
        &work_root.join(&chosen_sub),
        &sub_req,
        allow_network,
        sub_hashes.as_ref(),
    )?;
    plan.set_work_subdir(PathBuf::from(&chosen_sub));
    plan.selection_rationale = format!("[subproject: {chosen_sub}/] {}", plan.selection_rationale);
    for other in other_subs {
        plan.push_extra_uncovered(format!(
            "changed files in sibling subproject '{other}/' were not covered by single-toolchain run in '{chosen_sub}/'"
        ));
    }
    Some(plan)
}

const PYTHON_UNITTEST_RUNNER_SCRIPT: &str = concat!(
    "import importlib.util,os,sys,unittest\n",
    "root=os.getcwd()\n",
    "for d in (os.path.join(root,'src'),root):\n",
    "  if os.path.isdir(d) and d not in sys.path: sys.path.insert(0,d)\n",
    "loader=unittest.defaultTestLoader\n",
    "seen,suite=set(),unittest.TestSuite()\n",
    "def add(it):\n",
    "  if isinstance(it,unittest.TestSuite):\n",
    "    for s in it: add(s)\n",
    "  else:\n",
    "    i=it.id()\n",
    "    if i not in seen: seen.add(i); suite.addTest(it)\n",
    "def load_err(rel,exc):\n",
    "  def _boom(): raise exc\n",
    "  _boom.__name__=f'load_{rel}'\n",
    "  return unittest.FunctionTestCase(_boom)\n",
    "args=sys.argv[1:]\n",
    "if len(args)==2 and args[0]=='--targets-file':\n",
    "  with open(args[1],'r',encoding='utf-8') as _tf: args=[l.strip() for l in _tf if l.strip()]\n",
    "for idx,rel in enumerate(args):\n",
    "  ap=os.path.abspath(rel)\n",
    "  no_ext=os.path.splitext(os.path.normpath(rel))[0]\n",
    "  parts=[p for p in no_ext.replace('\\\\','/').split('/') if p and p!='.']\n",
    "  can_pkg=bool(parts) and all(p.isidentifier() for p in parts) and all(os.path.isfile(os.path.join(root,*parts[:i],'__init__.py')) for i in range(1,len(parts)))\n",
    "  if can_pkg:\n",
    "    add(loader.loadTestsFromName('.'.join(parts)))\n",
    "  else:\n",
    "    par=os.path.dirname(ap)\n",
    "    added=bool(par) and par not in sys.path\n",
    "    if added: sys.path.insert(0,par)\n",
    "    try:\n",
    "      mn=f'_olem_ut_{idx}_'+'_'.join(parts)\n",
    "      sp=importlib.util.spec_from_file_location(mn,ap)\n",
    "      if sp is None or sp.loader is None: raise ImportError(f'cannot load {rel}')\n",
    "      m=importlib.util.module_from_spec(sp); sys.modules[mn]=m; sp.loader.exec_module(m)\n",
    "      add(loader.loadTestsFromModule(m))\n",
    "    except Exception as exc:\n",
    "      add(load_err(rel,exc))\n",
    "    finally:\n",
    "      if added and par in sys.path: sys.path.remove(par)\n",
    "res=unittest.TextTestRunner(verbosity=2).run(suite)\n",
    "sys.exit(0 if res.wasSuccessful() else 1)\n",
);

fn is_python_unittest_filename(name: &str) -> bool {
    name.ends_with(".py")
        && !matches!(name, "__init__.py" | "conftest.py" | "setup.py")
        && (name.starts_with("test") || name.ends_with("_test.py"))
}

fn collect_verify_rel_files(
    work_root: &Path,
    file_hashes: Option<&BTreeMap<String, String>>,
) -> Vec<String> {
    if let Some(hashes) = file_hashes {
        return hashes.keys().map(|k| k.replace('\\', "/")).collect();
    }
    let mut found = BTreeSet::new();
    let root_buf = work_root.to_path_buf();
    let has_root_gi = olem_proto::root_has_gitignore_coverage(work_root);
    let extra_ignore = Arc::new(olem_proto::load_workspace_ignore_config(work_root));
    let extra_patterns = olem_graph::build_extra_ignore_matcher(work_root, &extra_ignore);
    let mut walker = WalkBuilder::new(work_root);
    walker
        .hidden(true)
        .require_git(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .ignore(true)
        .max_depth(Some(8));
    if let Some(g) = olem_proto::resolve_global_gitignore() {
        let _ = walker.add_ignore(g);
    }
    walker.filter_entry(move |e| {
        if e.depth() == 0 {
            return true;
        }
        let is_dir = e.file_type().is_some_and(|ft| ft.is_dir());
        if let Some(ref pat_gi) = extra_patterns
            && pat_gi.matched(e.path(), is_dir).is_ignore()
        {
            return false;
        }
        let name = e.file_name().to_string_lossy();
        if is_dir && name.as_ref() == "site-packages" {
            return false;
        }
        !olem_proto::should_prune_walk_entry(
            &root_buf,
            e.path(),
            name.as_ref(),
            is_dir,
            &root_buf,
            has_root_gi,
            Some(&extra_ignore),
        )
    });
    for entry in walker.build().flatten() {
        if !entry.file_type().is_some_and(|ft| ft.is_file()) {
            continue;
        }
        if let Ok(rel) = entry.path().strip_prefix(work_root) {
            let norm = rel.to_string_lossy().replace('\\', "/");
            if !norm.is_empty() {
                found.insert(norm);
            }
        }
    }
    found.into_iter().collect()
}

fn discover_python_unittest_files_from_list(rel_files: &[String]) -> Vec<String> {
    rel_files
        .iter()
        .filter(|rel| {
            let fname = rel.rsplit('/').next().unwrap_or(rel.as_str());
            is_python_unittest_filename(fname)
        })
        .cloned()
        .collect()
}

fn discover_python_unittest_files(work_root: &Path) -> Vec<String> {
    let rel_files = collect_verify_rel_files(work_root, None);
    discover_python_unittest_files_from_list(&rel_files)
}

fn collect_python_affected_tests_in(
    work_root: &Path,
    changed_files: &[String],
    discovered: Option<&[String]>,
) -> BTreeSet<String> {
    let disc_set: Option<HashSet<&str>> =
        discovered.map(|d| d.iter().map(String::as_str).collect());
    let matches_file = |cand: &str| -> bool {
        match &disc_set {
            Some(set) => set.contains(cand),
            None => work_root.join(cand).is_file(),
        }
    };
    let mut targets = BTreeSet::new();
    for f in changed_files {
        let norm = f.replace('\\', "/").trim_start_matches("./").to_string();
        if !norm.ends_with(".py") {
            continue;
        }
        let p = Path::new(&norm);
        let base = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if is_python_unittest_filename(base) && matches_file(&norm) {
            targets.insert(norm);
            continue;
        }
        let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        if stem.is_empty() || stem == "__init__" {
            continue;
        }
        let parent = p.parent().and_then(|d| d.to_str()).unwrap_or("");
        let stripped = parent.strip_prefix("src/").unwrap_or(parent);
        let dirs = ["", "tests", parent, &format!("tests/{stripped}")];
        for dir in dirs {
            if dir == "tests/" {
                continue;
            }
            let cands = if dir.is_empty() {
                [
                    format!("test_{stem}.py"),
                    format!("{stem}_test.py"),
                    format!("test{stem}.py"),
                ]
            } else {
                [
                    format!("{dir}/test_{stem}.py"),
                    format!("{dir}/{stem}_test.py"),
                    format!("{dir}/test{stem}.py"),
                ]
            };
            for cand in cands {
                if matches_file(&cand) {
                    targets.insert(cand);
                }
            }
        }
        if let Some(disc) = discovered {
            let t1 = format!("test_{stem}.py");
            let t2 = format!("{stem}_test.py");
            for d in disc {
                if Path::new(d)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|b| b == t1 || b == t2)
                {
                    targets.insert(d.clone());
                }
            }
        }
    }
    targets
}

fn collect_python_affected_tests(work_root: &Path, changed_files: &[String]) -> BTreeSet<String> {
    collect_python_affected_tests_in(work_root, changed_files, None)
}

const UNITTEST_INLINE_MAX_FILES: usize = 64;
const UNITTEST_INLINE_MAX_BYTES: usize = 4096;

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn build_python_unittest_command(py: &str, files: &[String]) -> String {
    let b64 = encode_base64(PYTHON_UNITTEST_RUNNER_SCRIPT.as_bytes());
    let script_arg = format!(
        "\"import base64;exec(compile(base64.b64decode('{b64}'),'<olem-unittest>','exec'),{{'__name__':'__main__'}})\""
    );
    let approx_bytes: usize = files.iter().map(|f| f.len() + 3).sum();
    if files.len() > UNITTEST_INLINE_MAX_FILES || approx_bytes > UNITTEST_INLINE_MAX_BYTES {
        let mut h = blake3::Hasher::new();
        for f in files {
            h.update(f.as_bytes());
            h.update(b"\n");
        }
        let list_path = std::env::temp_dir().join(format!(
            "olem-unittest-targets-{}.txt",
            &h.finalize().to_hex()[..16]
        ));
        let body = files.join("\n");
        if write_bytes_atomic(&list_path, body.as_bytes()).is_ok() {
            return format!(
                "{py} -B -c {script_arg} --targets-file {}",
                dap::quote_shell_arg(&list_path.to_string_lossy())
            );
        }
    }
    let file_args: Vec<String> = files.iter().map(|t| dap::quote_shell_arg(t)).collect();
    format!("{py} -B -c {script_arg} {}", file_args.join(" "))
}

fn plan_pytest_verify(work_root: &Path, request: &VerifyRequest) -> VerifyPlan {
    if request.scope == VerifyScope::Affected && !request.changed_files.is_empty() {
        let targets = collect_python_affected_tests(work_root, &request.changed_files);
        if !targets.is_empty() {
            let args: Vec<String> = targets.iter().map(|t| dap::quote_shell_arg(t)).collect();
            let mut plan = VerifyPlan::with_fallback(
                "pytest",
                vec![format!("pytest -q {}", args.join(" "))],
                vec!["pytest -q".into()],
                format!(
                    "detected Python project; running pytest for {} affected test file(s)",
                    targets.len()
                ),
            );
            plan.uncovered_scope.push(
                "other pytest files outside affected selection were not verified (run scope=\"full\" for complete coverage)".into(),
            );
            return plan;
        }
    }
    VerifyPlan::simple(
        "pytest",
        vec!["pytest -q".into()],
        "detected Python test project; running pytest",
    )
}

fn plan_python_unittest_verify(work_root: &Path, request: &VerifyRequest) -> Option<VerifyPlan> {
    let discovered = discover_python_unittest_files(work_root);
    plan_python_unittest_verify_with_files(work_root, request, &discovered)
}

fn plan_python_unittest_verify_with_files(
    work_root: &Path,
    request: &VerifyRequest,
    discovered: &[String],
) -> Option<VerifyPlan> {
    if discovered.is_empty() {
        return None;
    }
    #[cfg(windows)]
    let py = "python";
    #[cfg(not(windows))]
    let py = "python3";
    let full_cmd = build_python_unittest_command(py, discovered);
    if request.scope == VerifyScope::Affected && !request.changed_files.is_empty() {
        let targets: Vec<String> =
            collect_python_affected_tests_in(work_root, &request.changed_files, Some(discovered))
                .into_iter()
                .collect();
        if !targets.is_empty() {
            let mut plan = VerifyPlan::with_fallback(
                "unittest",
                vec![build_python_unittest_command(py, &targets)],
                vec![full_cmd],
                format!(
                    "detected Python unittest files; running {} affected test file(s)",
                    targets.len()
                ),
            );
            if targets.len() < discovered.len() {
                plan.uncovered_scope.push(format!(
                    "{} other Python unittest file(s) outside affected selection (run scope=\"full\" for complete coverage)",
                    discovered.len() - targets.len()
                ));
            }
            return Some(plan);
        }
    }
    Some(VerifyPlan::simple(
        "unittest",
        vec![full_cmd],
        format!(
            "detected {} Python unittest file(s) across test*.py and *_test.py",
            discovered.len()
        ),
    ))
}

fn find_matching_java_test_stems(work_root: &Path, changed_files: &[String]) -> Vec<String> {
    let mut wanted = BTreeSet::new();
    for f in changed_files {
        let norm = f.replace('\\', "/");
        if !norm.ends_with(".java") {
            continue;
        }
        let Some(stem) = Path::new(&norm)
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        if stem.ends_with("Test") || stem.ends_with("Tests") || stem.ends_with("IT") {
            wanted.insert(stem.to_string());
        } else {
            for base in
                std::iter::once(stem).chain(stem.strip_suffix("Impl").filter(|b| !b.is_empty()))
            {
                wanted.insert(format!("{base}Test"));
                wanted.insert(format!("{base}Tests"));
            }
        }
    }
    if wanted.is_empty() {
        return Vec::new();
    }
    let mut found = BTreeSet::new();
    let root_buf = work_root.to_path_buf();
    let has_root_gi = olem_proto::root_has_gitignore_coverage(work_root);
    let extra_ignore = Arc::new(olem_proto::load_workspace_ignore_config(work_root));
    let extra_patterns = olem_graph::build_extra_ignore_matcher(work_root, &extra_ignore);
    let mut walker = WalkBuilder::new(work_root);
    walker
        .hidden(true)
        .require_git(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .ignore(true)
        .max_depth(Some(12));
    if let Some(g) = olem_proto::resolve_global_gitignore() {
        let _ = walker.add_ignore(g);
    }
    walker.filter_entry(move |e| {
        if e.depth() == 0 {
            return true;
        }
        let is_dir = e.file_type().is_some_and(|ft| ft.is_dir());
        if let Some(ref pat_gi) = extra_patterns
            && pat_gi.matched(e.path(), is_dir).is_ignore()
        {
            return false;
        }
        let name = e.file_name().to_string_lossy();
        !olem_proto::should_prune_walk_entry(
            &root_buf,
            e.path(),
            name.as_ref(),
            is_dir,
            &root_buf,
            has_root_gi,
            Some(&extra_ignore),
        )
    });
    for entry in walker.build().flatten() {
        let p = entry.path();
        if p.is_file()
            && p.extension().and_then(OsStr::to_str) == Some("java")
            && let Some(stem) = p.file_stem().and_then(OsStr::to_str)
            && wanted.contains(stem)
        {
            found.insert(stem.to_string());
        }
    }
    found.into_iter().collect()
}

fn plan_maven_verify(work_root: &Path, request: &VerifyRequest, allow_network: bool) -> VerifyPlan {
    let runner = if cfg!(windows) {
        if work_root.join("mvnw.cmd").is_file() {
            r".\mvnw.cmd"
        } else {
            "mvn"
        }
    } else if work_root.join("mvnw").is_file() {
        "./mvnw"
    } else {
        "mvn"
    };
    let net_flag = if allow_network { "" } else { " -o" };
    let full_cmd = format!("{runner} -B{net_flag} test");
    if request.scope == VerifyScope::Affected && !request.changed_files.is_empty() {
        let matched = find_matching_java_test_stems(work_root, &request.changed_files);
        if !matched.is_empty() {
            let targeted = format!(
                "{runner} -B{net_flag} test {} -Dsurefire.failIfNoSpecifiedTests=false",
                dap::quote_shell_arg(&format!("-Dtest={}", matched.join(",")))
            );
            let mut plan = VerifyPlan::with_fallback(
                "maven",
                vec![targeted],
                vec![full_cmd],
                format!(
                    "detected Maven project; running targeted Surefire test(s) for {} matched class(es)",
                    matched.len()
                ),
            );
            plan.uncovered_scope.push(
                "other Maven test classes outside affected selection were not verified (run scope=\"full\" for complete coverage)".into(),
            );
            return plan;
        }
    }
    VerifyPlan::simple(
        "maven",
        vec![full_cmd],
        "detected Maven project (pom.xml); running mvn test",
    )
}

fn plan_gradle_verify(
    work_root: &Path,
    request: &VerifyRequest,
    allow_network: bool,
) -> VerifyPlan {
    let runner = if cfg!(windows) {
        if work_root.join("gradlew.bat").is_file() {
            r".\gradlew.bat"
        } else {
            "gradle"
        }
    } else if work_root.join("gradlew").is_file() {
        "./gradlew"
    } else {
        "gradle"
    };
    let root_hash = blake3::hash(work_root.to_string_lossy().as_bytes())
        .to_hex()
        .to_string();
    let proj_cache = std::env::temp_dir().join(format!("olem-gradle-proj-{}", &root_hash[..12]));
    let net_flag = if allow_network { "" } else { " --offline" };
    let base_flags = format!(
        "--no-daemon --console=plain{net_flag} --project-cache-dir {}",
        dap::quote_shell_arg(&proj_cache.to_string_lossy())
    );
    let full_cmd = format!("{runner} {base_flags} test");
    if request.scope == VerifyScope::Affected && !request.changed_files.is_empty() {
        let matched = find_matching_java_test_stems(work_root, &request.changed_files);
        if !matched.is_empty() {
            let filters: Vec<String> = matched
                .iter()
                .map(|m| format!("--tests {}", dap::quote_shell_arg(&format!("*{m}"))))
                .collect();
            let mut plan = VerifyPlan::with_fallback(
                "gradle",
                vec![format!("{runner} {base_flags} test {}", filters.join(" "))],
                vec![full_cmd],
                format!(
                    "detected Gradle project; running targeted tests for {} matched class(es)",
                    matched.len()
                ),
            );
            plan.uncovered_scope.push(
                "other Gradle test classes outside affected selection were not verified (run scope=\"full\" for complete coverage)".into(),
            );
            return plan;
        }
    }
    VerifyPlan::simple(
        "gradle",
        vec![full_cmd],
        "detected Gradle project; running gradle test (--no-daemon)",
    )
}

fn plan_ctest_verify(work_root: &Path) -> Option<VerifyPlan> {
    if work_root.join("build/CTestTestfile.cmake").is_file() {
        return Some(VerifyPlan::simple(
            "ctest",
            vec!["ctest --test-dir build --output-on-failure".into()],
            "detected CMake/CTest build directory; running ctest",
        ));
    }
    if work_root.join("CTestTestfile.cmake").is_file() {
        return Some(VerifyPlan::simple(
            "ctest",
            vec!["ctest --output-on-failure".into()],
            "detected CTestTestfile.cmake; running ctest",
        ));
    }
    if work_root.join("CMakeLists.txt").is_file() && work_root.join("build").is_dir() {
        return Some(VerifyPlan::simple(
            "ctest",
            vec!["cmake --build build && ctest --test-dir build --output-on-failure".into()],
            "detected CMakeLists.txt with build/; building and running ctest",
        ));
    }
    None
}

fn plan_makefile_verify(work_root: &Path) -> Option<VerifyPlan> {
    if fs::read_to_string(work_root.join("Makefile"))
        .is_ok_and(|t| t.starts_with("test:") || t.contains("\ntest:"))
    {
        return Some(VerifyPlan::simple(
            "make",
            vec!["make test".into()],
            "detected Makefile `test:` target; running make test",
        ));
    }
    None
}

fn plan_cpp_verify(work_root: &Path) -> Option<VerifyPlan> {
    plan_ctest_verify(work_root).or_else(|| plan_makefile_verify(work_root))
}

fn plan_go_verify(request: &VerifyRequest) -> VerifyPlan {
    if request.scope == VerifyScope::Full {
        return VerifyPlan::simple(
            "go",
            vec!["go test ./...".into()],
            "detected Go module; running full go test ./...",
        );
    }
    let dirs: BTreeSet<String> = request
        .changed_files
        .iter()
        .map(|f| f.replace('\\', "/"))
        .filter(|n| n.ends_with(".go"))
        .map(|n| {
            Path::new(&n)
                .parent()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default()
        })
        .collect();
    if dirs.is_empty() {
        return VerifyPlan::simple(
            "go",
            vec!["go test ./...".into()],
            "detected Go module; running go test ./...",
        );
    }
    let commands: Vec<String> = dirs
        .iter()
        .map(|d| {
            if d.is_empty() || d == "." {
                "go test .".into()
            } else {
                format!("go test {}", dap::quote_shell_arg(&format!("./{d}")))
            }
        })
        .collect();
    let n = commands.len();
    let mut plan = VerifyPlan::with_fallback(
        "go",
        commands,
        vec!["go test ./...".into()],
        format!("detected Go module; running go test for {n} changed package dir(s)"),
    );
    plan.uncovered_scope.push(
        "other Go packages outside changed directories were not verified (run scope=\"full\" for complete coverage)".into(),
    );
    plan
}

fn parse_go_test_count(raw_output: &str) -> Option<usize> {
    let (mut pkg_lines, mut all_empty) = (0usize, true);
    for t in raw_output.lines().map(str::trim_start) {
        if !["ok", "?", "FAIL"].iter().any(|p| {
            t.strip_prefix(p)
                .is_some_and(|r| r.starts_with(char::is_whitespace))
        }) {
            continue;
        }
        pkg_lines += 1;
        if !(t.contains("[no test files]") || t.contains("[no tests to run]")) {
            all_empty = false;
        }
    }
    (pkg_lines > 0 && all_empty).then_some(0)
}

fn resolve_user_verify_allow_network() -> bool {
    if let Ok(raw) = std::env::var("OLEM_VERIFY_ALLOW_NETWORK") {
        match raw.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => return true,
            "0" | "false" | "no" | "off" => return false,
            _ => {}
        }
    }
    // Read ONLY from user-global `~/.config/olem/config.toml` (outside model-editable worktrees!)
    let candidates = olem_proto::user_config_candidates();
    for cfg_path in candidates {
        let Ok(raw) = fs::read_to_string(&cfg_path) else {
            continue;
        };
        let mut in_verify = false;
        for line in raw.lines() {
            let t = line.split('#').next().unwrap_or("").trim();
            if t.starts_with('[') && t.ends_with(']') {
                in_verify = t[1..t.len() - 1].trim() == "verify";
                continue;
            }
            if in_verify
                && let Some((k, v)) = t.split_once('=')
                && k.trim() == "allow_network"
            {
                let val = v.trim().trim_matches(['"', '\'']);
                return val.eq_ignore_ascii_case("true") || val == "1";
            }
        }
    }
    false
}

fn hash_verify_plan_id(scope: VerifyScope, plan: &VerifyPlan) -> String {
    let mut h = blake3::Hasher::new();
    h.update(format!("scope:{scope:?}\0toolchain:{}\0", plan.toolchain).as_bytes());
    if let Some(ref sub) = plan.work_subdir {
        h.update(b"subdir:");
        h.update(sub.to_string_lossy().as_bytes());
        h.update(&[0]);
    }
    for (tag, list) in [
        (b"cmd:".as_slice(), &plan.commands),
        (b"fb:".as_slice(), &plan.fallback_commands),
    ] {
        for item in list {
            h.update(tag);
            h.update(item.as_bytes());
            h.update(&[0]);
        }
    }
    format!("plan-{}", &h.finalize().to_hex()[..16])
}

pub fn compute_verify_plan_id(
    orig_root: &Path,
    work_root: &Path,
    request: &VerifyRequest,
) -> Option<String> {
    let canon_orig = olem_proto::normalize_canon_path(orig_root);
    let canon_work = olem_proto::normalize_canon_path(work_root);
    Some(hash_verify_plan_id(
        request.scope,
        &resolve_verify_plan(&canon_orig, &canon_work, request)?,
    ))
}

#[derive(Clone)]
pub(crate) struct SandboxSpec {
    seatbelt_profile: Option<String>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    linux_writable_dirs: Vec<PathBuf>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    linux_extra_read_dirs: Vec<PathBuf>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    linux_target_dir: PathBuf,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    linux_landlock_abi: i32,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    isolated_tmpdir: Option<PathBuf>,
    write_fenced: bool,
    network_isolated: bool,
    label: String,
    pub(crate) client_env: BTreeMap<String, String>,
}

pub(crate) struct CommandRunResult {
    pub(crate) passed: bool,
    pub(crate) exit_code: i32,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
    pub(crate) timed_out: bool,
}

#[cfg(target_os = "macos")]
fn escape_sbpl_string(p: &Path) -> String {
    p.to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}

#[cfg(target_os = "macos")]
fn path_raw_and_canon(p: &Path) -> Vec<PathBuf> {
    let canon = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    if canon == p {
        vec![p.to_path_buf()]
    } else {
        vec![p.to_path_buf(), canon]
    }
}

#[cfg(target_os = "macos")]
fn discover_all_repo_worktree_roots(orig_root: &Path, common_dir: &Path) -> Vec<PathBuf> {
    let mut roots = BTreeSet::from([orig_root.to_path_buf()]);
    if common_dir.file_name().and_then(|s| s.to_str()) == Some(".git")
        && let Some(main_root) = common_dir.parent()
    {
        roots.insert(fs::canonicalize(main_root).unwrap_or_else(|_| main_root.to_path_buf()));
    }
    if let Ok(entries) = fs::read_dir(common_dir.join("worktrees")) {
        for entry in entries.flatten() {
            if let Ok(raw) = fs::read_to_string(entry.path().join("gitdir"))
                && let Some(wt_root) = Path::new(raw.trim()).parent()
                && wt_root.exists()
            {
                roots.insert(fs::canonicalize(wt_root).unwrap_or_else(|_| wt_root.to_path_buf()));
            }
        }
    }
    roots.into_iter().collect()
}

#[cfg(target_os = "macos")]
fn collect_macos_home_variants(extra_home: Option<&str>) -> Vec<PathBuf> {
    let mut raw_homes = Vec::new();
    if let Ok(h) = std::env::var("HOME")
        && !h.trim().is_empty()
    {
        raw_homes.push(PathBuf::from(h));
    }
    if let Some(eh) = extra_home
        && !eh.trim().is_empty()
    {
        raw_homes.push(PathBuf::from(eh));
    }
    // Query OS account `pw_dir` so spoofing or stripping `HOME` cannot bypass `$HOME` fences.
    unsafe {
        let pw = libc::getpwuid(libc::getuid());
        if !pw.is_null()
            && !(*pw).pw_dir.is_null()
            && let Ok(s) = std::ffi::CStr::from_ptr((*pw).pw_dir).to_str()
            && !s.trim().is_empty()
        {
            raw_homes.push(PathBuf::from(s));
        }
    }
    let mut out = Vec::new();
    let mut push_u = |p: PathBuf| {
        if p != Path::new("/") && !out.contains(&p) {
            out.push(p);
        }
    };
    for hp in raw_homes {
        for cand in path_raw_and_canon(&hp) {
            if let Ok(rel) = cand.strip_prefix("/") {
                let firm = Path::new("/System/Volumes/Data").join(rel);
                if firm.exists() {
                    push_u(firm);
                }
            }
            push_u(cand);
        }
    }
    out
}

#[cfg(target_os = "macos")]
fn append_ancestor_metadata_allows(clauses: &mut String, target: &Path, home: &Path) {
    for p in path_raw_and_canon(target) {
        let mut cur = p.starts_with(home).then_some(p.as_path());
        while let Some(anc) = cur {
            if !anc.starts_with(home) {
                break;
            }
            clauses.push_str(&format!(
                "(allow file-read-metadata (literal \"{}\")) ",
                escape_sbpl_string(anc)
            ));
            if anc == home {
                break;
            }
            cur = anc.parent();
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
const HOME_TOOL_READ_DIRS: &[&str] = &[
    ".rustup",
    ".cargo/bin",
    ".cargo/registry",
    ".cargo/git",
    ".cargo/.package-cache",
    ".cargo/.package-cache-mutate",
    ".nvm",
    ".fnm",
    ".volta",
    ".bun",
    ".pyenv",
    ".rbenv",
    ".sdkman",
    ".asdf",
    ".mise",
    ".local/bin",
    ".local/lib",
    ".local/share/uv",
    ".local/share/mise",
    "go/pkg",
    "hostedtoolcache",
    "Library/Developer",
    "Library/Java/JavaVirtualMachines",
    "Library/Caches/go-build",
    ".m2/repository",
    ".m2/wrapper",
    ".gradle/caches",
    ".gradle/wrapper",
    ".gradle/jdks",
    ".gradle/native",
    ".jdks",
    ".ccache",
    ".cache/ccache",
    ".npm/_cacache",
    ".cache/pip",
    ".cache/uv",
    ".cache/go-build",
    ".cache/ms-playwright",
];

#[cfg(target_os = "macos")]
fn append_macos_home_allowlist_rules(
    clauses: &mut String,
    allow_network: bool,
    extra_home: Option<&str>,
    snap_path: &Path,
    target_dir: &Path,
) {
    let homes = collect_macos_home_variants(extra_home);
    const SAFE_READ_LITERALS: &[&str] = &[
        ".cargo/env",
        ".cargo/config",
        ".cargo/config.toml",
        ".gitconfig",
        ".gitconfig.local",
        ".gitignore",
        ".gitignore_global",
        ".config/git/config",
        ".config/git/ignore",
        ".config/git/attributes",
    ];
    const SAFE_WRITE_DIRS: &[&str] = &[
        ".cargo/.package-cache",
        ".cargo/.package-cache-mutate",
        ".cache/go-build",
        "Library/Caches/go-build",
        ".gradle/caches",
        ".gradle/native",
        ".ccache",
        ".cache/ccache",
    ];
    let mut hard_deny_files = vec![
        ".cargo/credentials",
        ".cargo/credentials.toml",
        ".git-credentials",
        ".config/git/credentials",
        ".netrc",
        ".pypirc",
        ".gem/credentials",
        ".composer/auth.json",
        ".vault-token",
        ".m2/settings-security.xml",
    ];
    if !allow_network {
        hard_deny_files.extend([".npmrc", ".m2/settings.xml", ".gradle/gradle.properties"]);
    }
    let cur_exe = std::env::current_exe().ok();

    for home_p in &homes {
        let home_s = escape_sbpl_string(home_p);
        clauses.push_str(&format!(
            "(deny file-read* (subpath \"{home_s}\")) (deny file-write* (subpath \"{home_s}\")) (allow file-read-metadata (literal \"{home_s}\")) "
        ));
        append_ancestor_metadata_allows(clauses, snap_path, home_p);
        append_ancestor_metadata_allows(clauses, target_dir, home_p);
        if let Some(ref exe) = cur_exe {
            append_ancestor_metadata_allows(clauses, exe, home_p);
            if exe.starts_with(home_p) {
                clauses.push_str(&format!(
                    "(allow file-read* (literal \"{}\")) ",
                    escape_sbpl_string(exe)
                ));
            }
        }
        for rel in HOME_TOOL_READ_DIRS {
            let p = home_p.join(rel);
            append_ancestor_metadata_allows(clauses, &p, home_p);
            clauses.push_str(&format!(
                "(allow file-read* (subpath \"{}\")) ",
                escape_sbpl_string(&p)
            ));
            if let Ok(cp) = fs::canonicalize(&p)
                && cp != p
            {
                clauses.push_str(&format!(
                    "(allow file-read* (subpath \"{}\")) ",
                    escape_sbpl_string(&cp)
                ));
            }
        }
        if let Ok(tc) = std::env::var("RUNNER_TOOL_CACHE")
            && !tc.trim().is_empty()
        {
            let tc_p = PathBuf::from(tc);
            for cand in [tc_p.clone(), fs::canonicalize(&tc_p).unwrap_or(tc_p)] {
                if cand != Path::new("/") && cand != *home_p && cand.starts_with(home_p) {
                    append_ancestor_metadata_allows(clauses, &cand, home_p);
                    clauses.push_str(&format!(
                        "(allow file-read* (subpath \"{}\")) ",
                        escape_sbpl_string(&cand)
                    ));
                }
            }
        }
        for rel in SAFE_READ_LITERALS {
            let p = home_p.join(rel);
            append_ancestor_metadata_allows(clauses, &p, home_p);
            clauses.push_str(&format!(
                "(allow file-read* (literal \"{}\")) ",
                escape_sbpl_string(&p)
            ));
        }
        for rel in SAFE_WRITE_DIRS {
            let p = home_p.join(rel);
            clauses.push_str(&format!(
                "(allow file-write* (subpath \"{}\")) ",
                escape_sbpl_string(&p)
            ));
            if let Ok(cp) = fs::canonicalize(&p)
                && cp != p
            {
                clauses.push_str(&format!(
                    "(allow file-write* (subpath \"{}\")) ",
                    escape_sbpl_string(&cp)
                ));
            }
        }
        for rel in &hard_deny_files {
            let ps = escape_sbpl_string(&home_p.join(rel));
            clauses.push_str(&format!(
                "(deny file-read* (literal \"{ps}\")) (deny file-write* (literal \"{ps}\")) "
            ));
        }
    }
}

#[cfg(target_os = "macos")]
fn append_macos_toolchain_write_allows(
    clauses: &mut String,
    orig_root: &Path,
    common_dir: &Path,
    extra_home: Option<&str>,
) {
    let homes = collect_macos_home_variants(extra_home);
    let mut candidates = vec![
        PathBuf::from("/tmp"),
        PathBuf::from("/private/tmp"),
        PathBuf::from("/var/folders"),
        PathBuf::from("/private/var/folders"),
        std::env::temp_dir(),
    ];
    for env_key in [
        "GOCACHE",
        "NPM_CONFIG_CACHE",
        "XDG_CACHE_HOME",
        "PYTHONPYCACHEPREFIX",
        "CCACHE_DIR",
    ] {
        if let Ok(val) = std::env::var(env_key)
            && !val.trim().is_empty()
        {
            candidates.push(PathBuf::from(val));
        }
    }
    if let Ok(ch) = std::env::var("CARGO_HOME")
        && !ch.trim().is_empty()
    {
        let ch_p = PathBuf::from(ch);
        candidates.extend([
            ch_p.join(".package-cache"),
            ch_p.join(".package-cache-mutate"),
        ]);
    }
    let orig_canon = fs::canonicalize(orig_root).unwrap_or_else(|_| orig_root.to_path_buf());
    let common_canon = fs::canonicalize(common_dir).unwrap_or_else(|_| common_dir.to_path_buf());
    let mut seen = HashSet::new();
    for cand in candidates {
        for p in [cand.clone(), fs::canonicalize(&cand).unwrap_or(cand)] {
            if p == Path::new("/")
                || homes.iter().any(|h| p == *h || h.starts_with(&p))
                || [orig_root, &orig_canon, common_dir, &common_canon]
                    .iter()
                    .any(|r| p == *r || p.starts_with(r))
            {
                continue;
            }
            if seen.insert(p.clone()) {
                clauses.push_str(&format!(
                    "(allow file-write* (subpath \"{}\")) ",
                    escape_sbpl_string(&p)
                ));
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn collect_linux_toolchain_writable_dirs(orig_root: &Path, common_dir: &Path) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(ch) = std::env::var("CARGO_HOME")
        && !ch.trim().is_empty()
    {
        let ch_p = PathBuf::from(ch);
        for sub in ["registry", "git", ".package-cache", ".package-cache-mutate"] {
            candidates.push(ch_p.join(sub));
        }
    }
    for env_key in ["GOCACHE", "NPM_CONFIG_CACHE", "CCACHE_DIR"] {
        if let Ok(v) = std::env::var(env_key)
            && !v.trim().is_empty()
        {
            candidates.push(PathBuf::from(v));
        }
    }
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME")
        && !xdg.trim().is_empty()
    {
        let x = PathBuf::from(xdg);
        candidates.push(x.join("go-build"));
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        let hp = PathBuf::from(home);
        for sub in [
            ".cargo/registry",
            ".cargo/git",
            ".cargo/.package-cache",
            ".cargo/.package-cache-mutate",
            ".gradle/caches",
            ".gradle/native",
            ".ccache",
            ".cache/go-build",
            ".cache/ccache",
            ".cache/pip",
            ".cache/uv",
            ".npm/_cacache",
        ] {
            candidates.push(hp.join(sub));
        }
    }
    let cache_root_canon = olem_proto::normalize_canon_path(&olem_cache_root());
    let mut dirs = Vec::new();
    for cand in candidates.into_iter().filter(|c| c.exists()) {
        let canon = fs::canonicalize(&cand).unwrap_or(cand);
        if canon.starts_with(orig_root)
            || orig_root.starts_with(&canon)
            || canon.starts_with(common_dir)
            || common_dir.starts_with(&canon)
            || canon.starts_with(&cache_root_canon)
            || cache_root_canon.starts_with(&canon)
        {
            continue;
        }
        if !dirs.contains(&canon) {
            dirs.push(canon);
        }
    }
    dirs
}

pub(crate) fn build_sandbox_spec(
    orig_root: &Path,
    common_dir: &Path,
    snap_path: &Path,
    target_dir: &Path,
    cow_backend: &str,
) -> SandboxSpec {
    build_sandbox_spec_with_network(
        orig_root,
        common_dir,
        snap_path,
        target_dir,
        cow_backend,
        false,
        None,
    )
}

pub(crate) fn build_sandbox_spec_with_network(
    orig_root: &Path,
    common_dir: &Path,
    snap_path: &Path,
    target_dir: &Path,
    cow_backend: &str,
    allow_network: bool,
    extra_home: Option<&str>,
) -> SandboxSpec {
    #[cfg(target_os = "macos")]
    if Path::new("/usr/bin/sandbox-exec").exists() {
        let mut allow_write = String::from(
            "(allow file-write* (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/dtracehelper\") (literal \"/dev/tty\") (subpath \"/dev/fd\")) ",
        );
        append_macos_toolchain_write_allows(&mut allow_write, orig_root, common_dir, extra_home);

        let mut deny = String::new();
        append_macos_home_allowlist_rules(
            &mut deny,
            allow_network,
            extra_home,
            snap_path,
            target_dir,
        );
        for root in discover_all_repo_worktree_roots(orig_root, common_dir)
            .into_iter()
            .chain(std::iter::once(common_dir.to_path_buf()))
        {
            for v in path_raw_and_canon(&root) {
                deny.push_str(&format!(
                    "(deny file-write* (subpath \"{}\")) ",
                    escape_sbpl_string(&v)
                ));
            }
        }
        // Protect Olem's shared cache root (including `node_deps` baselines and `.snap-manifest.json`,
        // even when `OLEM_CACHE_DIR` points under `/tmp` or `/var/folders`) before `final_allows`
        // selectively re-opens only `snap_path` and `target_dir`.
        for v in path_raw_and_canon(&olem_cache_root()) {
            deny.push_str(&format!(
                "(deny file-write* (subpath \"{}\")) ",
                escape_sbpl_string(&v)
            ));
        }

        let mut net = String::new();
        if !allow_network {
            net.push_str("(deny network*) (allow network-bind (local ip \"localhost:*\")) (allow network-inbound (local ip \"localhost:*\")) (allow network-outbound (remote ip \"localhost:*\")) ");
            for sock_root in std::iter::once(snap_path.to_path_buf())
                .chain(path_raw_and_canon(&std::env::temp_dir()))
            {
                let s = escape_sbpl_string(&sock_root);
                net.push_str(&format!("(allow network* (local unix-socket (subpath \"{s}\")) (remote unix-socket (subpath \"{s}\"))) "));
            }
        }

        // 4-layer write allowlist: deny all writes -> allow temp/toolchain caches -> re-deny repo/git/$HOME -> re-allow snapshot & target_dir.
        let mut final_allows = String::new();
        for dir in [snap_path, target_dir] {
            for v in path_raw_and_canon(dir) {
                let s = escape_sbpl_string(&v);
                final_allows.push_str(&format!(
                    "(allow file-read* (subpath \"{s}\")) (allow file-write* (subpath \"{s}\")) "
                ));
            }
        }
        let snap_nm_links_host = fs::symlink_metadata(snap_path.join("node_modules"))
            .is_ok_and(|m| m.file_type().is_symlink());
        let host_nm = orig_root.join("node_modules");
        if snap_nm_links_host && host_nm.exists() {
            let homes = collect_macos_home_variants(extra_home);
            for nm_p in path_raw_and_canon(&host_nm) {
                for hp in &homes {
                    append_ancestor_metadata_allows(&mut final_allows, &nm_p, hp);
                }
                final_allows.push_str(&format!(
                    "(allow file-read* (subpath \"{}\")) ",
                    escape_sbpl_string(&nm_p)
                ));
            }
        }
        return SandboxSpec {
            seatbelt_profile: Some(format!(
                "(version 1) (allow default) (deny file-write*) {allow_write}{deny}{net}{final_allows}"
            )),
            linux_writable_dirs: vec![],
            linux_extra_read_dirs: vec![],
            linux_target_dir: PathBuf::new(),
            linux_landlock_abi: 0,
            isolated_tmpdir: None,
            write_fenced: true,
            network_isolated: !allow_network,
            label: format!("{cow_backend}+seatbelt"),
            client_env: BTreeMap::new(),
        };
    }

    #[cfg(target_os = "linux")]
    {
        let abi = linux_landlock_abi_version();
        if abi >= 1 {
            let sys_tmp = std::env::temp_dir();
            let cache_canon = olem_proto::normalize_canon_path(&olem_cache_root());
            let tmp_canon = olem_proto::normalize_canon_path(&sys_tmp);
            let cache_under_tmp =
                cache_canon.starts_with(&tmp_canon) || tmp_canon.starts_with(&cache_canon);
            let (tmp_grant, isolated_tmpdir) = if cache_under_tmp {
                let iso = target_dir.join(".olem-tmp");
                let _ = fs::create_dir_all(&iso);
                (iso.clone(), Some(iso))
            } else {
                (sys_tmp, None)
            };
            let mut writable = vec![snap_path.to_path_buf(), tmp_grant, PathBuf::from("/dev")];
            writable.extend(collect_linux_toolchain_writable_dirs(orig_root, common_dir));
            writable.dedup();
            let snap_nm_links_host = fs::symlink_metadata(snap_path.join("node_modules"))
                .is_ok_and(|m| m.file_type().is_symlink());
            let host_nm = orig_root.join("node_modules");
            let extra_read = (snap_nm_links_host && host_nm.exists())
                .then(|| fs::canonicalize(&host_nm).unwrap_or(host_nm))
                .into_iter()
                .collect();
            return SandboxSpec {
                seatbelt_profile: None,
                linux_writable_dirs: writable,
                linux_extra_read_dirs: extra_read,
                linux_target_dir: target_dir.to_path_buf(),
                linux_landlock_abi: abi,
                isolated_tmpdir,
                write_fenced: true,
                network_isolated: false,
                label: format!("{cow_backend}+landlock"),
                client_env: BTreeMap::new(),
            };
        }
    }

    let _ = (
        orig_root,
        common_dir,
        snap_path,
        target_dir,
        allow_network,
        extra_home,
    );
    SandboxSpec {
        seatbelt_profile: None,
        linux_writable_dirs: vec![],
        linux_extra_read_dirs: vec![],
        linux_target_dir: PathBuf::new(),
        linux_landlock_abi: 0,
        isolated_tmpdir: None,
        write_fenced: false,
        network_isolated: false,
        label: if cfg!(windows) {
            format!("{cow_backend}+win32-job")
        } else {
            format!("{cow_backend}+unrestricted-cwd")
        },
        client_env: BTreeMap::new(),
    }
}

#[cfg(target_os = "linux")]
fn linux_landlock_abi_version() -> i32 {
    unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            1u32,
        ) as i32
    }
}

#[cfg(target_os = "linux")]
fn apply_linux_landlock_write_fence(
    writable_dirs: &[PathBuf],
    target_dir: &Path,
    extra_read_exec: &[PathBuf],
    abi: i32,
) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    #[repr(C)]
    struct AttrV1 {
        handled_access_fs: u64,
    }
    #[repr(C)]
    #[derive(Copy, Clone)]
    struct PathBeneath {
        allowed_access: u64,
        parent_fd: i32,
    }
    const READ_EXEC: u64 = (1 << 0) | (1 << 2) | (1 << 3);
    const WRITE_ALL: u64 = (1 << 1) | (0x1ff << 4);
    const FILE_MASK: u64 = (1 << 0) | (1 << 1) | (1 << 2);
    let writable_access = READ_EXEC | WRITE_ALL;
    let target_access = writable_access | if abi >= 2 { 1 << 13 } else { 0 };
    unsafe {
        let attr = AttrV1 {
            handled_access_fs: target_access,
        };
        let fd_rs = libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &attr as *const AttrV1,
            std::mem::size_of::<AttrV1>(),
            0u32,
        ) as i32;
        if fd_rs < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let add_rule = |path: &Path, access: u64| {
            let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
                return;
            };
            let fd = libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC);
            if fd < 0 {
                return;
            }
            let mut eff = access;
            let mut st: libc::stat = std::mem::zeroed();
            if libc::fstat(fd, &mut st) == 0 && (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                eff &= FILE_MASK;
            }
            if eff != 0 {
                let pb = PathBeneath {
                    allowed_access: eff,
                    parent_fd: fd,
                };
                let _ = libc::syscall(
                    libc::SYS_landlock_add_rule,
                    fd_rs,
                    1u32,
                    &pb as *const PathBeneath,
                    0u32,
                );
            }
            let _ = libc::close(fd);
        };
        if let Some(home) = std::env::var("HOME").ok().filter(|s| !s.trim().is_empty())
            && Path::new("/usr").exists()
        {
            for sys_dir in [
                "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libexec", "/etc", "/opt",
                "/proc", "/sys", "/dev", "/run", "/var", "/tmp", "/nix",
            ] {
                let p = Path::new(sys_dir);
                if p.exists() {
                    add_rule(p, READ_EXEC);
                }
            }
            let home_p = PathBuf::from(&home);
            for rel in HOME_TOOL_READ_DIRS.iter().copied().chain([
                ".cargo/env",
                ".cargo/config",
                ".cargo/config.toml",
            ]) {
                let p = home_p.join(rel);
                if p.exists() {
                    add_rule(&p, READ_EXEC);
                }
            }
            for env_key in ["RUNNER_TOOL_CACHE", "CARGO_HOME", "RUSTUP_HOME"] {
                if let Ok(tc) = std::env::var(env_key)
                    && !tc.trim().is_empty()
                {
                    let tc_p = PathBuf::from(tc);
                    if tc_p.exists()
                        && tc_p != Path::new("/")
                        && tc_p != home_p
                        && !home_p.starts_with(&tc_p)
                    {
                        add_rule(&tc_p, READ_EXEC);
                    }
                }
            }
        } else {
            add_rule(Path::new("/"), READ_EXEC);
        }
        for extra in extra_read_exec {
            if extra.exists() {
                add_rule(extra, READ_EXEC);
            }
        }
        for dir in writable_dirs {
            add_rule(dir, writable_access);
        }
        add_rule(target_dir, target_access);
        let _ = libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        let rc = libc::syscall(libc::SYS_landlock_restrict_self, fd_rs, 0u32);
        let _ = libc::close(fd_rs);
        if rc < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

fn wrap_unix_shell_pipefail(shell_cmd: &str) -> String {
    format!("(set -o pipefail) 2>/dev/null && set -o pipefail\n{shell_cmd}")
}

#[cfg_attr(not(windows), allow(dead_code))]
fn format_windows_cmd_raw_arg(shell_cmd: &str) -> String {
    format!("\"{shell_cmd}\"")
}

fn build_sandboxed_command(spec: &SandboxSpec, shell_cmd: &str) -> tokio::process::Command {
    if spec.seatbelt_profile.is_some() {
        build_sandboxed_argv_command(
            spec,
            OsStr::new("/bin/sh"),
            &["-c".into(), wrap_unix_shell_pipefail(shell_cmd)],
        )
    } else {
        #[cfg(windows)]
        {
            // `cmd.exe /s /c` strips only the outer leading/trailing quotes and does not
            // understand MSVC `\"` escaping emitted by `Command::arg`. Passing the shell
            // string via `raw_arg` preserves internal quotes and whitespace boundaries.
            let mut c = tokio::process::Command::new("cmd.exe");
            c.arg("/d")
                .arg("/s")
                .arg("/c")
                .raw_arg(format_windows_cmd_raw_arg(shell_cmd));
            olem_proto::configure_no_window_tokio(&mut c, true);
            c
        }
        #[cfg(not(windows))]
        {
            build_sandboxed_argv_command(
                spec,
                OsStr::new("sh"),
                &["-c".into(), wrap_unix_shell_pipefail(shell_cmd)],
            )
        }
    }
}

pub(crate) fn build_sandboxed_argv_command(
    spec: &SandboxSpec,
    program: &OsStr,
    args: &[String],
) -> tokio::process::Command {
    let mut cmd = if let Some(ref profile) = spec.seatbelt_profile {
        #[cfg(target_os = "macos")]
        let effective_profile = {
            let prog_p = Path::new(program);
            let mut extra = String::new();
            if prog_p.is_file() {
                for hp in &collect_macos_home_variants(None) {
                    for cand in path_raw_and_canon(prog_p) {
                        if cand.starts_with(hp) {
                            append_ancestor_metadata_allows(&mut extra, &cand, hp);
                            extra.push_str(&format!(
                                " (allow file-read* (literal \"{}\"))",
                                escape_sbpl_string(&cand)
                            ));
                        }
                    }
                }
            }
            if extra.is_empty() {
                profile.clone()
            } else {
                format!("{profile} {extra}")
            }
        };
        #[cfg(not(target_os = "macos"))]
        let effective_profile = profile.clone();
        let mut c = tokio::process::Command::new("/usr/bin/sandbox-exec");
        c.arg("-p").arg(effective_profile).arg(program).args(args);
        c
    } else {
        let mut c = tokio::process::Command::new(program);
        c.args(args);
        c
    };
    #[cfg(unix)]
    cmd.process_group(0);
    olem_proto::configure_no_window_tokio(&mut cmd, true);
    #[cfg(target_os = "linux")]
    if spec.linux_landlock_abi >= 1 {
        let (writable, target, abi) = (
            spec.linux_writable_dirs.clone(),
            spec.linux_target_dir.clone(),
            spec.linux_landlock_abi,
        );
        let mut extra_read_exec = spec.linux_extra_read_dirs.clone();
        let prog_path = Path::new(program);
        if prog_path.is_file() {
            extra_read_exec.push(prog_path.to_path_buf());
            if let Ok(canon) = fs::canonicalize(prog_path)
                && canon != prog_path
            {
                extra_read_exec.push(canon);
            }
        }
        unsafe {
            cmd.pre_exec(move || {
                apply_linux_landlock_write_fence(&writable, &target, &extra_read_exec, abi)
            });
        }
    }
    cmd
}

pub(crate) fn apply_spec_env(
    cmd: &mut tokio::process::Command,
    spec: &SandboxSpec,
    canon_target_dir: &Path,
) {
    cmd.env_remove("MallocLargeCache");
    if !spec.client_env.contains_key("GOCACHE") && std::env::var_os("GOCACHE").is_none() {
        cmd.env("GOCACHE", canon_target_dir.join("go-build"));
    }
    #[cfg(target_os = "linux")]
    if let Some(ref iso_tmp) = spec.isolated_tmpdir
        && !spec.client_env.contains_key("TMPDIR")
    {
        cmd.env("TMPDIR", iso_tmp);
    }
    for (k, v) in &spec.client_env {
        cmd.env(k, v);
    }
    if spec.network_isolated {
        cmd.env_remove("SSH_AUTH_SOCK");
    }
}

async fn read_stream_bounded<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    max_bytes: usize,
    out: &mut Vec<u8>,
) -> std::io::Result<()> {
    let (mut buf, mut omitted) = ([0u8; 8192], 0usize);
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        let take = n.min(max_bytes.saturating_sub(out.len()));
        if take > 0 {
            out.extend_from_slice(&buf[..take]);
        }
        omitted += n - take;
    }
    if omitted > 0 {
        out.extend_from_slice(
            format!("\n...[truncated {omitted} excessive output bytes]...\n").as_bytes(),
        );
    }
    Ok(())
}

// Kills the entire process tree and synchronously reaps the child before releasing cache leases.
pub(crate) struct VerifyProcessGuard {
    pub(crate) inner: olem_proto::ProcessTreeGuard,
    #[cfg(unix)]
    pid: Option<u32>,
    reaped: bool,
}

impl VerifyProcessGuard {
    pub(crate) fn new(child: &tokio::process::Child, limits: olem_proto::JobQuotaLimits) -> Self {
        Self {
            #[cfg(unix)]
            pid: child.id(),
            inner: olem_proto::ProcessTreeGuard::attach_tokio_child(child, limits),
            reaped: false,
        }
    }
    pub(crate) fn disarm(&mut self) {
        self.reaped = true;
    }
}

impl Drop for VerifyProcessGuard {
    fn drop(&mut self) {
        if self.reaped {
            return;
        }
        self.inner.kill_tree();
        #[cfg(unix)]
        if let Some(pid) = self.pid {
            let (mut status, deadline) = (
                0 as libc::c_int,
                Instant::now() + Duration::from_millis(200),
            );
            while unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) } == 0
                && Instant::now() < deadline
            {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        #[cfg(windows)]
        self.inner.wait_terminated(Duration::from_millis(200));
    }
}

pub(crate) fn execution_semaphore() -> &'static Arc<Semaphore> {
    static SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEM.get_or_init(|| Arc::new(Semaphore::new(2)))
}

pub(crate) async fn execute_command_with_limits(
    spec: &SandboxSpec,
    cmd_str: &str,
    snap_path: &Path,
    canon_target_dir: &Path,
    timeout_dur: Duration,
) -> Result<CommandRunResult> {
    let _permit = execution_semaphore()
        .acquire()
        .await
        .context("verification execution semaphore closed")?;
    execute_command_unqueued(spec, cmd_str, snap_path, canon_target_dir, timeout_dur).await
}

pub(crate) async fn execute_command_with_deadline(
    spec: &SandboxSpec,
    cmd_str: &str,
    snap_path: &Path,
    canon_target_dir: &Path,
    overall_deadline: Instant,
) -> Result<CommandRunResult> {
    let tokio_deadline = tokio::time::Instant::from_std(overall_deadline);
    let Ok(permit_res) =
        tokio::time::timeout_at(tokio_deadline, execution_semaphore().acquire()).await
    else {
        return Ok(CommandRunResult {
            passed: false,
            exit_code: 124,
            stdout: Vec::new(),
            stderr: format!(
                "\n[olem_verify timeout] Command deadline exceeded while waiting for execution slot: {cmd_str}\n"
            )
            .into_bytes(),
            timed_out: true,
        });
    };
    let _permit = permit_res.context("verification execution semaphore closed")?;
    let Some(rem) = overall_deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
    else {
        return Ok(CommandRunResult {
            passed: false,
            exit_code: 124,
            stdout: Vec::new(),
            stderr: format!("\n[olem_verify timeout] Command deadline exceeded: {cmd_str}\n")
                .into_bytes(),
            timed_out: true,
        });
    };
    execute_command_unqueued(spec, cmd_str, snap_path, canon_target_dir, rem).await
}

pub(crate) async fn execute_command_unqueued(
    spec: &SandboxSpec,
    cmd_str: &str,
    snap_path: &Path,
    canon_target_dir: &Path,
    timeout_dur: Duration,
) -> Result<CommandRunResult> {
    anyhow::ensure!(
        !cmd_str.contains('\0'),
        "verification command contains NUL byte"
    );
    #[cfg(windows)]
    anyhow::ensure!(
        !cmd_str.contains(['\r', '\n']),
        "multiline verification commands are not supported on Windows cmd.exe"
    );
    execute_process_without_queue(
        spec,
        build_sandboxed_command(spec, cmd_str),
        cmd_str,
        snap_path,
        canon_target_dir,
        tokio::time::Instant::now() + timeout_dur,
    )
    .await
}

async fn execute_process_without_queue(
    spec: &SandboxSpec,
    mut proc_cmd: tokio::process::Command,
    label: &str,
    snap_path: &Path,
    canon_target_dir: &Path,
    deadline: tokio::time::Instant,
) -> Result<CommandRunResult> {
    let timeout_result = |stdout, mut stderr: Vec<u8>| {
        stderr.extend_from_slice(
            format!("\n[olem_verify timeout] Command deadline exceeded: {label}\n").as_bytes(),
        );
        CommandRunResult {
            passed: false,
            exit_code: 124,
            stdout,
            stderr,
            timed_out: true,
        }
    };
    if tokio::time::Instant::now() >= deadline {
        return Ok(timeout_result(Vec::new(), Vec::new()));
    }
    apply_spec_env(&mut proc_cmd, spec, canon_target_dir);
    let mut child = proc_cmd
        .current_dir(snap_path)
        .env("CARGO_TARGET_DIR", canon_target_dir)
        .env("CARGO_TERM_COLOR", "never")
        .env("NO_COLOR", "1")
        .env("CI", "true")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("failed to spawn verification command: {label}"))?;
    let mut tree_guard = VerifyProcessGuard::new(
        &child,
        olem_proto::JobQuotaLimits {
            process_memory_bytes: usize::try_from(4u64 * 1024 * 1024 * 1024).ok(),
            active_processes: Some(64),
            cpu_time_limit_ms: None,
            isolate_ui: true,
        },
    );
    let (stdout_pipe, stderr_pipe) = (
        child.stdout.take().expect("piped stdout"),
        child.stderr.take().expect("piped stderr"),
    );
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let result = tokio::time::timeout_at(deadline, async {
        tokio::join!(
            child.wait(),
            read_stream_bounded(stdout_pipe, MAX_STREAM_CAPTURE_BYTES, &mut stdout),
            read_stream_bounded(stderr_pipe, MAX_STREAM_CAPTURE_BYTES, &mut stderr),
        )
    })
    .await;
    match result {
        Ok((wait_res, stdout_res, stderr_res)) => {
            let status = wait_res
                .with_context(|| format!("failed waiting on verification command: {label}"))?;
            tree_guard.disarm();
            stdout_res.with_context(|| format!("reading verification stdout failed: {label}"))?;
            stderr_res.with_context(|| format!("reading verification stderr failed: {label}"))?;
            Ok(CommandRunResult {
                passed: status.success(),
                exit_code: status.code().unwrap_or(-1),
                stdout,
                stderr,
                timed_out: false,
            })
        }
        Err(_) => {
            tree_guard.inner.kill_tree();
            let _ = child.start_kill();
            if let Ok(Ok(_)) = tokio::time::timeout(Duration::from_millis(250), child.wait()).await
            {
                tree_guard.disarm();
            }
            Ok(timeout_result(stdout, stderr))
        }
    }
}

fn append_single_path_replaced(out: &mut String, text: &str, needle: &str, repl: &str) {
    let mut cursor = 0usize;
    for (idx, _) in text.match_indices(needle) {
        out.push_str(&text[cursor..idx]);
        out.push_str(repl);
        cursor = idx + needle.len();
    }
    out.push_str(&text[cursor..]);
}

fn append_stream_replacing_two_paths(
    out: &mut String,
    text: &str,
    needle1: &str,
    repl1: &str,
    needle2: &str,
    repl2: &str,
) {
    let mut next1 = (!needle1.is_empty()).then(|| text.find(needle1)).flatten();
    let mut next2 = (!needle2.is_empty()).then(|| text.find(needle2)).flatten();
    match (next1, next2) {
        (None, None) => {
            out.push_str(text);
            return;
        }
        (Some(_), None) => {
            out.reserve(text.len());
            append_single_path_replaced(out, text, needle1, repl1);
            return;
        }
        (None, Some(_)) => {
            out.reserve(text.len());
            append_single_path_replaced(out, text, needle2, repl2);
            return;
        }
        (Some(_), Some(_)) => out.reserve(text.len()),
    }
    let mut cursor = 0usize;
    while cursor < text.len() {
        if let Some(p1) = next1
            && p1 < cursor
        {
            next1 = text[cursor..].find(needle1).map(|off| cursor + off);
        }
        if let Some(p2) = next2
            && p2 < cursor
        {
            next2 = text[cursor..].find(needle2).map(|off| cursor + off);
        }
        match (next1, next2) {
            (None, None) => {
                out.push_str(&text[cursor..]);
                return;
            }
            (Some(_), None) => {
                append_single_path_replaced(out, &text[cursor..], needle1, repl1);
                return;
            }
            (None, Some(_)) => {
                append_single_path_replaced(out, &text[cursor..], needle2, repl2);
                return;
            }
            (Some(i1), Some(i2)) => {
                if i1 < i2 || (i1 == i2 && needle1.len() >= needle2.len()) {
                    out.push_str(&text[cursor..i1]);
                    out.push_str(repl1);
                    cursor = i1 + needle1.len();
                } else {
                    out.push_str(&text[cursor..i2]);
                    out.push_str(repl2);
                    cursor = i2 + needle2.len();
                }
            }
        }
    }
}

fn append_cleaned_command_output(
    combined_raw: &mut String,
    cmd_str: &str,
    run_out: &CommandRunResult,
    canon_target_dir: &Path,
    snap_path: &Path,
) {
    let _ = run_out.timed_out;
    combined_raw.reserve(cmd_str.len() + run_out.stderr.len() + run_out.stdout.len() + 8);
    combined_raw.push_str("$ ");
    combined_raw.push_str(cmd_str);
    combined_raw.push('\n');
    let (tp, sp) = (
        canon_target_dir.to_string_lossy(),
        snap_path.to_string_lossy(),
    );
    #[cfg(windows)]
    let win_variants: Vec<(String, &'static str)> = {
        let mut v = Vec::new();
        for (raw, repl) in [
            (tp.as_ref(), "<olem-verify-cache>"),
            (sp.as_ref(), "<verified-workspace-snapshot>"),
        ] {
            if raw.is_empty() {
                continue;
            }
            let slash = raw.replace('\\', "/");
            if slash != raw {
                v.push((slash.clone(), repl));
            }
            // Also match lowercase/uppercase drive letter variants (e.g. `c:\...` / `c:/...`).
            let bytes = raw.as_bytes();
            if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
                let flipped = if bytes[0].is_ascii_uppercase() {
                    bytes[0].to_ascii_lowercase() as char
                } else {
                    bytes[0].to_ascii_uppercase() as char
                };
                let alt_bs = format!("{flipped}{}", &raw[1..]);
                let alt_sl = format!("{flipped}{}", &slash[1..]);
                v.push((alt_bs, repl));
                if alt_sl != raw {
                    v.push((alt_sl, repl));
                }
            }
        }
        v
    };
    for stream in [&run_out.stderr, &run_out.stdout] {
        if !stream.is_empty() {
            let lossy = String::from_utf8_lossy(stream);
            let before_len = combined_raw.len();
            append_stream_replacing_two_paths(
                combined_raw,
                lossy.as_ref(),
                tp.as_ref(),
                "<olem-verify-cache>",
                sp.as_ref(),
                "<verified-workspace-snapshot>",
            );
            #[cfg(windows)]
            if win_variants
                .iter()
                .any(|(needle, _)| combined_raw[before_len..].contains(needle.as_str()))
            {
                let mut scrubbed = combined_raw[before_len..].to_string();
                for (needle, repl) in &win_variants {
                    if scrubbed.contains(needle.as_str()) {
                        scrubbed = scrubbed.replace(needle.as_str(), repl);
                    }
                }
                combined_raw.truncate(before_len);
                combined_raw.push_str(&scrubbed);
            }
            #[cfg(not(windows))]
            let _ = before_len;
            if !combined_raw.ends_with('\n') {
                combined_raw.push('\n');
            }
        }
    }
}

fn strip_ansi_escapes(line: &str) -> std::borrow::Cow<'_, str> {
    if !line.as_bytes().contains(&0x1b) {
        return std::borrow::Cow::Borrowed(line);
    }
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for next in chars.by_ref() {
                if next.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    std::borrow::Cow::Owned(out)
}

fn parse_node_test_count(raw_output: &str) -> Option<usize> {
    let (mut node_total, mut saw_node, mut saw_tap_empty) = (0usize, false, false);
    let (mut mocha_passing, mut mocha_failing) = (None, 0usize);
    for raw_line in raw_output.lines() {
        let cleaned = strip_ansi_escapes(raw_line);
        let t = cleaned.trim();
        for prefix in ["# tests ", "ℹ tests ", "i tests "] {
            if let Some(n) = t
                .strip_prefix(prefix)
                .and_then(|r| r.split_whitespace().next())
                .and_then(|s| s.parse::<usize>().ok())
            {
                saw_node = true;
                node_total += n;
            }
        }
        if t == "1..0" {
            saw_tap_empty = true;
        }
        if t.contains("No tests found") || t.contains("No test files found") {
            return Some(0);
        }
        if let Some(rest) = t
            .strip_prefix("Tests:")
            .or_else(|| t.strip_prefix("Tests  "))
        {
            let toks: Vec<&str> = rest
                .split(|c: char| c.is_whitespace() || c == ',')
                .filter(|s| !s.is_empty())
                .collect();
            if let Some(n) = toks.windows(2).find_map(|w| {
                (w[1] == "total")
                    .then(|| w[0].parse::<usize>().ok())
                    .flatten()
            }) {
                return Some(n);
            }
            let (mut pf, mut saw_pf) = (0usize, false);
            for w in toks.windows(2) {
                if matches!(w[1], "passed" | "failed")
                    && let Ok(n) = w[0].parse::<usize>()
                {
                    pf += n;
                    saw_pf = true;
                }
            }
            if saw_pf {
                return Some(pf);
            }
            if let Some(s) = rest.rfind('(')
                && let Some(e) = rest[s + 1..].find(')')
                && let Ok(n) = rest[s + 1..s + 1 + e].trim().parse::<usize>()
            {
                return Some(n);
            }
        }
        let m_toks: Vec<&str> = t.split_whitespace().collect();
        if m_toks.len() >= 2
            && let Ok(n) = m_toks[0].parse::<usize>()
        {
            if m_toks[1] == "passing" {
                mocha_passing = Some(n);
            } else if m_toks[1] == "failing" {
                mocha_failing = n;
            }
        }
    }
    if saw_node {
        Some(node_total)
    } else if saw_tap_empty {
        Some(0)
    } else {
        mocha_passing.map(|p| p + mocha_failing)
    }
}

fn parse_pytest_test_count(raw_output: &str) -> Option<usize> {
    let mut saw_zero_only = false;
    for raw_line in raw_output.lines().rev() {
        let cleaned = strip_ansi_escapes(raw_line);
        let t = cleaned.trim();
        if t.contains("no tests ran") || t.contains("collected 0 items") {
            return Some(0);
        }
        let toks: Vec<&str> = t
            .split(|c: char| c.is_whitespace() || c == ',' || c == '=')
            .filter(|s| !s.is_empty())
            .collect();
        let (mut total, mut saw) = (0usize, false);
        let mut saw_deselected = false;
        for w in toks.windows(2) {
            if matches!(
                w[1],
                "passed" | "failed" | "error" | "errors" | "xfailed" | "xpassed"
            ) && let Ok(n) = w[0].parse::<usize>()
            {
                total += n;
                saw = true;
            } else if matches!(w[1], "deselected" | "skipped") && w[0].parse::<usize>().is_ok() {
                saw_deselected = true;
            }
        }
        if saw {
            return Some(total);
        }
        if saw_deselected && t.contains(" in ") {
            saw_zero_only = true;
        }
    }
    saw_zero_only.then_some(0)
}

fn parse_unittest_test_count(raw_output: &str) -> Option<usize> {
    for raw_line in raw_output.lines().rev() {
        let cleaned = strip_ansi_escapes(raw_line);
        let t = cleaned.trim();
        if let Some(rest) = t.strip_prefix("Ran ") {
            let mut toks = rest.split_whitespace();
            if let (Some(num), Some(unit)) = (toks.next(), toks.next())
                && matches!(unit, "test" | "tests")
                && let Ok(n) = num.parse::<usize>()
            {
                return Some(n);
            }
        }
    }
    None
}

fn infer_toolchains_in_command(cmd: &str) -> Vec<&'static str> {
    let lower = cmd.to_ascii_lowercase();
    let probes: &[(&[&str], &'static str)] = &[
        (&["cargo"], "cargo"),
        (&["pytest"], "pytest"),
        (&["unittest"], "unittest"),
        (&["go test"], "go"),
        (&["mvn", "mvnw"], "maven"),
        (&["gradle"], "gradle"),
        (&["ctest"], "ctest"),
        (&["pest"], "pest"),
        (&["phpunit"], "phpunit"),
        (
            &["composer test", "composer run test", "composer run-script test"],
            "composer",
        ),
        (
            &[
                "vitest",
                "jest",
                "mocha",
                "npm test",
                "npm run test",
                "pnpm test",
                "yarn test",
                "bun test",
                "node --test",
            ],
            "node",
        ),
    ];
    let mut hits: Vec<(usize, &'static str)> = Vec::new();
    for (needles, tc) in probes {
        if let Some(pos) = needles.iter().filter_map(|n| lower.find(n)).min() {
            hits.push((pos, *tc));
        }
    }
    hits.sort_unstable_by_key(|&(pos, _)| pos);
    hits.into_iter().map(|(_, tc)| tc).collect()
}

#[cfg(test)]
fn infer_toolchain_from_commands(commands: &[String]) -> Option<&'static str> {
    commands
        .iter()
        .find_map(|c| infer_toolchains_in_command(c).into_iter().next())
}

fn parse_explicit_commands_test_count(
    spans: &[ExecutedCmdSpan],
    combined_raw: &str,
) -> (Option<usize>, bool) {
    let mut saw_any = false;
    let mut total = 0usize;
    let mut trailing_zero_test_exit = false;
    for (idx, span) in spans.iter().enumerate() {
        let body_start = (span.out_start + 2 + span.cmd.len() + 1).min(span.out_end);
        let slice = combined_raw.get(body_start..span.out_end).unwrap_or("");
        let tcs = infer_toolchains_in_command(&span.cmd);
        let mut cmd_count: Option<usize> = None;
        for tc in &tcs {
            if let Some(n) = parse_executed_test_count(tc, slice) {
                cmd_count = Some(cmd_count.unwrap_or(0) + n);
            }
        }
        if let Some(n) = cmd_count {
            saw_any = true;
            total += n;
        }
        if idx + 1 == spans.len()
            && span.exit_code == 5
            && tcs.iter().any(|tc| matches!(*tc, "pytest" | "unittest"))
            && cmd_count == Some(0)
        {
            trailing_zero_test_exit = true;
        }
    }
    (saw_any.then_some(total), trailing_zero_test_exit)
}

fn parse_executed_test_count(toolchain: &str, raw_output: &str) -> Option<usize> {
    match toolchain {
        "cargo" => {
            let (mut saw, mut total) = (false, 0usize);
            for line in raw_output.lines() {
                let t = line.trim();
                if let Some(rest) = t.strip_prefix("test result:") {
                    saw = true;
                    for part in rest.split(';') {
                        let toks: Vec<&str> = part.split_whitespace().collect();
                        for w in toks.windows(2) {
                            if matches!(w[1], "passed" | "failed") {
                                total += w[0].parse::<usize>().unwrap_or(0);
                            }
                        }
                    }
                } else if t.starts_with("Summary [")
                    && let Some(after) = t.split_once(']').map(|(_, r)| r.trim())
                    && let Some(n_str) = after.split_whitespace().next()
                    && after.contains(" tests run:")
                    && let Ok(n) = n_str.parse::<usize>()
                {
                    saw = true;
                    total += n;
                }
            }
            saw.then_some(total)
        }
        "node" => parse_node_test_count(raw_output),
        "pytest" => parse_pytest_test_count(raw_output),
        "unittest" => parse_unittest_test_count(raw_output),
        "go" => parse_go_test_count(raw_output),
        "maven" => parse_maven_test_count(raw_output),
        "gradle" => parse_gradle_test_count(raw_output),
        "ctest" => parse_ctest_test_count(raw_output),
        "phpunit" | "pest" | "composer" => parse_php_test_count(raw_output),
        _ => None,
    }
}

fn is_php_test_rel_path(rel: &str) -> bool {
    let base = rel.rsplit('/').next().unwrap_or(rel);
    if !base.to_ascii_lowercase().ends_with(".php") {
        return false;
    }
    let stem = &base[..base.len() - 4];
    stem.ends_with("Test")
        || stem.ends_with("Tests")
        || stem.ends_with("_test")
        || rel.starts_with("tests/")
        || rel.contains("/tests/")
}

fn composer_json_value(dir: &Path) -> Option<Value> {
    fs::read_to_string(dir.join("composer.json"))
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
}

fn composer_has_test_script(dir: &Path) -> bool {
    composer_json_value(dir)
        .and_then(|v| v.get("scripts")?.get("test").cloned())
        .is_some_and(|t| match t {
            Value::String(s) => !s.trim().is_empty(),
            Value::Array(arr) => arr
                .iter()
                .any(|item| item.as_str().is_some_and(|s| !s.trim().is_empty())),
            _ => false,
        })
}

fn composer_mentions_pest(dir: &Path) -> bool {
    composer_json_value(dir).is_some_and(|v| {
        ["require-dev", "require"].iter().any(|sec| {
            v.get(*sec)
                .and_then(Value::as_object)
                .is_some_and(|obj| obj.contains_key("pestphp/pest"))
        })
    })
}

fn php_local_runner(work_root: &Path, orig_root: &Path, name: &str) -> Option<String> {
    #[cfg(windows)]
    let candidates = [
        format!("vendor/bin/{name}.bat"),
        format!("vendor/bin/{name}.exe"),
        format!("vendor/bin/{name}"),
    ];
    #[cfg(not(windows))]
    let candidates = [format!("vendor/bin/{name}")];

    for rel in &candidates {
        if work_root.join(rel).is_file() {
            return Some(if cfg!(windows) {
                rel.replace('/', "\\")
            } else {
                format!("./{rel}")
            });
        }
    }
    for rel in &candidates {
        if orig_root.join(rel).is_file() {
            return Some(name.to_string());
        }
    }
    None
}

fn collect_php_affected_tests(changed_files: &[String], rel_files: &[String]) -> Vec<String> {
    let mut wanted_stems = BTreeSet::new();
    let mut direct_tests = BTreeSet::new();
    for raw in changed_files {
        let norm = raw.replace('\\', "/");
        if !norm.to_ascii_lowercase().ends_with(".php") {
            continue;
        }
        if is_php_test_rel_path(&norm) && rel_files.iter().any(|p| p == &norm) {
            direct_tests.insert(norm.clone());
            continue;
        }
        let base = norm.rsplit('/').next().unwrap_or(&norm);
        let stem = &base[..base.len() - 4];
        if !stem.is_empty() {
            wanted_stems.insert(format!("{stem}Test").to_ascii_lowercase());
            wanted_stems.insert(format!("{stem}Tests").to_ascii_lowercase());
        }
    }
    if !wanted_stems.is_empty() {
        for rel in rel_files {
            if !rel.to_ascii_lowercase().ends_with(".php") {
                continue;
            }
            let base = rel.rsplit('/').next().unwrap_or(rel);
            let stem = &base[..base.len() - 4];
            if wanted_stems.contains(&stem.to_ascii_lowercase()) {
                direct_tests.insert(rel.clone());
            }
        }
    }
    direct_tests.into_iter().collect()
}

fn plan_php_verify(
    orig_root: &Path,
    work_root: &Path,
    request: &VerifyRequest,
    rel_files: &[String],
) -> VerifyPlan {
    let pest_bin = php_local_runner(work_root, orig_root, "pest");
    let phpunit_bin = php_local_runner(work_root, orig_root, "phpunit");
    let has_phpunit_cfg =
        work_root.join("phpunit.xml").is_file() || work_root.join("phpunit.xml.dist").is_file();
    let has_composer_script = composer_has_test_script(work_root);

    let (toolchain, runner_cmd, rationale_prefix) = if let Some(bin) = pest_bin {
        ("pest", bin, "detected Pest PHP test runner")
    } else if composer_mentions_pest(work_root) {
        ("pest", "pest".into(), "detected Pest in composer.json")
    } else if let Some(bin) = phpunit_bin {
        ("phpunit", bin, "detected PHPUnit test runner")
    } else if has_phpunit_cfg {
        ("phpunit", "phpunit".into(), "detected phpunit.xml configuration")
    } else if has_composer_script {
        let mut plan = VerifyPlan::simple(
            "composer",
            vec!["composer test".into()],
            "detected composer.json scripts.test; running composer test",
        );
        if request.scope == VerifyScope::Affected {
            plan.uncovered_scope.push(
                "composer toolchain ran full `composer test` (no isolated test mapping)".into(),
            );
        }
        return plan;
    } else {
        let mut plan = VerifyPlan::simple(
            "phpunit",
            vec!["phpunit".into()],
            "detected PHP Composer project; running phpunit",
        );
        if request.scope == VerifyScope::Affected {
            plan.uncovered_scope.push(
                "phpunit ran full suite (no matching affected *Test.php files detected)".into(),
            );
        }
        return plan;
    };

    if request.scope == VerifyScope::Affected && !request.changed_files.is_empty() {
        let targets = collect_php_affected_tests(&request.changed_files, rel_files);
        if !targets.is_empty() {
            let args: Vec<String> = targets.iter().map(|t| dap::quote_shell_arg(t)).collect();
            let mut plan = VerifyPlan::with_fallback(
                toolchain,
                vec![format!("{runner_cmd} {}", args.join(" "))],
                vec![runner_cmd],
                format!(
                    "{rationale_prefix}; running {} affected test file(s)",
                    targets.len()
                ),
            );
            plan.uncovered_scope.push(format!(
                "other {toolchain} test files outside affected selection were not verified (run scope=\"full\" for complete coverage)"
            ));
            return plan;
        }
    }

    VerifyPlan::simple(
        toolchain,
        vec![runner_cmd.clone()],
        format!("{rationale_prefix}; running `{runner_cmd}`"),
    )
}

fn parse_php_test_count(raw_output: &str) -> Option<usize> {
    let mut saw_zero_only = false;
    for raw_line in raw_output.lines().rev() {
        let cleaned = strip_ansi_escapes(raw_line);
        let t = cleaned.trim();
        if t.contains("No tests executed!") || t.contains("No tests found") {
            return Some(0);
        }
        // PHPUnit OK summary: `OK (12 tests, 24 assertions)` or `OK (1 test, 2 assertions)`
        if let Some(rest) = t.strip_prefix("OK (")
            && let Some(first) = rest.split_whitespace().next()
            && let Ok(n) = first.parse::<usize>()
        {
            return Some(n);
        }
        // PHPUnit failure/warning summary: `Tests: 12, Assertions: 24, Failures: 1.`
        // Pest summary: `Tests:    2 failed, 10 passed (24 assertions)`
        if let Some(rest) = t.strip_prefix("Tests:") {
            let trimmed = rest.trim();
            if let Some(first) = trimmed
                .split([',', ' '])
                .next()
                .filter(|s| !s.is_empty())
                && let Ok(n) = first.parse::<usize>()
            {
                // Distinguish PHPUnit (`Tests: 12, Assertions: ...`) from Pest (`Tests: 12 passed`)
                let after_num = trimmed[first.len()..].trim_start();
                if after_num.starts_with(',') || after_num.is_empty() {
                    return Some(n);
                }
            }
            let toks: Vec<&str> = trimmed
                .split(|c: char| c.is_whitespace() || c == ',' || c == '(' || c == ')')
                .filter(|s| !s.is_empty())
                .collect();
            let (mut total, mut saw) = (0usize, false);
            for w in toks.windows(2) {
                if matches!(w[1], "passed" | "failed" | "risky" | "warnings" | "errors")
                    && let Ok(n) = w[0].parse::<usize>()
                {
                    total += n;
                    saw = true;
                } else if matches!(w[1], "skipped" | "pending" | "todo")
                    && w[0].parse::<usize>().is_ok()
                {
                    saw_zero_only = true;
                }
            }
            if saw {
                return Some(total);
            }
        }
    }
    saw_zero_only.then_some(0)
}

fn parse_maven_test_count(raw_output: &str) -> Option<usize> {
    let sum_lines = |skip_elapsed: bool| -> Option<usize> {
        let (mut saw, mut total) = (false, 0usize);
        for line in raw_output.lines() {
            if skip_elapsed && line.contains("Time elapsed:") {
                continue;
            }
            if let Some(idx) = line.find("Tests run:")
                && let Ok(n) = line[idx + 10..]
                    .trim()
                    .split([',', ' '])
                    .next()
                    .unwrap_or("")
                    .trim()
                    .parse::<usize>()
            {
                saw = true;
                total += n;
            }
        }
        saw.then_some(total)
    };
    sum_lines(true).or_else(|| sum_lines(false))
}

fn parse_gradle_test_count(raw_output: &str) -> Option<usize> {
    let mut saw_no_source = false;
    for t in raw_output.lines().map(str::trim) {
        if t.contains(":test NO-SOURCE") || t.contains("No tests found for given includes") {
            saw_no_source = true;
        }
        let toks: Vec<&str> = t.split_whitespace().collect();
        if let Some(n) = toks.windows(3).find_map(|w| {
            ((w[1] == "tests" || w[1] == "test") && w[2].starts_with("completed"))
                .then(|| w[0].parse::<usize>().ok())
                .flatten()
        }) {
            return Some(n);
        }
    }
    saw_no_source.then_some(0)
}

fn parse_ctest_test_count(raw_output: &str) -> Option<usize> {
    for t in raw_output.lines().map(str::trim) {
        if t.contains("No tests were found") {
            return Some(0);
        }
        if t.contains("% tests passed")
            && let Some(idx) = t.find("out of ")
            && let Ok(n) = t[idx + 7..]
                .split_whitespace()
                .next()
                .unwrap_or("")
                .parse::<usize>()
        {
            return Some(n);
        }
    }
    None
}

fn node_package_has_test_script(snap_path: &Path) -> bool {
    fs::read_to_string(snap_path.join("package.json"))
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .and_then(|v| v.get("scripts")?.get("test")?.as_str().map(str::to_string))
        .is_some_and(|s| !s.trim().is_empty() && !s.contains("no test specified"))
}

fn plan_node_verify(snap_path: &Path, req: &VerifyRequest) -> VerifyPlan {
    let has_test_script = node_package_has_test_script(snap_path);
    let (cmd, rationale) = if has_test_script {
        (
            "npm test",
            "detected package.json scripts.test; running npm test with CI=true",
        )
    } else {
        (
            "node --test",
            "detected package.json without custom scripts.test; running built-in `node --test`",
        )
    };
    let mut plan = VerifyPlan::simple("node", vec![cmd.into()], rationale);
    if req.scope == VerifyScope::Affected {
        plan.uncovered_scope.push(format!(
            "node toolchain ran full `{cmd}` (no isolated test mapping)"
        ));
    }
    plan
}

#[derive(Debug, Clone)]
struct VerifySubPlan {
    toolchain: String,
    commands: Vec<String>,
    fallback_commands: Vec<String>,
    fallback_uncovered: Vec<String>,
    selection_rationale: String,
    uncovered_scope: Vec<String>,
    work_subdir: Option<PathBuf>,
}

struct VerifyPlan {
    toolchain: String,
    commands: Vec<String>,
    fallback_commands: Vec<String>,
    fallback_uncovered: Vec<String>,
    selection_rationale: String,
    uncovered_scope: Vec<String>,
    work_subdir: Option<PathBuf>,
    extra_uncovered: Vec<String>,
    subplans: Vec<VerifySubPlan>,
}

impl VerifyPlan {
    fn simple(toolchain: &str, commands: Vec<String>, rationale: impl Into<String>) -> Self {
        Self::with_fallback(toolchain, commands, vec![], rationale)
    }

    fn with_fallback(
        toolchain: &str,
        commands: Vec<String>,
        fallback_commands: Vec<String>,
        rationale: impl Into<String>,
    ) -> Self {
        Self {
            toolchain: toolchain.to_string(),
            commands,
            fallback_commands,
            fallback_uncovered: vec![],
            selection_rationale: rationale.into(),
            uncovered_scope: vec![],
            work_subdir: None,
            extra_uncovered: vec![],
            subplans: vec![],
        }
    }

    fn set_work_subdir(&mut self, subdir: PathBuf) {
        for sub in &mut self.subplans {
            if sub.work_subdir.is_none() {
                sub.work_subdir = Some(subdir.clone());
            }
        }
        self.work_subdir = Some(subdir);
    }

    fn push_extra_uncovered(&mut self, item: String) {
        if !self.uncovered_scope.contains(&item) {
            self.uncovered_scope.push(item.clone());
        }
        if !self.extra_uncovered.contains(&item) {
            self.extra_uncovered.push(item);
        }
    }

    fn into_subplan(self) -> VerifySubPlan {
        VerifySubPlan {
            toolchain: self.toolchain,
            commands: self.commands,
            fallback_commands: self.fallback_commands,
            fallback_uncovered: self.fallback_uncovered,
            selection_rationale: self.selection_rationale,
            uncovered_scope: self.uncovered_scope,
            work_subdir: self.work_subdir,
        }
    }

    fn from_subplans(subplans: Vec<VerifySubPlan>, extra_uncovered: Vec<String>) -> Option<Self> {
        if subplans.is_empty() {
            return None;
        }
        let mut toolchains = Vec::new();
        for sub in &subplans {
            if !toolchains.iter().any(|t| t == &sub.toolchain) {
                toolchains.push(sub.toolchain.clone());
            }
        }
        let toolchain = toolchains.join("+");
        let commands = subplans
            .iter()
            .flat_map(|s| s.commands.iter().cloned())
            .collect();
        let fallback_commands = subplans
            .iter()
            .flat_map(|s| s.fallback_commands.iter().cloned())
            .collect();
        let fallback_uncovered = subplans
            .iter()
            .flat_map(|s| s.fallback_uncovered.iter().cloned())
            .collect();
        let selection_rationale = subplans
            .iter()
            .map(|s| s.selection_rationale.as_str())
            .collect::<Vec<_>>()
            .join("; ");
        let mut uncovered_scope = Vec::new();
        let mut seen = HashSet::new();
        for u in subplans
            .iter()
            .flat_map(|s| s.uncovered_scope.iter())
            .chain(extra_uncovered.iter())
        {
            if seen.insert(u.clone()) {
                uncovered_scope.push(u.clone());
            }
        }
        let work_subdir = if subplans.len() == 1 {
            subplans[0].work_subdir.clone()
        } else {
            None
        };
        Some(Self {
            toolchain,
            commands,
            fallback_commands,
            fallback_uncovered,
            selection_rationale,
            uncovered_scope,
            work_subdir,
            extra_uncovered,
            subplans,
        })
    }
}

#[derive(Debug, Clone)]
struct CargoPkgMeta {
    name: String,
    pkg_dir: PathBuf,
    rel_dir: String,
    has_lib: bool,
    lib_src_rel: Option<String>,
    has_doctests: bool,
    has_other_targets: bool,
    bins: Vec<(String, String)>,
    integration_tests: Vec<(String, PathBuf)>,
    deps: BTreeSet<String>,
}

fn build_cargo_metadata_sandbox_and_cmd(
    orig_root: &Path,
    snap_path: &Path,
    scratch_path: &Path,
    request: &VerifyRequest,
) -> Result<(SandboxSpec, PathBuf, PathBuf, String)> {
    let canon_orig = olem_proto::normalize_canon_path(orig_root);
    let canon_snap = olem_proto::normalize_canon_path(snap_path);
    let same_root = canon_orig == canon_snap;
    let (effective_snap, effective_target, cmd_str) = if same_root {
        let (ms, mt) = (scratch_path.join("snap"), scratch_path.join("target"));
        fs::create_dir_all(&ms)?;
        fs::create_dir_all(&mt)?;
        let cmd = format!(
            "cargo metadata --no-deps --format-version 1 --offline --locked --manifest-path {}",
            dap::quote_shell_arg(&canon_orig.join("Cargo.toml").to_string_lossy())
        );
        (ms, mt, cmd)
    } else {
        (
            snap_path.to_path_buf(),
            scratch_path.to_path_buf(),
            "cargo metadata --no-deps --format-version 1 --offline --locked".into(),
        )
    };
    let repo = discover_repo(orig_root);
    let mut spec = build_sandbox_spec_with_network(
        orig_root,
        &repo.common_dir,
        &effective_snap,
        &effective_target,
        "metadata",
        request.allow_network || resolve_user_verify_allow_network(),
        request.client_env.get("HOME").map(String::as_str),
    );
    #[cfg(target_os = "macos")]
    if same_root && let Some(ref mut profile) = spec.seatbelt_profile {
        let homes = collect_macos_home_variants(request.client_env.get("HOME").map(String::as_str));
        if !homes.iter().any(|h| *h == orig_root || *h == canon_orig) {
            let mut ro = String::new();
            for v in path_raw_and_canon(orig_root) {
                for hp in &homes {
                    append_ancestor_metadata_allows(&mut ro, &v, hp);
                }
                ro.push_str(&format!(
                    "(allow file-read* (subpath \"{}\")) ",
                    escape_sbpl_string(&v)
                ));
            }
            profile.push(' ');
            profile.push_str(&ro);
        }
    }
    spec.client_env = request.client_env.clone();
    Ok((spec, effective_snap, effective_target, cmd_str))
}

#[derive(Clone)]
struct CachedCargoPkgMeta {
    name: String,
    rel_dir: String,
    has_lib: bool,
    lib_src_rel: Option<String>,
    doctest_enabled: bool,
    has_other_targets: bool,
    bins: Vec<(String, String)>,
    integration_test_rels: Vec<(String, String)>,
    deps: BTreeSet<String>,
}

type CargoMetaCache = HashMap<(PathBuf, String), Vec<CachedCargoPkgMeta>>;

fn cargo_meta_cache() -> &'static olem_proto::Lock<CargoMetaCache> {
    static CACHE: OnceLock<olem_proto::Lock<CargoMetaCache>> = OnceLock::new();
    CACHE.get_or_init(|| olem_proto::Lock::new(HashMap::new()))
}

fn cargo_structure_fingerprint_from_hashes(file_hashes: &BTreeMap<String, String>) -> String {
    let mut h = blake3::Hasher::new();
    for (rel_norm, hex_digest) in file_hashes {
        let fname = rel_norm.rsplit('/').next().unwrap_or(rel_norm.as_str());
        if matches!(fname, "Cargo.toml" | "Cargo.lock")
            || rel_norm.starts_with(".cargo/")
            || rel_norm.contains("/.cargo/")
        {
            h.update(b"m:");
            h.update(rel_norm.as_bytes());
            h.update(&[0]);
            for b in hex_digest.bytes() {
                h.update(&[b.to_ascii_lowercase()]);
            }
        }
    }
    for rel_norm in file_hashes.keys() {
        let fname = rel_norm.rsplit('/').next().unwrap_or(rel_norm.as_str());
        if !(matches!(fname, "Cargo.toml" | "Cargo.lock")
            || rel_norm.starts_with(".cargo/")
            || rel_norm.contains("/.cargo/"))
            && rel_norm.ends_with(".rs")
        {
            h.update(b"r:");
            h.update(rel_norm.as_bytes());
            h.update(&[0]);
        }
    }
    h.finalize().to_hex().to_string()
}

fn cargo_structure_fingerprint(snap_path: &Path) -> String {
    let mut manifests = BTreeMap::new();
    let mut rs_paths = BTreeSet::new();
    for entry in build_verify_snapshot_walker(snap_path).build().flatten() {
        let src = entry.path();
        if src == snap_path || !entry.file_type().is_some_and(|ft| ft.is_file()) {
            continue;
        }
        let Ok(rel) = src.strip_prefix(snap_path) else {
            continue;
        };
        let rel_norm = rel.to_string_lossy().replace('\\', "/");
        let fname = entry.file_name().to_string_lossy();
        if matches!(fname.as_ref(), "Cargo.toml" | "Cargo.lock")
            || rel_norm.starts_with(".cargo/")
            || rel_norm.contains("/.cargo/")
        {
            manifests.insert(
                rel_norm,
                blake3::hash(&fs::read(src).unwrap_or_default())
                    .to_hex()
                    .to_string(),
            );
        } else if rel_norm.ends_with(".rs") {
            rs_paths.insert(rel_norm);
        }
    }
    let mut h = blake3::Hasher::new();
    for (rel, hex_digest) in manifests {
        h.update(b"m:");
        h.update(rel.as_bytes());
        h.update(&[0]);
        h.update(hex_digest.as_bytes());
    }
    for rel in rs_paths {
        h.update(b"r:");
        h.update(rel.as_bytes());
        h.update(&[0]);
    }
    h.finalize().to_hex().to_string()
}

fn materialize_cargo_pkgs(
    canon_snap_prefix: &Path,
    cached: &[CachedCargoPkgMeta],
) -> Vec<CargoPkgMeta> {
    cached
        .iter()
        .map(|c| {
            let pkg_dir = if c.rel_dir.is_empty() {
                canon_snap_prefix.to_path_buf()
            } else {
                canon_snap_prefix.join(&c.rel_dir)
            };
            let integration_tests = c
                .integration_test_rels
                .iter()
                .map(|(n, r)| (n.clone(), pkg_dir.join(r)))
                .collect();
            let has_doctests = c.doctest_enabled;
            CargoPkgMeta {
                name: c.name.clone(),
                pkg_dir,
                rel_dir: c.rel_dir.clone(),
                has_lib: c.has_lib,
                lib_src_rel: c.lib_src_rel.clone(),
                has_doctests,
                has_other_targets: c.has_other_targets,
                bins: c.bins.clone(),
                integration_tests,
                deps: c.deps.clone(),
            }
        })
        .collect()
}

fn discover_cargo_workspace_packages(
    orig_root: &Path,
    snap_path: &Path,
    request: &VerifyRequest,
    file_hashes: Option<&BTreeMap<String, String>>,
) -> Vec<CargoPkgMeta> {
    let canon_orig = olem_proto::normalize_canon_path(orig_root);
    let canon_snap_prefix = olem_proto::normalize_canon_path(snap_path);
    let fp = match file_hashes {
        Some(fh) => cargo_structure_fingerprint_from_hashes(fh),
        None => cargo_structure_fingerprint(&canon_snap_prefix),
    };
    let cache_key = (canon_orig, fp);
    if let Some(hit) = cargo_meta_cache().lock().get(&cache_key).cloned() {
        return materialize_cargo_pkgs(&canon_snap_prefix, &hit);
    }
    let meta_out = std::thread::scope(|s| {
        s.spawn(|| -> Option<CommandRunResult> {
            let scratch = TempDirGuard::new("olem-cargo-meta").ok()?;
            let scratch_path = olem_proto::try_normalize_canon_path(scratch.path()).ok()?;
            let (spec, es, et, cmd) =
                build_cargo_metadata_sandbox_and_cmd(orig_root, snap_path, &scratch_path, request)
                    .ok()?;
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .ok()?;
            rt.block_on(execute_command_unqueued(
                &spec,
                &cmd,
                &es,
                &et,
                Duration::from_secs(10),
            ))
            .ok()
            .filter(|o| o.passed)
        })
        .join()
        .ok()
        .flatten()
    });
    let Some(pkgs) = meta_out
        .and_then(|o| serde_json::from_slice::<Value>(&o.stdout).ok())
        .and_then(|j| j.get("packages")?.as_array().cloned())
    else {
        return fallback_single_pkg_meta(snap_path);
    };
    let mut cached_result = Vec::new();
    for p in &pkgs {
        let Some(name) = p.get("name").and_then(Value::as_str) else {
            continue;
        };
        let Some(raw_pkg_dir) = p
            .get("manifest_path")
            .and_then(Value::as_str)
            .and_then(|s| Path::new(s).parent())
        else {
            continue;
        };
        let pkg_dir = olem_proto::normalize_canon_path(raw_pkg_dir);
        let rel_dir = pkg_dir
            .strip_prefix(&canon_snap_prefix)
            .or_else(|_| pkg_dir.strip_prefix(snap_path))
            .map(|r| r.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        let (mut has_lib, mut doctest_enabled, mut has_other_targets) = (false, false, false);
        let (mut lib_src_rel, mut bins, mut integration_test_rels) = (None, Vec::new(), Vec::new());
        for t in p
            .get("targets")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let t_name = t.get("name").and_then(Value::as_str).unwrap_or("");
            let src_path = t
                .get("src_path")
                .and_then(Value::as_str)
                .map(PathBuf::from)
                .unwrap_or_default();
            let canon_src = olem_proto::normalize_canon_path(&src_path);
            let kinds: Vec<&str> = t
                .get("kind")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            if kinds
                .iter()
                .any(|k| matches!(*k, "lib" | "rlib" | "proc-macro" | "cdylib" | "dylib"))
            {
                has_lib = true;
                if lib_src_rel.is_none() {
                    lib_src_rel = canon_src
                        .strip_prefix(&pkg_dir)
                        .ok()
                        .map(|r| r.to_string_lossy().replace('\\', "/"));
                }
                if kinds
                    .iter()
                    .any(|k| matches!(*k, "lib" | "rlib" | "proc-macro"))
                    && t.get("doctest").and_then(Value::as_bool).unwrap_or(true)
                {
                    doctest_enabled = true;
                }
            }
            if kinds.contains(&"bin") {
                let rel_src = canon_src
                    .strip_prefix(&pkg_dir)
                    .map(|r| r.to_string_lossy().replace('\\', "/"))
                    .unwrap_or_else(|_| "src/main.rs".into());
                bins.push((t_name.into(), rel_src));
            }
            if kinds.contains(&"test") {
                let rel_test = canon_src
                    .strip_prefix(&pkg_dir)
                    .map(|r| r.to_string_lossy().replace('\\', "/"))
                    .unwrap_or_else(|_| canon_src.to_string_lossy().into_owned());
                integration_test_rels.push((t_name.into(), rel_test));
            }
            if kinds.iter().any(|k| matches!(*k, "example" | "bench")) {
                has_other_targets = true;
            }
        }
        let deps = p
            .get("dependencies")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|d| d.get("name").and_then(Value::as_str).map(str::to_string))
            .collect();
        cached_result.push(CachedCargoPkgMeta {
            name: name.into(),
            rel_dir,
            has_lib,
            lib_src_rel,
            doctest_enabled,
            has_other_targets,
            bins,
            integration_test_rels,
            deps,
        });
    }
    if cached_result.is_empty() {
        return fallback_single_pkg_meta(snap_path);
    }
    {
        let mut cache = cargo_meta_cache().lock();
        if cache.len() >= 64 {
            cache.clear();
        }
        cache.insert(cache_key, cached_result.clone());
    }
    materialize_cargo_pkgs(&canon_snap_prefix, &cached_result)
}

fn fallback_single_pkg_meta(snap_path: &Path) -> Vec<CargoPkgMeta> {
    let integration_tests = fs::read_dir(snap_path.join("tests"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            if p.extension().and_then(|x| x.to_str()) != Some("rs") {
                return None;
            }
            let stem = p.file_stem().and_then(|s| s.to_str())?.to_string();
            Some((stem, p))
        })
        .collect();
    let mut explicit_lib = None;
    let mut explicit_doctest = None;
    if let Ok(txt) = fs::read_to_string(snap_path.join("Cargo.toml")) {
        let mut in_lib = false;
        for line in txt
            .lines()
            .map(|l| l.split('#').next().unwrap_or("").trim())
        {
            if line.starts_with('[') && line.ends_with(']') {
                in_lib = line == "[lib]";
                continue;
            }
            if in_lib && let Some((k, v)) = line.split_once('=') {
                let key = k.trim();
                if key == "path" {
                    let c = v.trim().trim_matches(['"', '\'']).replace('\\', "/");
                    if !c.is_empty() {
                        explicit_lib = Some(c);
                    }
                } else if key == "doctest" {
                    match v.trim() {
                        "true" => explicit_doctest = Some(true),
                        "false" => explicit_doctest = Some(false),
                        _ => {}
                    }
                }
            }
        }
    }
    let lib_candidate = explicit_lib.unwrap_or_else(|| "src/lib.rs".into());
    let has_lib = snap_path.join(&lib_candidate).exists();
    vec![CargoPkgMeta {
        name: String::new(),
        pkg_dir: snap_path.to_path_buf(),
        rel_dir: String::new(),
        has_lib,
        lib_src_rel: has_lib.then_some(lib_candidate),
        has_doctests: has_lib && explicit_doctest.unwrap_or(true),
        has_other_targets: snap_path.join("examples").is_dir()
            || snap_path.join("benches").is_dir(),
        bins: if snap_path.join("src/main.rs").exists() {
            vec![("main".into(), "src/main.rs".into())]
        } else {
            Vec::new()
        },
        integration_tests,
        deps: BTreeSet::new(),
    }]
}

fn module_reexported_in_entry(
    pkg_dir: &Path,
    lib_src_rel: Option<&str>,
    mod_segments: &[String],
) -> bool {
    let Some(first_seg) = mod_segments.first() else {
        return false;
    };
    let entry_file = pkg_dir.join(lib_src_rel.unwrap_or("src/lib.rs"));
    let mut cur = entry_file
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| pkg_dir.join("src"));
    let mut candidates = vec![entry_file];
    for seg in mod_segments
        .iter()
        .take(mod_segments.len().saturating_sub(1))
    {
        cur = cur.join(seg);
        candidates.extend([cur.join("mod.rs"), cur.with_extension("rs")]);
    }
    candidates
        .into_iter()
        .filter_map(|p| fs::read_to_string(p).ok())
        .any(|src| {
            src.lines().map(str::trim).any(|t| {
                !t.starts_with("//")
                    && (t.contains("pub use ") || t.contains("pub(crate) use "))
                    && (t.contains(first_seg) || t.contains('*'))
            })
        })
}

fn extract_file_symbol_identifiers(abs_file: &Path) -> BTreeSet<String> {
    let Ok(bytes) = fs::read(abs_file) else {
        return BTreeSet::new();
    };
    extract_outline("", GrammarId::Rust, &DecodedFile::from_bytes(&bytes).text)
        .symbols
        .into_iter()
        .filter(|s| s.kind != "impl")
        .filter_map(|s| {
            s.name
                .rsplit("::")
                .next()
                .filter(|n| n.len() >= 2 && *n != "tests" && *n != "new")
                .map(str::to_string)
        })
        .collect()
}

fn workspace_full_cargo_commands(pkgs: &[CargoPkgMeta]) -> Vec<String> {
    let mut cmds = vec!["cargo test --workspace --all-targets --no-fail-fast".into()];
    let doc_pkgs: Vec<&CargoPkgMeta> = pkgs.iter().filter(|p| p.has_doctests).collect();
    if !doc_pkgs.is_empty() {
        if doc_pkgs.len() == 1 && doc_pkgs[0].name.is_empty() {
            cmds.push("cargo test --doc".into());
        } else if doc_pkgs.len() == pkgs.len() {
            cmds.push("cargo test --workspace --doc".into());
        } else {
            let flags: Vec<String> = doc_pkgs
                .iter()
                .filter(|p| !p.name.is_empty())
                .map(|p| format!("-p {}", p.name))
                .collect();
            cmds.push(if flags.is_empty() {
                "cargo test --doc".into()
            } else {
                format!("cargo test {} --doc", flags.join(" "))
            });
        }
    }
    cmds
}

fn minimal_cargo_filters(filters: &BTreeSet<String>) -> BTreeSet<String> {
    filters
        .iter()
        .filter(|f| !filters.iter().any(|o| o != *f && f.contains(o.as_str())))
        .cloned()
        .collect()
}

struct CargoTargetSelection {
    lib_filters: BTreeSet<String>,
    bins: BTreeSet<String>,
    tests: BTreeSet<String>,
}

fn cargo_plan_arg(arg: &str) -> String {
    if !arg.is_empty()
        && arg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_:-".contains(&b))
    {
        arg.into()
    } else {
        dap::quote_shell_arg(arg)
    }
}

impl CargoTargetSelection {
    fn commands(&self, pkg_flag: &str) -> Vec<String> {
        let mut commands = Vec::new();
        let minimal_lib = minimal_cargo_filters(&self.lib_filters);
        match minimal_lib.len() {
            0 => {}
            1 => commands.push(format!(
                "cargo test{pkg_flag} --lib {}",
                cargo_plan_arg(minimal_lib.iter().next().unwrap())
            )),
            _ => commands.push(format!(
                "cargo test{pkg_flag} --lib -- {}",
                minimal_lib
                    .iter()
                    .map(|f| cargo_plan_arg(f))
                    .collect::<Vec<_>>()
                    .join(" ")
            )),
        }
        let flags: Vec<String> = self
            .bins
            .iter()
            .map(|b| format!("--bin {}", cargo_plan_arg(b)))
            .chain(
                self.tests
                    .iter()
                    .map(|t| format!("--test {}", cargo_plan_arg(t))),
            )
            .collect();
        if !flags.is_empty() {
            commands.push(format!("cargo test{pkg_flag} {}", flags.join(" ")));
        }
        commands
    }
}

fn plan_cargo_verify(
    orig_root: &Path,
    snap_path: &Path,
    req: &VerifyRequest,
    file_hashes: Option<&BTreeMap<String, String>>,
) -> VerifyPlan {
    let pkgs = discover_cargo_workspace_packages(orig_root, snap_path, req, file_hashes);
    if pkgs.iter().all(|p| p.name.is_empty())
        && fs::read_to_string(snap_path.join("Cargo.toml")).is_ok_and(|s| s.contains("[workspace]"))
    {
        return VerifyPlan::simple(
            "cargo",
            vec![
                "cargo test --workspace --all-targets --no-fail-fast".into(),
                "cargo test --workspace --doc".into(),
            ],
            "offline metadata unavailable; conservatively verify workspace including doctests",
        );
    }
    if req.scope == VerifyScope::Full {
        return VerifyPlan::simple(
            "cargo",
            workspace_full_cargo_commands(&pkgs),
            "full verification scope requested (including enabled doctests)",
        );
    }
    let changed: Vec<String> = if !req.changed_files.is_empty() {
        req.changed_files
            .iter()
            .map(|p| p.replace('\\', "/"))
            .collect()
    } else {
        detect_git_changed_files(orig_root)
    };
    if changed.is_empty() {
        return VerifyPlan::simple(
            "cargo",
            workspace_full_cargo_commands(&pkgs),
            "no changed files detected; running full workspace test suite (including enabled doctests)",
        );
    }
    let has_root_pkg = pkgs.iter().any(|p| p.rel_dir.is_empty());
    if changed.iter().any(|p| {
        p == "Cargo.lock"
            || p.starts_with(".cargo/")
            || (p == "Cargo.toml" && (!has_root_pkg || pkgs.len() > 1))
    }) {
        return VerifyPlan::simple(
            "cargo",
            workspace_full_cargo_commands(&pkgs),
            format!(
                "workspace manifest/config modified ({}); escalated to full workspace suite",
                changed.join(", ")
            ),
        );
    }

    let (mut pkg_changes, mut unmapped_files): (BTreeMap<usize, Vec<String>>, Vec<String>) =
        (BTreeMap::new(), Vec::new());
    for file in &changed {
        let best = pkgs
            .iter()
            .enumerate()
            .filter_map(|(idx, pkg)| {
                if pkg.rel_dir.is_empty() {
                    Some((idx, 0))
                } else if file == &pkg.rel_dir
                    || file
                        .strip_prefix(&pkg.rel_dir)
                        .is_some_and(|r| r.starts_with('/'))
                {
                    Some((idx, pkg.rel_dir.len()))
                } else {
                    None
                }
            })
            .max_by_key(|&(_, len)| len);
        if let Some((idx, _)) = best {
            let rel = if pkgs[idx].rel_dir.is_empty() {
                file.clone()
            } else {
                file.strip_prefix(&pkgs[idx].rel_dir)
                    .unwrap_or(file)
                    .trim_start_matches('/')
                    .into()
            };
            pkg_changes.entry(idx).or_default().push(rel);
        } else {
            unmapped_files.push(file.clone());
        }
    }
    if pkg_changes.is_empty() {
        return VerifyPlan::simple(
            "cargo",
            workspace_full_cargo_commands(&pkgs),
            format!(
                "changed files ({}) outside isolated package scopes; running full workspace suite",
                unmapped_files.join(", ")
            ),
        );
    }

    let (mut commands, mut fallback_commands, mut uncovered, mut rationale_parts) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let mut rev_adj: HashMap<&str, Vec<usize>> = HashMap::new();
    for (idx, pkg) in pkgs.iter().enumerate() {
        for dep_name in &pkg.deps {
            rev_adj.entry(dep_name.as_str()).or_default().push(idx);
        }
    }
    let (mut reverse_dep_pkgs, mut bfs, mut visited) =
        (BTreeSet::new(), VecDeque::new(), BTreeSet::new());
    for &idx in pkg_changes.keys() {
        if !pkgs[idx].name.is_empty() && pkgs[idx].has_lib && visited.insert(idx) {
            bfs.push_back(idx);
        }
    }
    while let Some(cur) = bfs.pop_front() {
        for &dep in rev_adj.get(pkgs[cur].name.as_str()).into_iter().flatten() {
            if !pkg_changes.contains_key(&dep) {
                reverse_dep_pkgs.insert(dep);
            }
            if pkgs[dep].has_lib && visited.insert(dep) {
                bfs.push_back(dep);
            }
        }
    }

    let push_pkg_full = |out: &mut Vec<String>, pf: &str, has_doc: bool| {
        out.push(format!("cargo test{pf} --all-targets --no-fail-fast"));
        if has_doc {
            out.push(format!("cargo test{pf} --doc"));
        }
    };
    for (&pkg_idx, rel_files) in &pkg_changes {
        let pkg = &pkgs[pkg_idx];
        let pkg_flag = if pkg.name.is_empty() {
            String::new()
        } else {
            format!(" -p {}", pkg.name)
        };
        let pkg_label = if pkg.name.is_empty() {
            "<root>"
        } else {
            pkg.name.as_str()
        };
        if rel_files.iter().any(|p| {
            matches!(
                p.as_str(),
                "Cargo.toml" | "build.rs" | "src/lib.rs" | "src/types.rs" | "src/models.rs"
            ) || pkg.lib_src_rel.as_deref() == Some(p.as_str())
                || p.ends_with("/types.rs")
                || p.ends_with("/models.rs")
        }) {
            push_pkg_full(&mut commands, &pkg_flag, pkg.has_doctests);
            rationale_parts.push(format!("{pkg_label}: full package (--all-targets)"));
            continue;
        }
        let (mut lib_filters, mut selected_bins, mut selected_int_tests) =
            (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
        let (mut candidate_symbols, mut module_stems, mut any_reexported, mut has_unclassified) =
            (BTreeSet::new(), BTreeSet::new(), false, false);
        let lib_dir_prefix = pkg.lib_src_rel.as_deref().map(|lr| {
            lr.rsplit_once('/')
                .map(|(d, _)| format!("{d}/"))
                .unwrap_or_default()
        });
        for rel in rel_files {
            if let Some(rest) = rel.strip_prefix("tests/") {
                let seg = rest.split('/').next().unwrap_or(rest);
                selected_int_tests.insert(
                    Path::new(seg)
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or(seg)
                        .into(),
                );
                continue;
            }
            if let Some((bin_name, _)) = pkg.bins.iter().find(|(_, b_rel)| b_rel == rel) {
                selected_bins.insert(bin_name.clone());
                candidate_symbols.extend(extract_file_symbol_identifiers(&pkg.pkg_dir.join(rel)));
                continue;
            }
            if rel == "src/main.rs" {
                if let Some((b_name, _)) = pkg.bins.first() {
                    selected_bins.insert(b_name.clone());
                } else {
                    has_unclassified = true;
                }
                continue;
            }
            let stripped_rs = lib_dir_prefix
                .as_deref()
                .and_then(|pref| {
                    if pref.is_empty() {
                        Some(rel.as_str())
                    } else {
                        rel.strip_prefix(pref)
                    }
                })
                .or_else(|| rel.strip_prefix("src/"))
                .and_then(|s| s.strip_suffix(".rs"));
            if let Some(src_sub) = stripped_rs {
                let mut segs: Vec<String> = src_sub
                    .split('/')
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect();
                if segs.last().map(String::as_str) == Some("mod") {
                    segs.pop();
                }
                if segs.is_empty() {
                    has_unclassified = true;
                } else {
                    if let Some(last) = segs.last() {
                        module_stems.insert(last.clone());
                    }
                    lib_filters.insert(segs.join("::"));
                    if module_reexported_in_entry(&pkg.pkg_dir, pkg.lib_src_rel.as_deref(), &segs) {
                        any_reexported = true;
                    }
                    candidate_symbols
                        .extend(extract_file_symbol_identifiers(&pkg.pkg_dir.join(rel)));
                }
            } else {
                has_unclassified = true;
            }
        }
        if has_unclassified
            || (lib_filters.is_empty() && selected_bins.is_empty() && selected_int_tests.is_empty())
        {
            push_pkg_full(&mut commands, &pkg_flag, pkg.has_doctests);
            rationale_parts.push(format!(
                "{pkg_label}: fallback full package (--all-targets)"
            ));
            continue;
        }
        for (test_name, test_abs_path) in &pkg.integration_tests {
            if any_reexported
                || fs::read_to_string(test_abs_path).is_ok_and(|src| {
                    module_stems.iter().any(|s| src.contains(s))
                        || candidate_symbols.iter().any(|s| src.contains(s))
                })
            {
                selected_int_tests.insert(test_name.clone());
            }
        }
        lib_filters = minimal_cargo_filters(&lib_filters);
        if !pkg.has_lib && !lib_filters.is_empty() {
            selected_bins.extend(pkg.bins.iter().map(|(b, _)| b.clone()));
        }
        let selection = CargoTargetSelection {
            lib_filters: if pkg.has_lib {
                lib_filters.clone()
            } else {
                BTreeSet::new()
            },
            bins: selected_bins.clone(),
            tests: selected_int_tests.clone(),
        };
        if selection.lib_filters.len()
            + usize::from(!selection.bins.is_empty() || !selection.tests.is_empty())
            >= 4
        {
            push_pkg_full(&mut commands, &pkg_flag, pkg.has_doctests);
            rationale_parts.push(format!(
                "{pkg_label}: batched full package (fragment threshold)"
            ));
            continue;
        }
        let all_covered = !pkg.has_other_targets
            && (!pkg.has_lib || !selection.lib_filters.is_empty())
            && selection.bins.len() == pkg.bins.len()
            && selection.tests.len() == pkg.integration_tests.len();
        commands.extend(selection.commands(&pkg_flag));
        if !all_covered {
            commands.push(format!("cargo check{pkg_flag} --all-targets"));
        }
        push_pkg_full(&mut fallback_commands, &pkg_flag, pkg.has_doctests);
        let prefix = if pkg.rel_dir.is_empty() {
            String::new()
        } else {
            format!("{}/", pkg.rel_dir)
        };
        for (test_name, _) in &pkg.integration_tests {
            if !selected_int_tests.contains(test_name) {
                uncovered.push(format!("integration test `{prefix}tests/{test_name}.rs`"));
            }
        }
        let lf_s = lib_filters.iter().cloned().collect::<Vec<_>>().join(", ");
        uncovered.push(format!("unrelated unit/doc tests in package `{pkg_label}` outside [{lf_s}] (run scope=\"full\" for complete coverage)"));
        rationale_parts.push(format!(
            "{pkg_label}: lib=[{lf_s}], bins=[{}], int_tests=[{}]{}",
            selected_bins.into_iter().collect::<Vec<_>>().join(", "),
            selected_int_tests
                .into_iter()
                .collect::<Vec<_>>()
                .join(", "),
            if any_reexported {
                " (re-exported via parent/root)"
            } else {
                ""
            }
        ));
    }

    let rev_dep_indices: BTreeSet<usize> = reverse_dep_pkgs
        .into_iter()
        .filter(|i| !pkg_changes.contains_key(i) && !pkgs[*i].name.is_empty())
        .collect();
    let rev_dep_list: Vec<&CargoPkgMeta> = rev_dep_indices.iter().map(|&i| &pkgs[i]).collect();
    if !rev_dep_list.is_empty() {
        let p_flags: Vec<String> = rev_dep_list
            .iter()
            .map(|p| format!("-p {}", p.name))
            .collect();
        commands.push(format!(
            "cargo test {} --all-targets --no-fail-fast",
            p_flags.join(" ")
        ));
        let doc_flags: Vec<String> = rev_dep_list
            .iter()
            .filter(|p| p.has_doctests)
            .map(|p| format!("-p {}", p.name))
            .collect();
        if !doc_flags.is_empty() {
            commands.push(format!("cargo test {} --doc", doc_flags.join(" ")));
        }
        rationale_parts.push(format!(
            "transitive reverse-dependents: [{}]",
            rev_dep_list
                .iter()
                .map(|p| p.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    let mut fallback_uncovered = Vec::new();
    let untouched_pkgs: Vec<&str> = pkgs
        .iter()
        .enumerate()
        .filter(|(idx, p)| {
            !p.name.is_empty() && !pkg_changes.contains_key(idx) && !rev_dep_indices.contains(idx)
        })
        .map(|(_, p)| p.name.as_str())
        .collect();
    if !untouched_pkgs.is_empty() {
        let msg = format!(
            "workspace packages outside affected dependency cone were not verified: [{}] (run scope=\"full\" for complete coverage)",
            untouched_pkgs.join(", ")
        );
        uncovered.push(msg.clone());
        fallback_uncovered.push(msg);
    }
    let mut seen = BTreeSet::new();
    commands.retain(|c| seen.insert(c.clone()));
    VerifyPlan {
        toolchain: "cargo".into(),
        commands,
        fallback_commands,
        fallback_uncovered,
        uncovered_scope: uncovered,
        selection_rationale: format!(
            "selected affected targets from [{}]: {}",
            changed.join(", "),
            rationale_parts.join("; ")
        ),
        work_subdir: None,
        extra_uncovered: vec![],
        subplans: vec![],
    }
}

fn detect_git_changed_files_single(root: &Path) -> Vec<String> {
    let mut cmd = Command::new("git");
    cmd.args(["status", "--porcelain"]).current_dir(root);
    olem_proto::configure_no_window_std(&mut cmd, false);
    let Ok(out) = cmd.output() else {
        return vec![];
    };
    if !out.status.success() {
        return vec![];
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| l.len() > 3)
        .map(|l| l[3..].trim().into())
        .collect()
}

fn detect_git_changed_files(root: &Path) -> Vec<String> {
    if olem_proto::discover_repo_fast(root).is_git_repo {
        return detect_git_changed_files_single(root);
    }
    let topo = olem_proto::discover_container_topology(root);
    let mut all = Vec::new();
    for sub in topo.git_subrepos().take(16) {
        for rel in detect_git_changed_files_single(&sub.abs_root) {
            let norm = rel.replace('\\', "/");
            all.push(format!("{}/{}", sub.rel_prefix, norm.trim_start_matches("./")));
        }
    }
    all
}

fn hash_file_streaming(path: &Path) -> Result<String> {
    let mut f = fs::File::open(path)
        .with_context(|| format!("failed to open '{}' for hashing", path.display()))?;
    let (mut hasher, mut buf) = (blake3::Hasher::new(), [0u8; 65536]);
    let mut total_bytes = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total_bytes = total_bytes.saturating_add(n as u64);
    }
    olem_proto::record_disk_read(total_bytes);
    Ok(hasher.finalize().to_hex().to_string())
}

fn is_critical_verify_path(rel_norm: &str, explicit_expected_paths: &[String]) -> bool {
    explicit_expected_paths.iter().any(|p| p == rel_norm)
        || matches!(
            rel_norm,
            "Cargo.toml" | "Cargo.lock" | "package.json" | "pyproject.toml" | "go.mod" | "Makefile"
        )
        || [
            "src/",
            "crates/",
            "tests/",
            "benches/",
            "examples/",
            "lib/",
            "pkg/",
            "cmd/",
            "app/",
        ]
        .iter()
        .any(|p| rel_norm.starts_with(p))
}

fn is_permission_denied_err(err: &anyhow::Error) -> bool {
    err.chain().any(|e| {
        e.downcast_ref::<std::io::Error>()
            .is_some_and(|i| i.kind() == std::io::ErrorKind::PermissionDenied)
    }) || {
        let m = err.to_string().to_ascii_lowercase();
        m.contains("permission denied") || m.contains("os error 13")
    }
}

fn file_mode_fingerprint(path: &Path) -> Result<u32> {
    Ok(file_mode_from_meta(
        &fs::symlink_metadata(path)
            .with_context(|| format!("failed to stat '{}' for mode fingerprint", path.display()))?,
    ))
}

fn file_mode_from_meta(meta: &fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o7777
    }
    #[cfg(not(unix))]
    {
        u32::from(meta.permissions().readonly())
    }
}

fn record_ancestor_dir_modes(
    canon_root: &Path,
    rel_norm: &str,
    dir_modes: &mut BTreeMap<String, u32>,
) {
    let mut cur = rel_norm;
    while let Some((parent, _)) = cur.rsplit_once('/') {
        if parent.is_empty() {
            break;
        }
        if !dir_modes.contains_key(parent)
            && let Ok(mode) = file_mode_fingerprint(&canon_root.join(parent))
        {
            dir_modes.insert(parent.into(), mode);
        }
        cur = parent;
    }
}

fn compute_manifest_snapshot_id(
    file_hashes: &BTreeMap<String, String>,
    file_modes: &BTreeMap<String, u32>,
    dir_modes: &BTreeMap<String, u32>,
    symlink_targets: &BTreeMap<String, String>,
    dependencies: &NodeDependencies,
    php_vendor_stamps: &BTreeMap<String, String>,
) -> String {
    let mut h = blake3::Hasher::new();
    for (vendor_rel, stamp) in php_vendor_stamps {
        h.update(b"php-vendor\0");
        h.update(vendor_rel.as_bytes());
        h.update(&[0]);
        h.update(stamp.as_bytes());
        h.update(&[0]);
    }
    match dependencies {
        NodeDependencies::Absent => {}
        NodeDependencies::Local { stamp, .. } => {
            h.update(b"node_modules\0");
            h.update(stamp.as_bytes());
        }
        NodeDependencies::Shared { .. } => {
            h.update(b"shared-node_modules\0");
        }
    }
    for (rel, hash) in file_hashes {
        h.update(rel.as_bytes());
        h.update(&[0]);
        h.update(hash.as_bytes());
        h.update(&[0]);
        h.update(b"mode:");
        h.update(&file_modes.get(rel).copied().unwrap_or(0).to_le_bytes());
        h.update(&[0]);
    }
    for (rel, mode) in dir_modes {
        h.update(b"dir:");
        h.update(rel.as_bytes());
        h.update(&[0]);
        h.update(&mode.to_le_bytes());
        h.update(&[0]);
    }
    for (rel, target) in symlink_targets {
        h.update(b"sym:");
        h.update(rel.as_bytes());
        h.update(&[0]);
        h.update(target.as_bytes());
        h.update(&[0]);
    }
    format!("snap-{}", &h.finalize().to_hex()[..16])
}

/// Returns `true` strictly for Olem's own transient atomic-edit and rollback staging files.
pub fn is_olem_transient_staging_file(name: &str, is_dir: bool) -> bool {
    !is_dir && name.starts_with(".olem-atomic-stage-") && name.ends_with(".tmp")
}

fn is_legacy_olem_tmp_name(name: &str) -> bool {
    name.strip_prefix(".olem-tmp-")
        .is_some_and(|rest| rest.len() == 32 && rest.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn is_git_tracked_legacy_tmp(canon_root: &Path, rel_norm: &str) -> bool {
    olem_proto::discover_gix_repo_isolated(canon_root)
        .and_then(|repo| {
            let tree = repo.head_commit().ok()?.tree().ok()?;
            tree.lookup_entry_by_path(rel_norm)
                .ok()
                .flatten()
                .map(|_| ())
        })
        .is_some()
}

fn build_verify_snapshot_walker(canon_root: &Path) -> WalkBuilder {
    build_verify_snapshot_walker_with_global_ignore(
        canon_root,
        olem_proto::resolve_global_gitignore(),
    )
}

fn build_verify_snapshot_walker_with_global_ignore(
    canon_root: &Path,
    global_ignore: Option<PathBuf>,
) -> WalkBuilder {
    let root_buf = canon_root.to_path_buf();
    let has_root_gi = olem_proto::root_has_gitignore_coverage(canon_root);
    let extra_ignore = Arc::new(olem_proto::load_workspace_ignore_config(canon_root));
    let extra_patterns = olem_graph::build_extra_ignore_matcher(canon_root, &extra_ignore);
    let tracked_cache: Arc<olem_proto::Lock<HashMap<String, bool>>> =
        Arc::new(olem_proto::Lock::new(HashMap::new()));
    let mut walker = WalkBuilder::new(canon_root);
    walker
        .hidden(false)
        .require_git(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .ignore(true);
    if let Some(g) = global_ignore {
        let _ = walker.add_ignore(g);
    }
    walker.filter_entry(move |entry| {
        if entry.depth() == 0 {
            return true;
        }
        let name = entry.file_name().to_string_lossy();
        let is_dir = entry.file_type().is_some_and(|ft| ft.is_dir());
        if is_olem_transient_staging_file(name.as_ref(), is_dir) {
            return false;
        }
        if let Some(ref pat_gi) = extra_patterns
            && pat_gi.matched(entry.path(), is_dir).is_ignore()
        {
            return false;
        }
        if olem_proto::should_prune_verify_snapshot_entry(
            &root_buf,
            entry.path(),
            name.as_ref(),
            is_dir,
            &root_buf,
            has_root_gi,
            Some(&extra_ignore),
        ) {
            return false;
        }
        if !is_dir && is_legacy_olem_tmp_name(name.as_ref()) {
            let Ok(rel) = entry.path().strip_prefix(&root_buf) else {
                return false;
            };
            let rel_norm = rel.to_string_lossy().replace('\\', "/");
            return *tracked_cache
                .lock()
                .entry(rel_norm.clone())
                .or_insert_with(|| is_git_tracked_legacy_tmp(&root_buf, &rel_norm));
        }
        true
    });
    walker
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
struct FileStamp {
    mtime_secs: i64,
    mtime_nanos: u32,
    ctime_secs: i64,
    ctime_nanos: i64,
    dev: u64,
    ino: u64,
    len: u64,
    mode: u32,
}

fn file_stamp_from_meta(path: &Path, meta: &fs::Metadata) -> FileStamp {
    let (mtime_secs, mtime_nanos, len) = metadata_mtime_tuple(meta).unwrap_or((0, 0, meta.len()));
    let mode = file_mode_from_meta(meta);
    #[cfg(unix)]
    let (dev, ino, ctime_secs, ctime_nanos) = {
        let _ = path;
        use std::os::unix::fs::MetadataExt;
        (meta.dev(), meta.ino(), meta.ctime(), meta.ctime_nsec())
    };
    #[cfg(windows)]
    let (dev, ino, ctime_secs, ctime_nanos) =
        olem_proto::query_file_os_identity(path).unwrap_or((0, 0, 0, 0));
    #[cfg(not(any(unix, windows)))]
    let (dev, ino, ctime_secs, ctime_nanos) = {
        let _ = path;
        (0u64, 0u64, 0i64, 0i64)
    };
    FileStamp {
        mtime_secs,
        mtime_nanos,
        ctime_secs,
        ctime_nanos,
        dev,
        ino,
        len,
        mode,
    }
}

fn rel_path_norm(rel: &Path) -> String {
    if let Some(s) = rel.to_str()
        && !s.contains('\\')
    {
        return s.to_owned();
    }
    rel.to_string_lossy().replace('\\', "/")
}

fn non_dep_git_tracked_paths(canon_root: &Path) -> Vec<String> {
    olem_proto::collect_git_tracked_rel_paths(canon_root)
        .into_iter()
        .filter(|norm| !(norm.starts_with("node_modules/") || norm.contains("/node_modules/")))
        .collect()
}

fn collect_worktree_stamps(
    canon_root: &Path,
    explicit_expected_paths: &[String],
) -> HashMap<String, FileStamp> {
    let mut stamps = HashMap::new();
    for entry in build_verify_snapshot_walker(canon_root).build().flatten() {
        let src = entry.path();
        if src == canon_root || !entry.file_type().is_some_and(|ft| ft.is_file()) {
            continue;
        }
        if let Ok(rel) = src.strip_prefix(canon_root)
            && let Some(meta) = entry
                .metadata()
                .ok()
                .or_else(|| fs::symlink_metadata(src).ok())
        {
            stamps.insert(rel_path_norm(rel), file_stamp_from_meta(src, &meta));
        }
    }
    for norm in explicit_expected_paths {
        if !stamps.contains_key(norm) {
            let p = canon_root.join(norm);
            if let Ok(meta) = fs::symlink_metadata(&p)
                && meta.file_type().is_file()
            {
                stamps.insert(norm.clone(), file_stamp_from_meta(&p, &meta));
            }
        }
    }
    for norm in non_dep_git_tracked_paths(canon_root) {
        if !stamps.contains_key(&norm)
            && let Ok(c) = olem_proto::try_normalize_canon_path(&canon_root.join(&norm))
            && c.starts_with(canon_root)
            && !is_sensitive_path(&c)
            && let Ok(meta) = fs::symlink_metadata(&c)
            && meta.file_type().is_file()
        {
            stamps.insert(norm, file_stamp_from_meta(&c, &meta));
        }
    }
    stamps
}

fn first_worktree_stamp_drift(
    pre: &HashMap<String, FileStamp>,
    post: &HashMap<String, FileStamp>,
) -> Option<String> {
    post.iter()
        .find(|(k, v)| pre.get(*k) != Some(*v))
        .map(|(k, _)| k.clone())
        .or_else(|| pre.keys().find(|k| !post.contains_key(*k)).cloned())
}

// Apply accepts absolute paths and symlink aliases. Resolve them on the source
// side only, so joining a snapshot destination can never select the host file.
fn snapshot_paths<'a>(root: &Path, paths: impl Iterator<Item = &'a String>) -> Result<Vec<String>> {
    paths
        .map(|path| {
            let source = root.join(path.replace('\\', "/"));
            let resolved = match olem_proto::try_normalize_canon_path(&source) {
                Ok(p) => p,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => source,
                Err(e) => {
                    return Err(e)
                        .with_context(|| format!("cannot resolve expected file {path:?}"));
                }
            };
            let rel = olem_proto::strip_prefix_platform(&resolved, root).with_context(|| {
                format!("expected_post_apply_hashes[{path:?}] is outside the workspace")
            })?;
            let norm = rel
                .to_str()
                .context("expected file path is not UTF-8")?
                .replace('\\', "/");
            anyhow::ensure!(
                !norm.is_empty()
                    && Path::new(&norm)
                        .components()
                        .all(|c| matches!(c, std::path::Component::Normal(_))),
                "expected_post_apply_hashes[{path:?}] must identify a file inside the workspace"
            );
            Ok(norm)
        })
        .collect()
}

pub fn compute_input_snapshot_id(
    source_root: &Path,
    explicit_expected_paths: &[String],
) -> Result<String> {
    let canon_root = olem_proto::normalize_canon_path(source_root);
    let normalized = snapshot_paths(&canon_root, explicit_expected_paths.iter())?;
    let explicit_expected_paths = normalized.as_slice();
    let (mut file_hashes, mut file_modes, mut dir_modes, mut symlink_targets) = (
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeMap::new(),
    );
    for entry in build_verify_snapshot_walker(&canon_root).build().flatten() {
        let src = entry.path();
        if src == canon_root {
            continue;
        }
        let (Ok(rel), Some(ft)) = (src.strip_prefix(&canon_root), entry.file_type()) else {
            continue;
        };
        let rel_norm = rel.to_string_lossy().replace('\\', "/");
        if ft.is_dir() {
            match file_mode_fingerprint(src) {
                Ok(mode) => {
                    dir_modes.insert(rel_norm, mode);
                }
                Err(e)
                    if is_permission_denied_err(&e)
                        && !is_critical_verify_path(&rel_norm, explicit_expected_paths) => {}
                Err(e) => return Err(e),
            }
        } else if ft.is_symlink() {
            if let Ok(t) = fs::read_link(src) {
                symlink_targets.insert(rel_norm, t.to_string_lossy().into_owned());
            }
        } else if ft.is_file() {
            match hash_file_streaming(src).and_then(|h| Ok((h, file_mode_fingerprint(src)?))) {
                Ok((h, m)) => {
                    file_modes.insert(rel_norm.clone(), m);
                    file_hashes.insert(rel_norm, h);
                }
                Err(e)
                    if is_permission_denied_err(&e)
                        && !is_critical_verify_path(&rel_norm, explicit_expected_paths) => {}
                Err(e) => return Err(e),
            }
        }
    }
    for norm in normalized
        .into_iter()
        .chain(non_dep_git_tracked_paths(&canon_root))
    {
        if file_hashes.contains_key(&norm) {
            continue;
        }
        if let Ok(c) = olem_proto::try_normalize_canon_path(&canon_root.join(&norm))
            && c.starts_with(&canon_root)
            && c.is_file()
            && !is_sensitive_path(&c)
        {
            let (h, m) = (hash_file_streaming(&c)?, file_mode_fingerprint(&c)?);
            record_ancestor_dir_modes(&canon_root, &norm, &mut dir_modes);
            file_modes.insert(norm.clone(), m);
            file_hashes.insert(norm, h);
        }
    }
    let dependencies = inspect_node_dependencies(&canon_root, None)?;
    let php_stamps = php_vendor_mirror_stamps(&canon_root, &file_hashes);
    Ok(compute_manifest_snapshot_id(
        &file_hashes,
        &file_modes,
        &dir_modes,
        &symlink_targets,
        &dependencies,
        &php_stamps,
    ))
}

const SNAPSHOT_MANIFEST_VERSION: u32 = 3;
const DEP_BASELINE_VERSION: u32 = 2;
const RACY_IDENTITY_NANOS_MARGIN: i64 = 20_000_000; // 20ms (> coarse kernel FS timer ticks)
const RACY_IDENTITY_SECS_MARGIN: i64 = 2;

fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    static ATOMIC_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let fname = path
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or("manifest");
    let seq = ATOMIC_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = parent.join(format!(".{fname}.tmp-{}-{seq}", std::process::id()));
    if let Err(e) = fs::write(&tmp, bytes) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, path) {
        #[cfg(windows)]
        {
            let _ = fs::remove_file(path);
            if fs::rename(&tmp, path).is_ok() {
                return Ok(());
            }
        }
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
struct FileMetaIdentity {
    dev: u64,
    ino: u64,
    mtime_secs: i64,
    mtime_nanos: u32,
    ctime_secs: i64,
    ctime_nanos: i64,
    len: u64,
    mode: u32,
}

#[cfg(unix)]
fn extract_file_meta_identity(path: &Path, meta: &fs::Metadata) -> Option<FileMetaIdentity> {
    let _ = path;
    use std::os::unix::fs::MetadataExt;
    let (mtime_secs, mtime_nanos, len) = metadata_mtime_tuple(meta)?;
    let ino = meta.ino();
    if ino == 0 {
        return None;
    }
    Some(FileMetaIdentity {
        dev: meta.dev(),
        ino,
        mtime_secs,
        mtime_nanos,
        ctime_secs: meta.ctime(),
        ctime_nanos: meta.ctime_nsec(),
        len,
        mode: file_mode_from_meta(meta),
    })
}

#[cfg(windows)]
fn extract_file_meta_identity(path: &Path, meta: &fs::Metadata) -> Option<FileMetaIdentity> {
    let (mtime_secs, mtime_nanos, len) = metadata_mtime_tuple(meta)?;
    let (dev, ino, ctime_secs, ctime_nanos) = olem_proto::query_file_os_identity(path)?;
    Some(FileMetaIdentity {
        dev,
        ino,
        mtime_secs,
        mtime_nanos,
        ctime_secs,
        ctime_nanos,
        len,
        mode: file_mode_from_meta(meta),
    })
}

#[cfg(not(any(unix, windows)))]
fn extract_file_meta_identity(_path: &Path, _meta: &fs::Metadata) -> Option<FileMetaIdentity> {
    None
}

fn current_epoch_timestamp() -> (i64, i64) {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, i64::from(d.subsec_nanos())),
        Err(_) => (0, 0),
    }
}

fn timestamp_settled_before(ts_secs: i64, ts_nanos: i64, ref_ts: (i64, i64)) -> bool {
    if ts_secs <= 0 || ref_ts.0 <= 0 {
        return false;
    }
    if ts_nanos != 0 {
        let delta_ns = (ref_ts.0 - ts_secs)
            .saturating_mul(1_000_000_000)
            .saturating_add(ref_ts.1 - ts_nanos);
        delta_ns >= RACY_IDENTITY_NANOS_MARGIN
    } else {
        ref_ts.0.saturating_sub(RACY_IDENTITY_SECS_MARGIN) >= ts_secs
    }
}

fn identity_settled_before_now(id: &FileMetaIdentity, now: (i64, i64)) -> bool {
    timestamp_settled_before(id.ctime_secs, id.ctime_nanos, now)
        && timestamp_settled_before(id.mtime_secs, i64::from(id.mtime_nanos), now)
}

fn identity_wait_ns_until_settled(id: &FileMetaIdentity, now: (i64, i64)) -> u64 {
    let mut need_ns = 0i64;
    if id.ctime_secs > 0 && id.ctime_nanos != 0 {
        let age = (now.0 - id.ctime_secs)
            .saturating_mul(1_000_000_000)
            .saturating_add(now.1 - id.ctime_nanos);
        if age < RACY_IDENTITY_NANOS_MARGIN {
            need_ns = need_ns.max(RACY_IDENTITY_NANOS_MARGIN - age);
        }
    }
    if id.mtime_secs > 0 && id.mtime_nanos != 0 {
        let age = (now.0 - id.mtime_secs)
            .saturating_mul(1_000_000_000)
            .saturating_add(now.1 - i64::from(id.mtime_nanos));
        if age < RACY_IDENTITY_NANOS_MARGIN {
            need_ns = need_ns.max(RACY_IDENTITY_NANOS_MARGIN - age);
        }
    }
    need_ns.clamp(0, RACY_IDENTITY_NANOS_MARGIN) as u64
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct ManifestFileEntry {
    src_identity: Option<FileMetaIdentity>,
    dst_identity: Option<FileMetaIdentity>,
    src_mtime_secs: i64,
    src_mtime_nanos: u32,
    dst_mtime_secs: i64,
    dst_mtime_nanos: u32,
    len: u64,
    mode: u32,
    blake3_hash: String,
    was_cow: bool,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
struct PersistentSnapshotManifest {
    version: u32,
    files: HashMap<String, ManifestFileEntry>,
    restricted_dirs: Vec<String>,
    #[serde(default)]
    nm_roots: Vec<String>,
    #[serde(default)]
    snap_dep_stamps: BTreeMap<String, SnapDepRootManifest>,
    #[serde(default)]
    php_vendor_stamps: BTreeMap<String, String>,
}

fn metadata_mtime_tuple(meta: &fs::Metadata) -> Option<(i64, u32, u64)> {
    let mtime = meta.modified().ok()?;
    let dur = mtime.duration_since(std::time::UNIX_EPOCH).ok()?;
    Some((dur.as_secs() as i64, dur.subsec_nanos(), meta.len()))
}

fn remove_file_or_symlink(path: &Path, meta: &fs::Metadata) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileTypeExt;
        let ft = meta.file_type();
        if ft.is_symlink_dir() {
            return fs::remove_dir(path);
        }
        let mut perms = meta.permissions();
        if perms.readonly() {
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            // Directory junctions/reparse points on Windows also require `remove_dir`.
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && ft.is_symlink() => {
                fs::remove_dir(path)
            }
            Err(e) => Err(e),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        fs::remove_file(path)
    }
}

fn remove_path_any(path: &Path) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_dir() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
        }
        #[cfg(windows)]
        make_tree_writable_for_remove(path);
        let _ = fs::remove_dir_all(path);
    } else {
        let _ = remove_file_or_symlink(path, &meta);
    }
}

fn make_tree_writable_for_remove(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_dir() {
            make_tree_writable_for_remove(&entry.path());
        }
        #[cfg(windows)]
        if ft.is_file()
            && let Ok(m) = entry.metadata()
        {
            let mut perms = m.permissions();
            if perms.readonly() {
                #[allow(clippy::permissions_set_readonly_false)]
                perms.set_readonly(false);
                let _ = fs::set_permissions(entry.path(), perms);
            }
        }
    }
}

const NODE_DEPS_MAX_ENTRIES: usize = 200_000;
const NODE_DEPS_MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const NODE_DEPS_SEED_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
enum DepEntryKind {
    Dir,
    File {
        identity: Option<FileMetaIdentity>,
        mtime_secs: i64,
        mtime_nanos: u32,
        len: u64,
        mode: u32,
    },
    Symlink {
        target: String,
    },
}

#[derive(Debug, Clone)]
struct DepEntryRecord {
    nm_root: PathBuf,
    rel: PathBuf,
    rel_norm: String,
    kind: DepEntryKind,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct SnapDepRootManifest {
    baseline_stamp: String,
    root_dir_identity: FileMetaIdentity,
    tree_digest: String,
    entry_count: usize,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
struct DepBaselineRootsMeta {
    version: u32,
    root_stamps: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
struct DepBaselineManifest {
    version: u32,
    root_stamps: BTreeMap<String, String>,
    entries: BTreeMap<String, DepEntryKind>,
}

#[derive(Debug, PartialEq, Eq)]
enum NodeDependencies {
    Absent,
    Local {
        stamp: blake3::Hash,
        roots: Vec<PathBuf>,
        root_stamps: BTreeMap<PathBuf, String>,
        file_count: usize,
    },
    Shared {
        reason: &'static str,
        roots: Vec<PathBuf>,
        scanned_files: usize,
    },
}

fn discover_node_module_roots(root: &Path) -> Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    let has_root_gi = olem_proto::root_has_gitignore_coverage(root);
    let extra_ignore = olem_proto::load_workspace_ignore_config(root);
    let mut queue = std::collections::VecDeque::from([(root.to_path_buf(), 0usize)]);
    while let Some((dir, depth)) = queue.pop_front() {
        let nm = dir.join("node_modules");
        if nm.try_exists()?
            && let Ok(rel) = nm.strip_prefix(root)
        {
            found.push(rel.to_path_buf());
        }
        if depth >= 4 {
            continue;
        }
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for entry in rd.flatten() {
            let Ok(ft) = entry.file_type() else { continue };
            if !ft.is_dir() {
                continue;
            }
            let name = entry.file_name();
            let name_s = name.to_string_lossy();
            let entry_path = entry.path();
            if name_s.starts_with('.')
                || olem_proto::should_prune_walk_dir_with_config(
                    root,
                    &entry_path,
                    name_s.as_ref(),
                    root,
                    has_root_gi,
                    Some(&extra_ignore),
                )
            {
                continue;
            }
            queue.push_back((entry_path, depth + 1));
        }
    }
    found.sort_unstable();
    found.dedup();
    Ok(found)
}

enum DepSubtreeScan {
    Limit {
        reason: &'static str,
        regular_files: usize,
    },
    Done {
        entries: usize,
        regular_files: usize,
        bytes: u64,
        digest: blake3::Hash,
        records: Vec<DepEntryRecord>,
    },
}

fn inspect_dep_subtree(
    root: &Path,
    nm_rel: &Path,
    start_path: &Path,
    want_records: bool,
    deadline: Instant,
    max_entries: usize,
    max_bytes: u64,
) -> Result<DepSubtreeScan> {
    let mut sub_hasher = blake3::Hasher::new();
    let mut entries = 0usize;
    let mut regular_files = 0usize;
    let mut bytes = 0u64;
    let mut records = Vec::new();
    let mut pending = VecDeque::from([start_path.to_path_buf()]);
    let mut first = true;

    while let Some(cur_path) = pending.pop_front() {
        let batch: Vec<PathBuf> = if first {
            first = false;
            vec![cur_path]
        } else {
            let mut children = Vec::new();
            for entry in fs::read_dir(&cur_path)
                .with_context(|| format!("reading dependencies in {}", cur_path.display()))?
            {
                entries += 1;
                if entries > max_entries {
                    return Ok(DepSubtreeScan::Limit {
                        reason: "entry limit",
                        regular_files,
                    });
                }
                children.push(entry?.path());
            }
            children.sort_unstable();
            children
        };

        for path in batch {
            if Instant::now() >= deadline {
                return Ok(DepSubtreeScan::Limit {
                    reason: "scan timeout",
                    regular_files,
                });
            }
            let meta = fs::symlink_metadata(&path)
                .with_context(|| format!("reading dependency {}", path.display()))?;
            let kind = meta.file_type();
            if kind.is_dir() {
                pending.push_back(path.clone());
            } else if kind.is_file() {
                regular_files += 1;
                bytes = bytes.saturating_add(meta.len());
                if bytes > max_bytes {
                    return Ok(DepSubtreeScan::Limit {
                        reason: "byte limit",
                        regular_files,
                    });
                }
            }
            let rel = path.strip_prefix(root)?;
            let st = file_stamp_from_meta(&path, &meta);
            let sym_target = if kind.is_symlink() {
                Some(fs::read_link(&path)?)
            } else {
                None
            };
            sub_hasher.update(rel.as_os_str().as_encoded_bytes());
            sub_hasher.update(&[0]);
            sub_hasher.update(&st.mtime_secs.to_le_bytes());
            sub_hasher.update(&st.mtime_nanos.to_le_bytes());
            sub_hasher.update(&st.ctime_secs.to_le_bytes());
            sub_hasher.update(&st.ctime_nanos.to_le_bytes());
            sub_hasher.update(&st.dev.to_le_bytes());
            sub_hasher.update(&st.ino.to_le_bytes());
            sub_hasher.update(&st.len.to_le_bytes());
            sub_hasher.update(&st.mode.to_le_bytes());
            if let Some(ref tgt) = sym_target {
                sub_hasher.update(tgt.as_os_str().as_encoded_bytes());
                sub_hasher.update(&[0]);
            }
            if want_records {
                let entry_kind = if kind.is_dir() {
                    DepEntryKind::Dir
                } else if kind.is_symlink() {
                    DepEntryKind::Symlink {
                        target: sym_target
                            .as_ref()
                            .map(|t| t.to_string_lossy().into_owned())
                            .unwrap_or_default(),
                    }
                } else {
                    DepEntryKind::File {
                        identity: (st.ino != 0).then_some(FileMetaIdentity {
                            dev: st.dev,
                            ino: st.ino,
                            mtime_secs: st.mtime_secs,
                            mtime_nanos: st.mtime_nanos,
                            ctime_secs: st.ctime_secs,
                            ctime_nanos: st.ctime_nanos,
                            len: st.len,
                            mode: st.mode,
                        }),
                        mtime_secs: st.mtime_secs,
                        mtime_nanos: st.mtime_nanos,
                        len: st.len,
                        mode: st.mode,
                    }
                };
                records.push(DepEntryRecord {
                    nm_root: nm_rel.to_path_buf(),
                    rel: rel.to_owned(),
                    rel_norm: rel_path_norm(rel),
                    kind: entry_kind,
                });
            }
        }
    }

    Ok(DepSubtreeScan::Done {
        entries,
        regular_files,
        bytes,
        digest: sub_hasher.finalize(),
        records,
    })
}

// Keep the copy list only on the pre-freeze pass. A lockfile describes the
// install request, not the files that node will actually load.
fn inspect_node_dependencies(
    root: &Path,
    mut files: Option<&mut Vec<DepEntryRecord>>,
) -> Result<NodeDependencies> {
    use rayon::prelude::*;
    let nm_roots = discover_node_module_roots(root)?;
    if nm_roots.is_empty() {
        return Ok(NodeDependencies::Absent);
    }
    let deadline = Instant::now() + NODE_DEPS_SEED_TIMEOUT;
    let want_records = files.is_some();
    let mut stamp = blake3::Hasher::new();
    let mut root_stamps = BTreeMap::new();
    let mut count = 0usize;
    let mut regular_files = 0usize;
    let mut bytes = 0u64;
    for nm_rel in &nm_roots {
        let source = root.join(nm_rel);
        let mut root_hasher = blake3::Hasher::new();
        stamp.update(nm_rel.as_os_str().as_encoded_bytes());
        stamp.update(&[0]);
        root_hasher.update(nm_rel.as_os_str().as_encoded_bytes());
        root_hasher.update(&[0]);

        let mut top_children = Vec::new();
        for entry in fs::read_dir(&source)
            .with_context(|| format!("reading dependencies in {}", source.display()))?
        {
            count += 1;
            if count > NODE_DEPS_MAX_ENTRIES {
                return Ok(NodeDependencies::Shared {
                    reason: "entry limit",
                    roots: nm_roots,
                    scanned_files: regular_files,
                });
            }
            top_children.push(entry?.path());
        }
        top_children.sort_unstable();
        let rem_entries = NODE_DEPS_MAX_ENTRIES.saturating_sub(count);
        let rem_bytes = NODE_DEPS_MAX_BYTES.saturating_sub(bytes);
        let sub_results: Vec<Result<DepSubtreeScan>> = if top_children.len() >= 4 {
            top_children
                .par_iter()
                .map(|p| {
                    inspect_dep_subtree(
                        root,
                        nm_rel,
                        p,
                        want_records,
                        deadline,
                        rem_entries,
                        rem_bytes,
                    )
                })
                .collect()
        } else {
            top_children
                .iter()
                .map(|p| {
                    inspect_dep_subtree(
                        root,
                        nm_rel,
                        p,
                        want_records,
                        deadline,
                        rem_entries,
                        rem_bytes,
                    )
                })
                .collect()
        };
        for res in sub_results {
            match res? {
                DepSubtreeScan::Limit {
                    reason,
                    regular_files: sub_reg,
                } => {
                    return Ok(NodeDependencies::Shared {
                        reason,
                        roots: nm_roots,
                        scanned_files: regular_files + sub_reg,
                    });
                }
                DepSubtreeScan::Done {
                    entries: sub_entries,
                    regular_files: sub_reg,
                    bytes: sub_bytes,
                    digest,
                    records,
                } => {
                    count += sub_entries;
                    regular_files += sub_reg;
                    bytes = bytes.saturating_add(sub_bytes);
                    if count > NODE_DEPS_MAX_ENTRIES {
                        return Ok(NodeDependencies::Shared {
                            reason: "entry limit",
                            roots: nm_roots,
                            scanned_files: regular_files,
                        });
                    }
                    if bytes > NODE_DEPS_MAX_BYTES {
                        return Ok(NodeDependencies::Shared {
                            reason: "byte limit",
                            roots: nm_roots,
                            scanned_files: regular_files,
                        });
                    }
                    stamp.update(digest.as_bytes());
                    root_hasher.update(digest.as_bytes());
                    if let Some(list) = &mut files {
                        list.extend(records);
                    }
                }
            }
        }
        root_stamps.insert(nm_rel.clone(), root_hasher.finalize().to_hex().to_string());
    }
    Ok(NodeDependencies::Local {
        stamp: stamp.finalize(),
        roots: nm_roots,
        root_stamps,
        file_count: regular_files,
    })
}

fn lexical_normalize_path(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn clear_snapshot_node_modules_dir(dst: &Path) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(dst) {
        if meta.is_dir() {
            make_tree_writable_for_remove(dst);
            fs::remove_dir_all(dst)?;
        } else {
            remove_file_or_symlink(dst, &meta)?;
        }
    }
    Ok(())
}

fn clear_or_trash_snapshot_dep_dir(dst: &Path, slot_meta_dir: Option<&Path>) -> Result<()> {
    let Ok(meta) = fs::symlink_metadata(dst) else {
        return Ok(());
    };
    if !meta.file_type().is_dir() {
        remove_file_or_symlink(dst, &meta)?;
        return Ok(());
    }
    if let Some(slot_dir) = slot_meta_dir {
        static TRASH_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let trash_root = slot_dir.join(".trash-deps");
        if fs::create_dir_all(&trash_root).is_ok() {
            let seq = TRASH_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let target = trash_root.join(format!("nm-{}-{seq}", std::process::id()));
            if fs::rename(dst, &target).is_ok() {
                let _ = std::thread::Builder::new()
                    .name("olem-dep-trash".into())
                    .spawn(move || {
                        make_tree_writable_for_remove(&target);
                        let _ = fs::remove_dir_all(&target);
                    });
                return Ok(());
            }
        }
    }
    make_tree_writable_for_remove(dst);
    fs::remove_dir_all(dst)?;
    Ok(())
}

fn sweep_slot_trash_deps_async(slot_root: &Path) {
    let trash_root = slot_root.join(".trash-deps");
    if !trash_root.is_dir() {
        return;
    }
    let Ok(rd) = fs::read_dir(&trash_root) else {
        return;
    };
    let stale: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    if stale.is_empty() {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("olem-dep-trash-sweep".into())
        .spawn(move || {
            for p in stale {
                remove_path_any(&p);
            }
        });
}

struct DepSyncOutcome {
    shared_reason: Option<&'static str>,
    dep_scanned_files: usize,
    dep_reused_files: usize,
    active_nm_roots: Vec<String>,
    snap_dep_stamps: BTreeMap<String, SnapDepRootManifest>,
    fresh_cloned_roots: Vec<(PathBuf, String)>,
    max_fresh_wait_ns: u64,
    manifest_changed: bool,
}

const PHP_VENDOR_DIR: &str = "vendor";
const MAX_PHP_VENDOR_COPY_ENTRIES: usize = 250_000;
const MAX_PHP_VENDOR_ROOT_DEPTH: usize = 4;

/// Deterministic fingerprint of a `vendor/` tree: every entry's relative path, kind, length,
/// mtime and symlink target. Direct edits to dependency sources (which leave Composer metadata
/// untouched) therefore invalidate both the snapshot mirror and the verify input identity.
fn php_vendor_tree_fingerprint(vendor: &Path, h: &mut blake3::Hasher) {
    let mut stack = vec![(vendor.to_path_buf(), String::new())];
    let mut seen = 0usize;
    while let Some((dir, rel_prefix)) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            seen += 1;
            if seen > MAX_PHP_VENDOR_COPY_ENTRIES {
                h.update(b"\0overflow");
                return;
            }
            let path = entry.path();
            let rel = format!("{rel_prefix}/{}", entry.file_name().to_string_lossy());
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            let ft = meta.file_type();
            if ft.is_dir() {
                h.update(b"d");
                h.update(rel.as_bytes());
                h.update(&[0]);
                stack.push((path, rel));
            } else if ft.is_symlink() {
                h.update(b"l");
                h.update(rel.as_bytes());
                h.update(&[0]);
                if let Ok(t) = fs::read_link(&path) {
                    h.update(t.as_os_str().as_encoded_bytes());
                }
                h.update(&[0]);
            } else if ft.is_file() && !is_sensitive_path(&path) {
                h.update(b"f");
                h.update(rel.as_bytes());
                h.update(&[0]);
                if let Some((secs, nanos, len)) = metadata_mtime_tuple(&meta) {
                    h.update(&secs.to_le_bytes());
                    h.update(&nanos.to_le_bytes());
                    h.update(&len.to_le_bytes());
                }
            }
        }
    }
}

fn php_vendor_stamp_for(project: &Path) -> String {
    let mut h = blake3::Hasher::new();
    for rel in ["composer.json", "composer.lock"] {
        if let Ok(bytes) = fs::read(project.join(rel)) {
            h.update(rel.as_bytes());
            h.update(&bytes);
        }
    }
    php_vendor_tree_fingerprint(&project.join(PHP_VENDOR_DIR), &mut h);
    h.finalize().to_hex().to_string()
}

/// Composer `vendor/` dirs (root and nested subprojects, keyed by workspace-relative vendor path)
/// that must be mirrored into the snapshot because the regular snapshot walk excluded them (e.g.
/// gitignored), each with a dependency-set stamp (manifest/lock bytes + full `vendor/` tree
/// fingerprint). Candidate projects come from the already-walked `composer.json` paths.
fn php_vendor_mirror_stamps(
    root: &Path,
    walked_files: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut project_dirs: BTreeSet<&str> = BTreeSet::from([""]);
    for rel in walked_files.keys() {
        if let Some(dir) = rel.strip_suffix("/composer.json")
            && dir.split('/').count() <= MAX_PHP_VENDOR_ROOT_DEPTH
            && !dir.split('/').any(|seg| seg == PHP_VENDOR_DIR)
        {
            project_dirs.insert(dir);
        }
    }
    let mut out = BTreeMap::new();
    for dir in project_dirs {
        let vendor_rel = if dir.is_empty() {
            PHP_VENDOR_DIR.to_string()
        } else {
            format!("{dir}/{PHP_VENDOR_DIR}")
        };
        let project = root.join(dir);
        if walked_files.contains_key(&format!("{vendor_rel}/autoload.php"))
            || !project.join("composer.json").is_file()
            || !project.join(PHP_VENDOR_DIR).join("autoload.php").is_file()
        {
            continue;
        }
        out.insert(vendor_rel, php_vendor_stamp_for(&project));
    }
    out
}

fn files_look_identical(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    b.file_type().is_file()
        && a.len() == b.len()
        && matches!((a.modified(), b.modified()), (Ok(x), Ok(y)) if x == y)
}

/// Snapshot-side target for a `vendor/` symlink: relative links resolving inside the worktree
/// are kept verbatim (they resolve within the mirrored layout), absolute links into the worktree
/// are re-rooted onto the snapshot, and links escaping the worktree or hitting sensitive paths
/// yield `None` (dropped), so tests can never reach live worktree or out-of-snapshot sources.
fn php_vendor_link_target(ws_root: &Path, snapshot: &Path, from: &Path) -> Option<PathBuf> {
    let target = fs::read_link(from).ok()?;
    let resolved = if target.is_absolute() {
        lexical_normalize_path(&target)
    } else {
        lexical_normalize_path(&from.parent()?.join(&target))
    };
    let rel = olem_proto::strip_prefix_platform(&resolved, ws_root).or_else(|| {
        let canon = olem_proto::try_normalize_canon_path(&resolved).ok()?;
        olem_proto::strip_prefix_platform(&canon, ws_root)
    })?;
    if is_sensitive_path(&resolved) {
        return None;
    }
    Some(if target.is_absolute() {
        snapshot.join(rel)
    } else {
        target
    })
}

fn create_php_vendor_link(target: &Path, from: &Path, to: &Path) {
    #[cfg(unix)]
    let _ = (from, std::os::unix::fs::symlink(target, to));
    #[cfg(windows)]
    let _ = if from.is_dir() {
        std::os::windows::fs::symlink_dir(target, to)
    } else {
        std::os::windows::fs::symlink_file(target, to)
    };
}

/// Incrementally mirrors `src` into `dst`: unchanged files (same length + mtime; every copy path
/// preserves mtime) are kept, changed/new ones are cloned or copied, and entries that vanished
/// from `src` are removed, so a `composer update` touching a few packages only re-copies those.
fn sync_php_vendor_tree(ws_root: &Path, snapshot: &Path, src: &Path, dst: &Path) -> Result<()> {
    if fs::symlink_metadata(dst).is_ok_and(|m| !m.file_type().is_dir()) {
        remove_path_any(dst);
    }
    fs::create_dir_all(dst)?;
    let mut stack = vec![(src.to_path_buf(), dst.to_path_buf())];
    let mut seen = 0usize;
    while let Some((cur_src, cur_dst)) = stack.pop() {
        let mut live: HashSet<std::ffi::OsString> = HashSet::new();
        for entry in fs::read_dir(&cur_src)? {
            let entry = entry?;
            seen += 1;
            anyhow::ensure!(
                seen <= MAX_PHP_VENDOR_COPY_ENTRIES,
                "vendor/ mirror exceeded {MAX_PHP_VENDOR_COPY_ENTRIES} entries"
            );
            let ft = entry.file_type()?;
            let name = entry.file_name();
            let (from, to) = (entry.path(), cur_dst.join(&name));
            let existing = fs::symlink_metadata(&to).ok();
            if ft.is_dir() {
                live.insert(name);
                if existing.as_ref().is_some_and(|m| !m.file_type().is_dir()) {
                    remove_path_any(&to);
                }
                fs::create_dir_all(&to)?;
                stack.push((from, to));
            } else if ft.is_symlink() {
                let Some(want) = php_vendor_link_target(ws_root, snapshot, &from) else {
                    continue;
                };
                live.insert(name);
                let same_link = existing
                    .as_ref()
                    .is_some_and(|m| m.file_type().is_symlink())
                    && fs::read_link(&to).ok().as_deref() == Some(want.as_path());
                if !same_link {
                    if existing.is_some() {
                        remove_path_any(&to);
                    }
                    create_php_vendor_link(&want, &from, &to);
                }
            } else if ft.is_file() && !is_sensitive_path(&from) {
                live.insert(name);
                let src_meta = entry.metadata()?;
                if !existing
                    .as_ref()
                    .is_some_and(|dm| files_look_identical(&src_meta, dm))
                {
                    clone_or_copy_with_meta(&from, &to, Some(&src_meta), true)
                        .with_context(|| format!("copying {}", from.display()))?;
                }
            }
        }
        for entry in fs::read_dir(&cur_dst)?.flatten() {
            if !live.contains(&entry.file_name()) {
                let p = entry.path();
                make_tree_writable_for_remove(&p);
                remove_path_any(&p);
            }
        }
    }
    Ok(())
}

/// Mirrors a worktree Composer `vendor/` into the snapshot as real files. A symlink is not
/// enough: PHP resolves `__DIR__` through symlinks, so Composer's autoloader
/// (`$baseDir = dirname($vendorDir)`) would load the ORIGINAL worktree sources instead of the
/// frozen snapshot. Returns `true` when `<snapshot>/<vendor_rel>` holds a mirror matching `stamp`.
fn sync_php_vendor_mirror(
    ws_root: &Path,
    snapshot: &Path,
    vendor_rel: &str,
    stamp: &str,
    prev_stamp: Option<&str>,
) -> bool {
    let dst = snapshot.join(vendor_rel);
    if prev_stamp == Some(stamp) && dst.join("autoload.php").is_file() {
        return true;
    }
    let src = ws_root.join(vendor_rel);
    let dst_is_dir = fs::symlink_metadata(&dst).is_ok_and(|m| m.file_type().is_dir());
    if !dst_is_dir {
        remove_path_any(&dst);
        if let Some(parent) = dst.parent() {
            let _ = fs::create_dir_all(parent);
        }
        // A whole-tree `clonefile` is the fast path for a first mirror, but it copies symlinks
        // verbatim (including absolute links into the live worktree) and sensitive files; the
        // incremental pass below then only re-checks metadata and fixes those entries.
        let _ = try_clone_dir_cow(&src, &dst);
    }
    if sync_php_vendor_tree(ws_root, snapshot, &src, &dst).is_ok() {
        return true;
    }
    make_tree_writable_for_remove(&dst);
    remove_path_any(&dst);
    false
}

fn try_clone_dir_cow(src_dir: &Path, dst_dir: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        if let (Ok(cs), Ok(cd)) = (
            CString::new(src_dir.as_os_str().as_bytes()),
            CString::new(dst_dir.as_os_str().as_bytes()),
        ) {
            return unsafe { libc::clonefile(cs.as_ptr(), cd.as_ptr(), 0) } == 0;
        }
    }
    let _ = (src_dir, dst_dir);
    false
}

#[cfg(windows)]
fn copy_dir_bounded(src: &Path, dst: &Path, max_entries: usize) -> Result<()> {
    fs::create_dir_all(dst)?;
    let mut stack = vec![(src.to_path_buf(), dst.to_path_buf())];
    let mut seen = 0usize;
    while let Some((cur_src, cur_dst)) = stack.pop() {
        for entry in fs::read_dir(&cur_src)? {
            let entry = entry?;
            seen += 1;
            anyhow::ensure!(
                seen <= max_entries,
                "directory copy fallback exceeded {max_entries} entries"
            );
            let ft = entry.file_type()?;
            let s = entry.path();
            let d = cur_dst.join(entry.file_name());
            if ft.is_symlink() {
                // Skip nested links during fallback copy to avoid symlink cycles.
                continue;
            } else if ft.is_dir() {
                fs::create_dir_all(&d)?;
                stack.push((s, d));
            } else if ft.is_file() {
                clone_or_copy_file(&s, &d)?;
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
fn create_windows_dir_link_or_copy(
    target_abs: &Path,
    dst: &Path,
    allow_copy_fallback: bool,
) -> Result<()> {
    if olem_proto::create_windows_junction(target_abs, dst).is_ok() {
        return Ok(());
    }
    if std::os::windows::fs::symlink_dir(target_abs, dst).is_ok() {
        return Ok(());
    }
    if allow_copy_fallback {
        return copy_dir_bounded(target_abs, dst, 50_000);
    }
    std::os::windows::fs::symlink_dir(target_abs, dst)
        .with_context(|| format!("failed to link directory {} -> {}", dst.display(), target_abs.display()))
}

fn copy_dep_symlink_safe(ws_root: &Path, orig_from: &Path, to: &Path) -> Result<()> {
    let target = fs::read_link(orig_from)?;
    #[cfg(not(windows))]
    if target.is_absolute() {
        return Ok(());
    }
    let resolved = if target.is_absolute() {
        olem_proto::normalize_canon_path(&target)
    } else {
        lexical_normalize_path(
            &orig_from
                .parent()
                .context("missing dependency parent")?
                .join(&target),
        )
    };
    if olem_proto::strip_prefix_platform(&resolved, ws_root).is_none()
        || is_sensitive_path(&resolved)
    {
        return Ok(());
    }
    if let Ok(actual) = olem_proto::try_normalize_canon_path(orig_from)
        && (olem_proto::strip_prefix_platform(&actual, ws_root).is_none()
            || is_sensitive_path(&actual))
    {
        return Ok(());
    }
    if let Some(p) = to.parent() {
        fs::create_dir_all(p)?;
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, to)?;
    #[cfg(windows)]
    if orig_from.is_dir() {
        let target_abs = olem_proto::try_normalize_canon_path(orig_from).unwrap_or(resolved);
        if target.is_relative() {
            if std::os::windows::fs::symlink_dir(&target, to).is_err() {
                create_windows_dir_link_or_copy(&target_abs, to, true)?;
            }
        } else {
            create_windows_dir_link_or_copy(&target_abs, to, true)?;
        }
    } else if std::os::windows::fs::symlink_file(&target, to).is_err() {
        clone_or_copy_file(&olem_proto::try_normalize_canon_path(orig_from)?, to)?;
    }
    Ok(())
}

fn capture_snap_dep_subtree(
    snap_root: &Path,
    start_path: &Path,
    now_ts: (i64, i64),
    require_settled: bool,
) -> Option<(usize, blake3::Hash, u64)> {
    let mut hasher = blake3::Hasher::new();
    let mut count = 0usize;
    let mut max_wait_ns = 0u64;
    let mut pending = VecDeque::from([start_path.to_path_buf()]);
    let mut first = true;
    while let Some(cur) = pending.pop_front() {
        let batch: Vec<PathBuf> = if first {
            first = false;
            vec![cur]
        } else {
            let mut children = Vec::new();
            for item in fs::read_dir(&cur).ok()? {
                children.push(item.ok()?.path());
            }
            children.sort_unstable();
            children
        };
        for p in batch {
            let meta = fs::symlink_metadata(&p).ok()?;
            let ft = meta.file_type();
            let id = extract_file_meta_identity(&p, &meta)?;
            if require_settled && !identity_settled_before_now(&id, now_ts) {
                return None;
            }
            if !require_settled {
                max_wait_ns = max_wait_ns.max(identity_wait_ns_until_settled(&id, now_ts));
            }
            let rel = p.strip_prefix(snap_root).ok()?;
            let kind_tag = if ft.is_dir() {
                1u8
            } else if ft.is_symlink() {
                2u8
            } else {
                0u8
            };
            hasher.update(rel.as_os_str().as_encoded_bytes());
            hasher.update(&[0, kind_tag]);
            hasher.update(&id.dev.to_le_bytes());
            hasher.update(&id.ino.to_le_bytes());
            hasher.update(&id.mtime_secs.to_le_bytes());
            hasher.update(&id.mtime_nanos.to_le_bytes());
            hasher.update(&id.ctime_secs.to_le_bytes());
            hasher.update(&id.ctime_nanos.to_le_bytes());
            hasher.update(&id.len.to_le_bytes());
            hasher.update(&id.mode.to_le_bytes());
            if ft.is_symlink() {
                let tgt = fs::read_link(&p).ok()?;
                hasher.update(tgt.as_os_str().as_encoded_bytes());
                hasher.update(&[0]);
            } else if ft.is_dir() {
                pending.push_back(p);
            }
            count += 1;
        }
    }
    Some((count, hasher.finalize(), max_wait_ns))
}

fn capture_snap_dep_root_manifest(
    snap_root: &Path,
    nm_rel: &Path,
    baseline_stamp: &str,
    now_ts: (i64, i64),
    require_settled: bool,
) -> Option<(SnapDepRootManifest, u64)> {
    use rayon::prelude::*;
    let nm_abs = snap_root.join(nm_rel);
    let root_meta = fs::symlink_metadata(&nm_abs).ok()?;
    if !root_meta.file_type().is_dir() {
        return None;
    }
    let root_id = extract_file_meta_identity(&nm_abs, &root_meta)?;
    if require_settled && !identity_settled_before_now(&root_id, now_ts) {
        return None;
    }
    let mut max_wait_ns = if require_settled {
        0
    } else {
        identity_wait_ns_until_settled(&root_id, now_ts)
    };
    let mut top_children = Vec::new();
    for item in fs::read_dir(&nm_abs).ok()? {
        top_children.push(item.ok()?.path());
    }
    top_children.sort_unstable();
    let sub_results: Vec<Option<(usize, blake3::Hash, u64)>> = if top_children.len() >= 4 {
        top_children
            .par_iter()
            .map(|p| capture_snap_dep_subtree(snap_root, p, now_ts, require_settled))
            .collect()
    } else {
        top_children
            .iter()
            .map(|p| capture_snap_dep_subtree(snap_root, p, now_ts, require_settled))
            .collect()
    };
    let mut tree_hasher = blake3::Hasher::new();
    let mut entry_count = 0usize;
    for res in sub_results {
        let (sub_cnt, sub_digest, sub_wait) = res?;
        entry_count += sub_cnt;
        max_wait_ns = max_wait_ns.max(sub_wait);
        tree_hasher.update(sub_digest.as_bytes());
    }
    Some((
        SnapDepRootManifest {
            baseline_stamp: baseline_stamp.to_string(),
            root_dir_identity: root_id,
            tree_digest: tree_hasher.finalize().to_hex().to_string(),
            entry_count,
        },
        max_wait_ns,
    ))
}

fn copy_node_dependencies_direct(
    ws_root: &Path,
    dst_root: &Path,
    nm_roots: &[PathBuf],
    files: &[DepEntryRecord],
    deadline: Instant,
) -> Result<bool> {
    for nm_rel in nm_roots {
        let dst = dst_root.join(nm_rel);
        clear_snapshot_node_modules_dir(&dst)?;
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::create_dir(&dst)?;
    }
    for rec in files {
        if Instant::now() >= deadline {
            return Ok(false);
        }
        let from = ws_root.join(&rec.rel);
        let to = dst_root.join(&rec.rel);
        match &rec.kind {
            DepEntryKind::Dir => fs::create_dir_all(&to)?,
            DepEntryKind::File { .. } => {
                if let Some(p) = to.parent() {
                    fs::create_dir_all(p)?;
                }
                clone_or_copy_file(&from, &to)
                    .with_context(|| format!("copying {}", from.display()))?;
            }
            DepEntryKind::Symlink { .. } => copy_dep_symlink_safe(ws_root, &from, &to)?,
        }
    }
    Ok(true)
}

fn try_acquire_node_deps_baseline_slot(
    repo: &olem_proto::RepoIdentity,
) -> Option<(PathBuf, PathBuf, CacheLease)> {
    let deps_root = olem_cache_root().join("node_deps");
    fs::create_dir_all(&deps_root).ok()?;
    let slot_dir = deps_root.join(format!(
        "{}-{}",
        &repo.repo_id[..12],
        &repo.worktree_id[..8]
    ));
    prune_dead_worktree_entries(&deps_root, &slot_dir, false);
    let lease = try_cache_lease(&slot_dir, false).ok().flatten()?;
    fs::create_dir_all(&slot_dir).ok()?;
    write_cache_entry_meta(
        &slot_dir,
        &VerifyCacheEntryMeta {
            worktree_root: repo.worktree_root.clone(),
            repo_id: repo.repo_id.clone(),
            worktree_id: repo.worktree_id.clone(),
            last_used_epoch_secs: current_epoch_secs(),
        },
    );
    let baseline_root = slot_dir.join("baseline");
    fs::create_dir_all(&baseline_root).ok()?;
    Some((slot_dir, baseline_root, lease))
}

#[allow(clippy::too_many_arguments)]
fn sync_node_dependencies_isolated(
    ws_root: &Path,
    repo: &olem_proto::RepoIdentity,
    snapshot: &Path,
    slot_meta_dir: Option<&Path>,
    is_persistent_snap: bool,
    prev_nm_roots: &[String],
    prev_snap_dep_stamps: &BTreeMap<String, SnapDepRootManifest>,
    dependencies: &NodeDependencies,
    files: &[DepEntryRecord],
) -> Result<DepSyncOutcome> {
    let active_roots: &[PathBuf] = match dependencies {
        NodeDependencies::Absent => &[],
        NodeDependencies::Local { roots, .. } | NodeDependencies::Shared { roots, .. } => roots,
    };
    let active_norm: Vec<String> = active_roots.iter().map(|p| rel_path_norm(p)).collect();
    let active_set: HashSet<&str> = active_norm.iter().map(String::as_str).collect();

    let mut manifest_changed = prev_nm_roots != active_norm;
    if !active_set.contains("node_modules") {
        clear_or_trash_snapshot_dep_dir(&snapshot.join("node_modules"), slot_meta_dir)?;
    }
    for old_nm in prev_nm_roots {
        if !active_set.contains(old_nm.as_str()) {
            clear_or_trash_snapshot_dep_dir(&snapshot.join(old_nm), slot_meta_dir)?;
        }
    }

    let (nm_roots, root_stamps, total_dep_files) = match dependencies {
        NodeDependencies::Absent => {
            if let Some((slot_dir, baseline_root, _lease)) =
                try_acquire_node_deps_baseline_slot(repo)
            {
                let _ = clear_snapshot_node_modules_dir(&baseline_root);
                let _ = fs::remove_file(slot_dir.join(".dep-baseline.json"));
                let _ = fs::remove_file(slot_dir.join(".dep-roots.json"));
            }
            return Ok(DepSyncOutcome {
                shared_reason: None,
                dep_scanned_files: 0,
                dep_reused_files: 0,
                active_nm_roots: Vec::new(),
                snap_dep_stamps: BTreeMap::new(),
                fresh_cloned_roots: Vec::new(),
                max_fresh_wait_ns: 0,
                manifest_changed: manifest_changed || !prev_snap_dep_stamps.is_empty(),
            });
        }
        NodeDependencies::Shared {
            reason,
            roots,
            scanned_files,
        } => {
            let shared_reason = link_shared_dependencies_multi(ws_root, snapshot, roots, reason)?;
            return Ok(DepSyncOutcome {
                shared_reason,
                dep_scanned_files: *scanned_files,
                dep_reused_files: 0,
                active_nm_roots: active_norm,
                snap_dep_stamps: BTreeMap::new(),
                fresh_cloned_roots: Vec::new(),
                max_fresh_wait_ns: 0,
                manifest_changed: true,
            });
        }
        NodeDependencies::Local {
            roots,
            root_stamps,
            file_count,
            ..
        } => (roots, root_stamps, *file_count),
    };

    let deadline = Instant::now() + NODE_DEPS_SEED_TIMEOUT;
    let Some((slot_dir, baseline_root, _dep_lease)) = try_acquire_node_deps_baseline_slot(repo)
    else {
        if !copy_node_dependencies_direct(ws_root, snapshot, nm_roots, files, deadline)? {
            for nm_rel in nm_roots {
                let _ = clear_or_trash_snapshot_dep_dir(&snapshot.join(nm_rel), slot_meta_dir);
            }
            let shared_reason =
                link_shared_dependencies_multi(ws_root, snapshot, nm_roots, "copy timeout")?;
            return Ok(DepSyncOutcome {
                shared_reason,
                dep_scanned_files: total_dep_files,
                dep_reused_files: 0,
                active_nm_roots: active_norm,
                snap_dep_stamps: BTreeMap::new(),
                fresh_cloned_roots: Vec::new(),
                max_fresh_wait_ns: 0,
                manifest_changed: true,
            });
        }
        return Ok(DepSyncOutcome {
            shared_reason: None,
            dep_scanned_files: total_dep_files,
            dep_reused_files: 0,
            active_nm_roots: active_norm,
            snap_dep_stamps: BTreeMap::new(),
            fresh_cloned_roots: Vec::new(),
            max_fresh_wait_ns: 0,
            manifest_changed: true,
        });
    };

    let dep_roots_path = slot_dir.join(".dep-roots.json");
    let dep_manifest_path = slot_dir.join(".dep-baseline.json");
    let prev_roots_meta: Option<DepBaselineRootsMeta> = fs::read_to_string(&dep_roots_path)
        .ok()
        .and_then(|raw| serde_json::from_str::<DepBaselineRootsMeta>(&raw).ok())
        .filter(|m| m.version == DEP_BASELINE_VERSION);

    let all_roots_unchanged = prev_roots_meta.as_ref().is_some_and(|rm| {
        rm.root_stamps.len() == nm_roots.len()
            && nm_roots.iter().all(|nm_rel| {
                let nm_norm = rel_path_norm(nm_rel);
                let cur = root_stamps.get(nm_rel);
                rm.root_stamps.get(&nm_norm) == cur && baseline_root.join(nm_rel).is_dir()
            })
    });

    let mut dep_reused_files = 0usize;
    let mut files_by_root: BTreeMap<String, Vec<&DepEntryRecord>> = BTreeMap::new();
    if !all_roots_unchanged {
        for rec in files {
            files_by_root
                .entry(rel_path_norm(&rec.nm_root))
                .or_default()
                .push(rec);
        }
        let prev_base: DepBaselineManifest = fs::read_to_string(&dep_manifest_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<DepBaselineManifest>(&raw).ok())
            .filter(|m| m.version == DEP_BASELINE_VERSION)
            .unwrap_or_default();

        for old_root in prev_base.root_stamps.keys() {
            if !active_set.contains(old_root.as_str()) {
                clear_snapshot_node_modules_dir(&baseline_root.join(old_root))?;
            }
        }
        let mut next_base_entries = BTreeMap::new();
        let mut next_root_stamps = BTreeMap::new();

        for nm_rel in nm_roots {
            if Instant::now() >= deadline {
                for r in nm_roots {
                    let _ = clear_or_trash_snapshot_dep_dir(&snapshot.join(r), slot_meta_dir);
                }
                let shared_reason =
                    link_shared_dependencies_multi(ws_root, snapshot, nm_roots, "copy timeout")?;
                return Ok(DepSyncOutcome {
                    shared_reason,
                    dep_scanned_files: total_dep_files,
                    dep_reused_files: 0,
                    active_nm_roots: active_norm,
                    snap_dep_stamps: BTreeMap::new(),
                    fresh_cloned_roots: Vec::new(),
                    max_fresh_wait_ns: 0,
                    manifest_changed: true,
                });
            }
            let nm_norm = rel_path_norm(nm_rel);
            let cur_stamp = root_stamps.get(nm_rel).cloned().unwrap_or_default();
            let base_nm_dir = baseline_root.join(nm_rel);
            let root_recs = files_by_root
                .get(&nm_norm)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let root_unchanged = prev_base.version == DEP_BASELINE_VERSION
                && prev_base.root_stamps.get(&nm_norm) == Some(&cur_stamp)
                && base_nm_dir.is_dir();

            if root_unchanged {
                dep_reused_files += root_recs
                    .iter()
                    .filter(|r| matches!(r.kind, DepEntryKind::File { .. }))
                    .count();
                for rec in root_recs {
                    next_base_entries.insert(rec.rel_norm.clone(), rec.kind.clone());
                }
            } else {
                let prefix = format!("{nm_norm}/");
                let cur_map: HashMap<&str, &DepEntryKind> = root_recs
                    .iter()
                    .map(|r| (r.rel_norm.as_str(), &r.kind))
                    .collect();
                let mut to_remove: Vec<&str> =
                    prev_base
                        .entries
                        .range(prefix.clone()..)
                        .take_while(|(k, _)| k.starts_with(&prefix))
                        .filter_map(|(k, old_k)| {
                            let changed_kind = match (old_k, cur_map.get(k.as_str()).copied()) {
                                (_, None) => true,
                                (DepEntryKind::Dir, Some(DepEntryKind::Dir))
                                | (DepEntryKind::File { .. }, Some(DepEntryKind::File { .. }))
                                | (
                                    DepEntryKind::Symlink { .. },
                                    Some(DepEntryKind::Symlink { .. }),
                                ) => false,
                                _ => true,
                            };
                            changed_kind.then_some(k.as_str())
                        })
                        .collect();
                to_remove.sort_by_key(|k| std::cmp::Reverse(k.len()));
                for rel_rm in to_remove {
                    remove_path_any(&baseline_root.join(rel_rm));
                }
                fs::create_dir_all(&base_nm_dir)?;
                for rec in root_recs {
                    if Instant::now() >= deadline {
                        for r in nm_roots {
                            let _ =
                                clear_or_trash_snapshot_dep_dir(&snapshot.join(r), slot_meta_dir);
                        }
                        let shared_reason = link_shared_dependencies_multi(
                            ws_root,
                            snapshot,
                            nm_roots,
                            "copy timeout",
                        )?;
                        return Ok(DepSyncOutcome {
                            shared_reason,
                            dep_scanned_files: total_dep_files,
                            dep_reused_files: 0,
                            active_nm_roots: active_norm,
                            snap_dep_stamps: BTreeMap::new(),
                            fresh_cloned_roots: Vec::new(),
                            max_fresh_wait_ns: 0,
                            manifest_changed: true,
                        });
                    }
                    let base_dst = baseline_root.join(&rec.rel);
                    match &rec.kind {
                        DepEntryKind::Dir => {
                            if !base_dst.is_dir() {
                                remove_path_any(&base_dst);
                                fs::create_dir_all(&base_dst)?;
                            }
                        }
                        DepEntryKind::File { .. } => {
                            if prev_base.entries.get(&rec.rel_norm) == Some(&rec.kind)
                                && base_dst.is_file()
                            {
                                dep_reused_files += 1;
                            } else {
                                if let Some(p) = base_dst.parent() {
                                    fs::create_dir_all(p)?;
                                }
                                clone_or_copy_file(&ws_root.join(&rec.rel), &base_dst)?;
                            }
                        }
                        DepEntryKind::Symlink { target } => {
                            let unchanged_sym = matches!(
                                prev_base.entries.get(&rec.rel_norm),
                                Some(DepEntryKind::Symlink { target: prev_t }) if prev_t == target
                            ) && fs::symlink_metadata(&base_dst)
                                .is_ok_and(|m| m.file_type().is_symlink());
                            if !unchanged_sym {
                                remove_path_any(&base_dst);
                                copy_dep_symlink_safe(ws_root, &ws_root.join(&rec.rel), &base_dst)?;
                            }
                        }
                    }
                    next_base_entries.insert(rec.rel_norm.clone(), rec.kind.clone());
                }
            }
            next_root_stamps.insert(nm_norm, cur_stamp);
        }

        if let Ok(bytes) = serde_json::to_vec(&DepBaselineManifest {
            version: DEP_BASELINE_VERSION,
            root_stamps: next_root_stamps.clone(),
            entries: next_base_entries,
        }) {
            let _ = write_bytes_atomic(&dep_manifest_path, &bytes);
        }
        if let Ok(root_bytes) = serde_json::to_vec(&DepBaselineRootsMeta {
            version: DEP_BASELINE_VERSION,
            root_stamps: next_root_stamps,
        }) {
            let _ = write_bytes_atomic(&dep_roots_path, &root_bytes);
        }
    } else {
        dep_reused_files = total_dep_files;
    }

    let mut next_snap_dep_stamps = BTreeMap::new();
    let mut fresh_cloned_roots = Vec::new();
    let mut max_fresh_wait_ns = 0u64;
    let now_ts = current_epoch_timestamp();

    for nm_rel in nm_roots {
        let nm_norm = rel_path_norm(nm_rel);
        let cur_stamp = root_stamps.get(nm_rel).cloned().unwrap_or_default();
        let base_nm_dir = baseline_root.join(nm_rel);

        let snap_untampered = is_persistent_snap
            && all_roots_unchanged
            && prev_snap_dep_stamps.get(&nm_norm).is_some_and(|expected| {
                expected.baseline_stamp == cur_stamp
                    && capture_snap_dep_root_manifest(snapshot, nm_rel, &cur_stamp, now_ts, true)
                        .is_some_and(|(actual, _)| &actual == expected)
            });

        if snap_untampered {
            if let Some(existing) = prev_snap_dep_stamps.get(&nm_norm) {
                next_snap_dep_stamps.insert(nm_norm, existing.clone());
            }
            continue;
        }

        manifest_changed = true;
        let snap_dst = snapshot.join(nm_rel);
        clear_or_trash_snapshot_dep_dir(&snap_dst, slot_meta_dir)?;
        if let Some(parent) = snap_dst.parent() {
            fs::create_dir_all(parent)?;
        }
        if !try_clone_dir_cow(&base_nm_dir, &snap_dst) {
            if files_by_root.is_empty() {
                for rec in files {
                    files_by_root
                        .entry(rel_path_norm(&rec.nm_root))
                        .or_default()
                        .push(rec);
                }
            }
            let root_recs = files_by_root
                .get(&nm_norm)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            fs::create_dir(&snap_dst)?;
            for rec in root_recs {
                let b_src = baseline_root.join(&rec.rel);
                let s_dst = snapshot.join(&rec.rel);
                match &rec.kind {
                    DepEntryKind::Dir => fs::create_dir_all(&s_dst)?,
                    DepEntryKind::File { .. } => {
                        if fs::symlink_metadata(&b_src).is_ok() {
                            if let Some(p) = s_dst.parent() {
                                fs::create_dir_all(p)?;
                            }
                            clone_or_copy_file(&b_src, &s_dst)?;
                        }
                    }
                    DepEntryKind::Symlink { .. } => {
                        if let Ok(tgt) = fs::read_link(&b_src) {
                            if let Some(p) = s_dst.parent() {
                                fs::create_dir_all(p)?;
                            }
                            #[cfg(unix)]
                            std::os::unix::fs::symlink(tgt, &s_dst)?;
                            #[cfg(windows)]
                            if b_src.is_dir() {
                                let target_abs = olem_proto::try_normalize_canon_path(&b_src)
                                    .unwrap_or_else(|_| {
                                        if tgt.is_absolute() {
                                            olem_proto::normalize_canon_path(&tgt)
                                        } else {
                                            lexical_normalize_path(
                                                &b_src
                                                    .parent()
                                                    .unwrap_or(Path::new("."))
                                                    .join(&tgt),
                                            )
                                        }
                                    });
                                if tgt.is_relative() {
                                    if std::os::windows::fs::symlink_dir(&tgt, &s_dst).is_err() {
                                        create_windows_dir_link_or_copy(&target_abs, &s_dst, true)?;
                                    }
                                } else {
                                    create_windows_dir_link_or_copy(&target_abs, &s_dst, true)?;
                                }
                            } else if std::os::windows::fs::symlink_file(&tgt, &s_dst).is_err() {
                                clone_or_copy_file(
                                    &olem_proto::try_normalize_canon_path(&b_src)?,
                                    &s_dst,
                                )?;
                            }
                        }
                    }
                }
            }
        }
        if is_persistent_snap {
            let post_clone_ts = current_epoch_timestamp();
            if let Some((fresh_stamp, wait_ns)) =
                capture_snap_dep_root_manifest(snapshot, nm_rel, &cur_stamp, post_clone_ts, false)
            {
                if wait_ns > 0 {
                    max_fresh_wait_ns = max_fresh_wait_ns.max(wait_ns);
                    fresh_cloned_roots.push((nm_rel.clone(), cur_stamp));
                } else {
                    next_snap_dep_stamps.insert(nm_norm, fresh_stamp);
                }
            }
        }
    }

    Ok(DepSyncOutcome {
        shared_reason: None,
        dep_scanned_files: total_dep_files,
        dep_reused_files,
        active_nm_roots: active_norm,
        snap_dep_stamps: next_snap_dep_stamps,
        fresh_cloned_roots,
        max_fresh_wait_ns,
        manifest_changed,
    })
}

fn link_shared_dependencies_multi(
    root: &Path,
    snapshot: &Path,
    nm_roots: &[PathBuf],
    reason: &'static str,
) -> Result<Option<&'static str>> {
    for nm_rel in nm_roots {
        let src = root.join(nm_rel);
        let dst = snapshot.join(nm_rel);
        clear_snapshot_node_modules_dir(&dst)?;
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(&src, &dst)?;
        #[cfg(windows)]
        create_windows_dir_link_or_copy(&olem_proto::normalize_canon_path(&src), &dst, false)?;
    }
    Ok(Some(reason))
}

fn prune_stale_snapshot_entries(
    work_dir: &Path,
    live_files: &BTreeMap<String, String>,
    live_dirs: &BTreeMap<String, u32>,
    live_symlinks: &BTreeMap<String, String>,
    active_nm_roots: &[PathBuf],
) {
    let nm_set: std::collections::HashSet<String> = active_nm_roots
        .iter()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .collect();
    let mut stack = vec![work_dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        for entry in fs::read_dir(&cur).into_iter().flatten().flatten() {
            let p = entry.path();
            let (Ok(rel), Ok(ft)) = (p.strip_prefix(work_dir), entry.file_type()) else {
                continue;
            };
            let rel_norm = rel.to_string_lossy().replace('\\', "/");
            if nm_set.contains(&rel_norm) {
                continue;
            }
            if ft.is_dir() {
                let prefix = format!("{rel_norm}/");
                let needed = live_dirs.contains_key(&rel_norm)
                    || live_files
                        .range(prefix.clone()..)
                        .next()
                        .is_some_and(|(k, _)| k.starts_with(&prefix))
                    || live_symlinks
                        .range(prefix.clone()..)
                        .next()
                        .is_some_and(|(k, _)| k.starts_with(&prefix))
                    || nm_set.iter().any(|nm| nm.starts_with(&prefix));
                if needed {
                    stack.push(p);
                } else {
                    make_tree_writable_for_remove(&p);
                    let _ = fs::remove_dir_all(&p);
                }
            } else if ft.is_symlink() {
                if !live_symlinks.contains_key(&rel_norm) {
                    remove_path_any(&p);
                }
            } else if !live_files.contains_key(&rel_norm) {
                remove_path_any(&p);
            }
        }
    }
}

fn try_acquire_persistent_snapshot_slot(
    repo: &olem_proto::RepoIdentity,
) -> Option<(PathBuf, PathBuf, CacheLease)> {
    let snapshots_root = olem_cache_root().join("snapshots");
    fs::create_dir_all(&snapshots_root).ok()?;
    let slot_root = snapshots_root.join(format!(
        "{}-{}",
        &repo.repo_id[..12],
        &repo.worktree_id[..8]
    ));
    prune_dead_worktree_entries(&snapshots_root, &slot_root, true);
    let lock = try_cache_lease(&slot_root, true).ok().flatten()?;
    fs::create_dir_all(&slot_root).ok()?;
    sweep_slot_trash_deps_async(&slot_root);
    write_cache_entry_meta(
        &slot_root,
        &VerifyCacheEntryMeta {
            worktree_root: repo.worktree_root.clone(),
            repo_id: repo.repo_id.clone(),
            worktree_id: repo.worktree_id.clone(),
            last_used_epoch_secs: current_epoch_secs(),
        },
    );
    let work_dir = slot_root.join("worktree");
    fs::create_dir_all(&work_dir).ok()?;
    Some((slot_root, work_dir, lock))
}

struct SyncedSnapshotFile {
    is_cow: bool,
    reused: bool,
    manifest_unchanged: bool,
    rehashed_bytes: u64,
    hash_ns: u64,
    entry: ManifestFileEntry,
    stamp: FileStamp,
}

fn remove_path_with_meta(path: &Path, meta: &fs::Metadata) {
    if meta.file_type().is_dir() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
        }
        #[cfg(windows)]
        make_tree_writable_for_remove(path);
        let _ = fs::remove_dir_all(path);
    } else {
        let _ = remove_file_or_symlink(path, meta);
    }
}

fn set_file_modified_preserving_readonly(
    dst: &Path,
    mtime: std::time::SystemTime,
    restore_perms: Option<fs::Permissions>,
) -> bool {
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut cleared_readonly = false;
    let file = match fs::OpenOptions::new().write(true).open(dst) {
        Ok(f) => Ok(f),
        #[cfg(windows)]
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            if let Ok(m) = fs::symlink_metadata(dst) {
                let mut p = m.permissions();
                if p.readonly() {
                    #[allow(clippy::permissions_set_readonly_false)]
                    p.set_readonly(false);
                    if fs::set_permissions(dst, p).is_ok() {
                        cleared_readonly = true;
                    }
                }
            }
            fs::OpenOptions::new().write(true).open(dst)
        }
        Err(e) => Err(e),
    };
    let ok = file.is_ok_and(|f| f.set_modified(mtime).is_ok());
    if let Some(perms) = restore_perms {
        let _ = fs::set_permissions(dst, perms);
    } else if cleared_readonly && let Ok(m) = fs::symlink_metadata(dst) {
        let mut p = m.permissions();
        p.set_readonly(true);
        let _ = fs::set_permissions(dst, p);
    }
    ok
}

fn sync_one_snapshot_file(
    src: &Path,
    dst: &Path,
    now_ts: (i64, i64),
    prev_entry: Option<&ManifestFileEntry>,
    dst_may_exist: bool,
) -> Result<SyncedSnapshotFile> {
    let src_meta = fs::symlink_metadata(src)?;
    let src_identity = extract_file_meta_identity(src, &src_meta);
    let mode = file_mode_from_meta(&src_meta);
    let (src_secs, src_nanos, src_len) =
        metadata_mtime_tuple(&src_meta).unwrap_or((0, 0, src_meta.len()));
    let src_stamp = FileStamp {
        mtime_secs: src_secs,
        mtime_nanos: src_nanos,
        ctime_secs: src_identity.map_or(0, |id| id.ctime_secs),
        ctime_nanos: src_identity.map_or(0, |id| id.ctime_nanos),
        dev: src_identity.map_or(0, |id| id.dev),
        ino: src_identity.map_or(0, |id| id.ino),
        len: src_len,
        mode,
    };
    let dst_meta = if prev_entry.is_some() || dst_may_exist {
        fs::symlink_metadata(dst).ok()
    } else {
        None
    };
    let dst_identity = dst_meta
        .as_ref()
        .filter(|dm| dm.file_type().is_file())
        .and_then(|dm| extract_file_meta_identity(dst, dm));

    if let Some(prev) = prev_entry
        && prev.len == src_len
        && prev.mode == mode
        && let Some(ref dm) = dst_meta
        && dm.file_type().is_file()
        && let Some((ds, dn, dl)) = metadata_mtime_tuple(dm)
        && ds == prev.dst_mtime_secs
        && dn == prev.dst_mtime_nanos
        && dl == src_len
    {
        if let (Some(s_id), Some(d_id), Some(p_s_id), Some(p_d_id)) = (
            src_identity,
            dst_identity,
            prev.src_identity,
            prev.dst_identity,
        ) && s_id == p_s_id
            && d_id == p_d_id
            && identity_settled_before_now(&s_id, now_ts)
            && identity_settled_before_now(&d_id, now_ts)
        {
            return Ok(SyncedSnapshotFile {
                is_cow: prev.was_cow,
                reused: true,
                manifest_unchanged: true,
                rehashed_bytes: 0,
                hash_ns: 0,
                entry: prev.clone(),
                stamp: src_stamp,
            });
        }

        let dst_verified_intact = match (dst_identity, prev.dst_identity) {
            (Some(d_id), Some(p_d_id)) => {
                d_id == p_d_id && identity_settled_before_now(&d_id, now_ts)
            }
            _ => false,
        };
        let h_t0 = Instant::now();
        let fresh_hash = hash_file_streaming(src)?;
        let mut hash_ns = h_t0.elapsed().as_nanos() as u64;
        let mut rehashed_bytes = src_len;
        let can_reuse_dst = if fresh_hash == prev.blake3_hash {
            if dst_verified_intact {
                true
            } else {
                let d_t0 = Instant::now();
                let dst_ok = hash_file_streaming(dst).is_ok_and(|dh| dh == fresh_hash);
                hash_ns = hash_ns.saturating_add(d_t0.elapsed().as_nanos() as u64);
                rehashed_bytes = rehashed_bytes.saturating_add(src_len);
                dst_ok && file_mode_from_meta(dm) == mode
            }
        } else {
            false
        };
        if can_reuse_dst {
            let next_entry = ManifestFileEntry {
                src_identity,
                dst_identity,
                src_mtime_secs: src_secs,
                src_mtime_nanos: src_nanos,
                dst_mtime_secs: ds,
                dst_mtime_nanos: dn,
                len: src_len,
                mode,
                blake3_hash: fresh_hash,
                was_cow: prev.was_cow,
            };
            let manifest_unchanged = &next_entry == prev;
            return Ok(SyncedSnapshotFile {
                is_cow: prev.was_cow,
                reused: true,
                manifest_unchanged,
                rehashed_bytes,
                hash_ns,
                entry: next_entry,
                stamp: src_stamp,
            });
        }
    }
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    if let Some(ref dm) = dst_meta {
        remove_path_with_meta(dst, dm);
    }
    let is_cow = clone_or_copy_with_meta(src, dst, Some(&src_meta), false)?;
    let h_t0 = Instant::now();
    let hash = hash_file_streaming(dst)?;
    let hash_ns = h_t0.elapsed().as_nanos() as u64;
    let mut dst_after = fs::symlink_metadata(dst)?;
    let (mut dst_secs, mut dst_nanos, _) =
        metadata_mtime_tuple(&dst_after).unwrap_or((src_secs, src_nanos, src_len));
    let mut fresh_dst_identity = extract_file_meta_identity(dst, &dst_after);
    // Only synthesize an advancing dst_mtime fallback on platforms without inode+ctime identity.
    if fresh_dst_identity.is_none()
        && let Some(prev) = prev_entry
        && (dst_secs, dst_nanos) <= (prev.dst_mtime_secs, prev.dst_mtime_nanos)
    {
        let min_s = prev.dst_mtime_secs.max(now_ts.0).saturating_add(1);
        if min_s > 0
            && set_file_modified_preserving_readonly(
                dst,
                std::time::UNIX_EPOCH + Duration::from_secs(min_s as u64),
                Some(src_meta.permissions()),
            )
        {
            if let Ok(m2) = fs::symlink_metadata(dst)
                && let Some((s2, n2, _)) = metadata_mtime_tuple(&m2)
            {
                dst_secs = s2;
                dst_nanos = n2;
                dst_after = m2;
                fresh_dst_identity = extract_file_meta_identity(dst, &dst_after);
            }
        }
    }
    Ok(SyncedSnapshotFile {
        is_cow,
        reused: false,
        manifest_unchanged: false,
        rehashed_bytes: src_len,
        hash_ns,
        entry: ManifestFileEntry {
            src_identity,
            dst_identity: fresh_dst_identity,
            src_mtime_secs: src_secs,
            src_mtime_nanos: src_nanos,
            dst_mtime_secs: dst_secs,
            dst_mtime_nanos: dst_nanos,
            len: src_len,
            mode,
            blake3_hash: hash,
            was_cow: is_cow,
        },
        stamp: src_stamp,
    })
}

fn create_frozen_snapshot_for_repo(
    source_root: &Path,
    repo: &olem_proto::RepoIdentity,
    explicit_expected_paths: &[String],
    use_persistent_slot: bool,
    dependencies: &NodeDependencies,
    dependency_files: &[DepEntryRecord],
) -> Result<FrozenSnapshot> {
    let reg_t0 = Instant::now();
    let canon_root = olem_proto::normalize_canon_path(source_root);
    let (mut manifest_save_path, mut prev_manifest, mut had_prev_manifest) =
        (None, PersistentSnapshotManifest::default(), false);
    let backing = if use_persistent_slot
        && let Some((slot_root, work_dir, lock)) = try_acquire_persistent_snapshot_slot(repo)
    {
        let mpath = slot_root.join(".snap-manifest.json");
        if let Ok(raw) = fs::read_to_string(&mpath) {
            #[cfg(unix)]
            if let Ok(val) = serde_json::from_str::<Value>(&raw)
                && let Some(arr) = val.get("restricted_dirs").and_then(Value::as_array)
            {
                use std::os::unix::fs::PermissionsExt;
                for rel in arr.iter().filter_map(Value::as_str) {
                    let _ =
                        fs::set_permissions(work_dir.join(rel), fs::Permissions::from_mode(0o700));
                }
            }
            if let Ok(parsed) = serde_json::from_str::<PersistentSnapshotManifest>(&raw)
                && parsed.version == SNAPSHOT_MANIFEST_VERSION
            {
                prev_manifest = parsed;
                had_prev_manifest = true;
            } else {
                make_tree_writable_for_remove(&work_dir);
            }
        }
        manifest_save_path = Some(mpath);
        SnapshotBacking::Persistent {
            work_dir,
            meta_dir: slot_root,
            _lock: lock,
        }
    } else {
        SnapshotBacking::Ephemeral(
            TempDirGuard::new("olem-verify-snap")
                .context("failed to create temporary verification snapshot dir")?,
        )
    };
    let is_persistent = matches!(backing, SnapshotBacking::Persistent { .. });
    let slot_meta_dir = match &backing {
        SnapshotBacking::Persistent { meta_dir, .. } => Some(meta_dir.clone()),
        SnapshotBacking::Ephemeral(_) => None,
    };
    let snap_root = match &backing {
        SnapshotBacking::Ephemeral(t) => t.path().to_path_buf(),
        SnapshotBacking::Persistent { work_dir, .. } => work_dir.clone(),
    };
    let now_ts = current_epoch_timestamp();
    let (mut file_hashes, mut file_stamps, mut file_modes, mut dir_modes, mut symlink_targets) = (
        BTreeMap::new(),
        HashMap::new(),
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeMap::new(),
    );
    let (mut next_manifest_files, mut cow_count, mut regular_count) =
        (HashMap::new(), 0usize, 0usize);
    let (
        mut scanned_files,
        mut reused_files,
        mut rehashed_bytes,
        mut total_hash_ns,
        mut any_manifest_entry_changed,
    ) = (0usize, 0usize, 0u64, 0u64, false);
    let mut unsettled_manifest_paths: Vec<(String, PathBuf, PathBuf)> = Vec::new();
    enum SnapItem {
        File {
            src: PathBuf,
            dst: PathBuf,
            rel_norm: String,
        },
        DirError(anyhow::Error),
    }
    let mut items = Vec::new();
    #[cfg(unix)]
    let mut dir_dst_modes: HashMap<String, u32> = HashMap::new();

    for entry in build_verify_snapshot_walker(&canon_root).build().flatten() {
        let src = entry.path();
        if src == canon_root {
            continue;
        }
        let (Ok(rel), Some(ft)) = (src.strip_prefix(&canon_root), entry.file_type()) else {
            continue;
        };
        let (dst, rel_norm) = (snap_root.join(rel), rel_path_norm(rel));
        if ft.is_dir() {
            let existing = if is_persistent {
                fs::symlink_metadata(&dst).ok()
            } else {
                None
            };
            let existing_is_dir = existing.as_ref().is_some_and(|m| m.file_type().is_dir());
            if let Some(ref em) = existing
                && !existing_is_dir
            {
                remove_path_with_meta(&dst, em);
            }
            if !existing_is_dir {
                fs::create_dir_all(&dst)?;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let cur_m = if existing_is_dir {
                    existing.as_ref().map(file_mode_from_meta)
                } else {
                    None
                };
                match cur_m {
                    Some(m) if (m & 0o700) == 0o700 => {
                        dir_dst_modes.insert(rel_norm.clone(), m);
                    }
                    _ => {
                        if fs::set_permissions(&dst, fs::Permissions::from_mode(0o700)).is_ok() {
                            dir_dst_modes.insert(rel_norm.clone(), 0o700);
                        }
                    }
                }
            }
            let src_dir_mode = entry
                .metadata()
                .map(|m| file_mode_from_meta(&m))
                .map_err(anyhow::Error::from)
                .or_else(|_| file_mode_fingerprint(src));
            match src_dir_mode {
                Ok(mode) => {
                    dir_modes.insert(rel_norm, mode);
                }
                Err(e)
                    if is_permission_denied_err(&e)
                        && !is_critical_verify_path(&rel_norm, explicit_expected_paths) => {}
                Err(e) => items.push(SnapItem::DirError(e)),
            }
        } else if ft.is_symlink() {
            if let Ok(link_target) = fs::read_link(src) {
                if let Some(parent) = dst.parent() {
                    fs::create_dir_all(parent)?;
                }
                if is_persistent {
                    remove_path_any(&dst);
                }
                #[cfg(unix)]
                {
                    let _ = std::os::unix::fs::symlink(&link_target, &dst);
                }
                #[cfg(windows)]
                {
                    let sym_res = if src.is_dir() {
                        std::os::windows::fs::symlink_dir(&link_target, &dst)
                    } else {
                        std::os::windows::fs::symlink_file(&link_target, &dst)
                    };
                    if sym_res.is_err()
                        && let Ok(ct) = olem_proto::try_normalize_canon_path(src)
                        && olem_proto::strip_prefix_platform(&ct, &canon_root).is_some()
                        && !is_sensitive_path(&ct)
                    {
                        if ct.is_file() {
                            let _ = clone_or_copy_file(&ct, &dst);
                        } else if ct.is_dir() {
                            let _ = create_windows_dir_link_or_copy(&ct, &dst, true);
                        }
                    }
                }
                symlink_targets.insert(rel_norm, link_target.to_string_lossy().into_owned());
            }
        } else if ft.is_file() {
            items.push(SnapItem::File {
                src: src.to_path_buf(),
                dst,
                rel_norm,
            });
        }
    }

    use rayon::prelude::*;
    let io_bucket = olem_proto::current_disk_io_bucket();
    let synced: Vec<_> = items
        .par_iter()
        .map(|item| {
            let _io_guard = olem_proto::attach_disk_io_bucket(io_bucket.clone());
            match item {
                SnapItem::File { src, dst, rel_norm } => Some(sync_one_snapshot_file(
                    src,
                    dst,
                    now_ts,
                    prev_manifest.files.get(rel_norm),
                    is_persistent,
                )),
                SnapItem::DirError(_) => None,
            }
        })
        .collect();
    for (item, result) in items.into_iter().zip(synced) {
        match (item, result) {
            (SnapItem::DirError(err), _) => return Err(err),
            (SnapItem::File { src, dst, rel_norm }, Some(res)) => match res {
                Ok(sf) => {
                    scanned_files += 1;
                    if sf.reused {
                        reused_files += 1;
                    }
                    if !sf.manifest_unchanged {
                        any_manifest_entry_changed = true;
                    }
                    rehashed_bytes = rehashed_bytes.saturating_add(sf.rehashed_bytes);
                    total_hash_ns = total_hash_ns.saturating_add(sf.hash_ns);
                    if sf.is_cow {
                        cow_count += 1;
                    } else {
                        regular_count += 1;
                    }
                    file_modes.insert(rel_norm.clone(), sf.entry.mode);
                    file_hashes.insert(rel_norm.clone(), sf.entry.blake3_hash.clone());
                    file_stamps.insert(rel_norm.clone(), sf.stamp);
                    if is_persistent {
                        if !sf.manifest_unchanged
                            && (sf
                                .entry
                                .src_identity
                                .is_some_and(|id| !identity_settled_before_now(&id, now_ts))
                                || sf
                                    .entry
                                    .dst_identity
                                    .is_some_and(|id| !identity_settled_before_now(&id, now_ts)))
                        {
                            unsettled_manifest_paths.push((rel_norm.clone(), src, dst));
                        }
                        next_manifest_files.insert(rel_norm, sf.entry);
                    }
                }
                Err(e)
                    if is_permission_denied_err(&e)
                        && !is_critical_verify_path(&rel_norm, explicit_expected_paths) =>
                {
                    remove_path_any(&dst)
                }
                Err(e) => return Err(e),
            },
            (SnapItem::File { .. }, None) => {}
        }
    }
    let mut reg_sync_ms = reg_t0.elapsed().as_millis() as u64;
    let dep_t0 = Instant::now();
    let mut dep_outcome = sync_node_dependencies_isolated(
        &canon_root,
        repo,
        &snap_root,
        slot_meta_dir.as_deref(),
        is_persistent,
        &prev_manifest.nm_roots,
        &prev_manifest.snap_dep_stamps,
        dependencies,
        dependency_files,
    )
    .context("preparing verification snapshot node_modules")?;
    let dep_sync_ms = dep_t0.elapsed().as_millis() as u64;
    let shared_dependencies = dep_outcome.shared_dependencies_or_none();
    let tail_reg_t0 = Instant::now();
    let git_tracked_supplemental = non_dep_git_tracked_paths(&canon_root);
    let walked_file_count = file_hashes.len();
    for norm in explicit_expected_paths
        .iter()
        .chain(git_tracked_supplemental.iter())
    {
        if file_hashes.contains_key(norm) {
            continue;
        }
        if norm.starts_with("node_modules/") || norm.contains("/node_modules/") {
            let target = snap_root.join(norm);
            if target.is_file() && !is_sensitive_path(&target) {
                record_ancestor_dir_modes(&canon_root, norm, &mut dir_modes);
                let tm = fs::symlink_metadata(&target)?;
                file_modes.insert(norm.clone(), file_mode_from_meta(&tm));
                let h_t0 = Instant::now();
                file_hashes.insert(norm.clone(), hash_file_streaming(&target)?);
                total_hash_ns = total_hash_ns.saturating_add(h_t0.elapsed().as_nanos() as u64);
                rehashed_bytes = rehashed_bytes.saturating_add(tm.len());
            }
            continue;
        }
        if let Ok(c) = olem_proto::try_normalize_canon_path(&canon_root.join(norm))
            && c.starts_with(&canon_root)
            && c.is_file()
            && !is_sensitive_path(&c)
        {
            let dst_p = snap_root.join(norm);
            let sf = sync_one_snapshot_file(
                &c,
                &dst_p,
                now_ts,
                prev_manifest.files.get(norm),
                is_persistent,
            )?;
            scanned_files += 1;
            if sf.reused {
                reused_files += 1;
            }
            if !sf.manifest_unchanged {
                any_manifest_entry_changed = true;
            }
            rehashed_bytes = rehashed_bytes.saturating_add(sf.rehashed_bytes);
            total_hash_ns = total_hash_ns.saturating_add(sf.hash_ns);
            if sf.is_cow {
                cow_count += 1;
            } else {
                regular_count += 1;
            }
            record_ancestor_dir_modes(&canon_root, norm, &mut dir_modes);
            file_modes.insert(norm.clone(), sf.entry.mode);
            file_hashes.insert(norm.clone(), sf.entry.blake3_hash.clone());
            file_stamps.insert(norm.clone(), sf.stamp);
            if is_persistent {
                if !sf.manifest_unchanged
                    && (sf
                        .entry
                        .src_identity
                        .is_some_and(|id| !identity_settled_before_now(&id, now_ts))
                        || sf
                            .entry
                            .dst_identity
                            .is_some_and(|id| !identity_settled_before_now(&id, now_ts)))
                {
                    unsettled_manifest_paths.push((norm.clone(), c, dst_p));
                }
                next_manifest_files.insert(norm.clone(), sf.entry);
            }
        }
    }

    let has_out_of_walk_files = file_hashes.len() > walked_file_count;
    let php_vendor_stamps = php_vendor_mirror_stamps(&canon_root, &file_hashes);
    let mirrored_php_vendor_stamps: BTreeMap<String, String> = php_vendor_stamps
        .iter()
        .filter(|(vendor_rel, stamp)| {
            sync_php_vendor_mirror(
                &canon_root,
                &snap_root,
                vendor_rel,
                stamp,
                prev_manifest
                    .php_vendor_stamps
                    .get(vendor_rel.as_str())
                    .map(String::as_str),
            )
        })
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    if is_persistent {
        let mut protected_dep_roots: Vec<PathBuf> = match dependencies {
            NodeDependencies::Absent => Vec::new(),
            NodeDependencies::Local { roots, .. } | NodeDependencies::Shared { roots, .. } => {
                roots.clone()
            }
        };
        protected_dep_roots.extend(mirrored_php_vendor_stamps.keys().map(PathBuf::from));
        prune_stale_snapshot_entries(
            &snap_root,
            &file_hashes,
            &dir_modes,
            &symlink_targets,
            &protected_dep_roots,
        );
    }
    let (mut restricted_dirs, mut restricted_rel_dirs) = (Vec::new(), Vec::new());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut sorted: Vec<(&str, u32)> = dir_modes
            .iter()
            .filter(|(path, _)| {
                !Path::new(path).starts_with("node_modules") && !path.contains("/node_modules/")
            })
            .map(|(k, &v)| (k.as_str(), v))
            .collect();
        sorted.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(b.0)));
        for &(rel, mode) in &sorted {
            if (mode & 0o700) != 0o700 {
                restricted_dirs.push(snap_root.join(rel));
                restricted_rel_dirs.push(rel.into());
            }
        }
        for &(rel, mode) in sorted.iter().rev() {
            if dir_dst_modes.get(rel) == Some(&mode) {
                continue;
            }
            let dst = snap_root.join(rel);
            if let Err(e) = fs::set_permissions(&dst, fs::Permissions::from_mode(mode))
                && e.kind() == std::io::ErrorKind::PermissionDenied
                && (mode & 0o7000) != 0
            {
                let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(mode & 0o777));
            }
        }
    }
    #[cfg(not(unix))]
    let _ = (&mut restricted_dirs, &mut restricted_rel_dirs);

    if is_persistent
        && (!unsettled_manifest_paths.is_empty() || !dep_outcome.fresh_cloned_roots.is_empty())
    {
        let cur_ts = current_epoch_timestamp();
        let mut wait_ns = dep_outcome.max_fresh_wait_ns;
        for (rel_norm, _, _) in &unsettled_manifest_paths {
            if let Some(entry) = next_manifest_files.get(rel_norm) {
                if let Some(ref sid) = entry.src_identity {
                    wait_ns = wait_ns.max(identity_wait_ns_until_settled(sid, cur_ts));
                }
                if let Some(ref did) = entry.dst_identity {
                    wait_ns = wait_ns.max(identity_wait_ns_until_settled(did, cur_ts));
                }
            }
        }
        if wait_ns > 0 {
            std::thread::sleep(Duration::from_nanos(wait_ns + 1_000_000));
        }
        let fence_ts = current_epoch_timestamp();
        for (rel_norm, src_p, dst_p) in unsettled_manifest_paths {
            if let Some(entry) = next_manifest_files.get_mut(&rel_norm) {
                if let Some(sid) = entry.src_identity
                    && !identity_settled_before_now(&sid, now_ts)
                {
                    let verified_src = identity_settled_before_now(&sid, fence_ts)
                        .then(|| fs::symlink_metadata(&src_p).ok())
                        .flatten()
                        .and_then(|m| extract_file_meta_identity(&src_p, &m))
                        .filter(|&after_id| after_id == sid)
                        .filter(|_| {
                            hash_file_streaming(&src_p).ok().as_deref()
                                == Some(entry.blake3_hash.as_str())
                        });
                    if entry.src_identity != verified_src {
                        entry.src_identity = verified_src;
                        any_manifest_entry_changed = true;
                    }
                }
                if let Some(did) = entry.dst_identity
                    && !identity_settled_before_now(&did, now_ts)
                {
                    let verified_dst = identity_settled_before_now(&did, fence_ts)
                        .then(|| fs::symlink_metadata(&dst_p).ok())
                        .flatten()
                        .and_then(|m| extract_file_meta_identity(&dst_p, &m))
                        .filter(|&after_id| after_id == did);
                    if entry.dst_identity != verified_dst {
                        entry.dst_identity = verified_dst;
                        any_manifest_entry_changed = true;
                    }
                }
            }
        }
        for (nm_rel, cur_stamp) in &dep_outcome.fresh_cloned_roots {
            if let Some((settled_manifest, _)) =
                capture_snap_dep_root_manifest(&snap_root, nm_rel, cur_stamp, fence_ts, true)
            {
                dep_outcome
                    .snap_dep_stamps
                    .insert(rel_path_norm(nm_rel), settled_manifest);
                dep_outcome.manifest_changed = true;
            }
        }
    }

    if let Some(mpath) = manifest_save_path {
        let manifest_dirty = !had_prev_manifest
            || any_manifest_entry_changed
            || dep_outcome.manifest_changed
            || mirrored_php_vendor_stamps != prev_manifest.php_vendor_stamps
            || next_manifest_files.len() != prev_manifest.files.len()
            || restricted_rel_dirs != prev_manifest.restricted_dirs;
        if manifest_dirty
            && let Ok(bytes) = serde_json::to_vec(&PersistentSnapshotManifest {
                version: SNAPSHOT_MANIFEST_VERSION,
                files: next_manifest_files,
                restricted_dirs: restricted_rel_dirs,
                nm_roots: dep_outcome.active_nm_roots,
                snap_dep_stamps: dep_outcome.snap_dep_stamps,
                php_vendor_stamps: mirrored_php_vendor_stamps,
            })
        {
            let _ = write_bytes_atomic(&mpath, &bytes);
        }
    }
    reg_sync_ms = reg_sync_ms.saturating_add(tail_reg_t0.elapsed().as_millis() as u64);
    let cow_backend = if cow_count > 0 && regular_count == 0 {
        if cfg!(target_os = "macos") {
            "macos-apfs-clonefile"
        } else if cfg!(target_os = "linux") {
            "linux-ficlone"
        } else {
            "cow-clone"
        }
    } else if cow_count > 0 {
        "hybrid-clonefile-copy"
    } else {
        "copy-fallback"
    }
    .into();
    Ok(FrozenSnapshot {
        temp_dir: SnapshotTempDir {
            backing,
            restricted_dirs,
        },
        input_snapshot_id: compute_manifest_snapshot_id(
            &file_hashes,
            &file_modes,
            &dir_modes,
            &symlink_targets,
            dependencies,
            &php_vendor_stamps,
        ),
        shared_dependencies,
        file_hashes,
        file_stamps,
        cow_backend,
        scanned_files,
        reused_files,
        dep_scanned_files: dep_outcome.dep_scanned_files,
        dep_reused_files: dep_outcome.dep_reused_files,
        rehashed_bytes,
        reg_sync_ms,
        dep_sync_ms,
        hash_ms: total_hash_ns / 1_000_000,
        has_out_of_walk_files,
        php_vendor_stamps,
    })
}

impl DepSyncOutcome {
    fn shared_dependencies_or_none(&self) -> Option<&'static str> {
        self.shared_reason
    }
}

pub const DEFAULT_VERIFY_CACHE_MAX_BYTES: u64 = 6 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct VerifyCacheGcReport {
    pub cache_root: PathBuf,
    pub removed_dirs: usize,
    pub reclaimed_bytes: u64,
    pub remaining_dirs: usize,
    pub remaining_bytes: u64,
    pub legacy_tmp_removed: bool,
    /// Byte totals are lower bounds when scanning was budgeted or entries were leased.
    #[serde(default)]
    pub size_scan_incomplete: bool,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct VerifyCacheEntryMeta {
    worktree_root: PathBuf,
    repo_id: String,
    worktree_id: String,
    last_used_epoch_secs: u64,
}

fn current_epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn read_cache_entry_meta(entry_dir: &Path) -> Option<VerifyCacheEntryMeta> {
    serde_json::from_str(&fs::read_to_string(entry_dir.join(".olem-cache-meta.json")).ok()?).ok()
}

fn write_cache_entry_meta(entry_dir: &Path, meta: &VerifyCacheEntryMeta) {
    static META_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let Ok(bytes) = serde_json::to_vec(meta) else {
        return;
    };
    let final_path = entry_dir.join(".olem-cache-meta.json");
    let seq = META_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp_path = entry_dir.join(format!(".olem-cache-meta.tmp-{}-{seq}", std::process::id()));
    if fs::write(&tmp_path, &bytes).is_ok() && fs::rename(&tmp_path, &final_path).is_ok() {
        return;
    }
    let _ = fs::remove_file(&tmp_path);
    let _ = fs::write(&final_path, &bytes);
}

pub fn olem_cache_root() -> PathBuf {
    olem_proto::olem_cache_root()
}

fn dir_size_bytes(path: &Path, budget: &mut usize, incomplete: &mut bool) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(cur) = stack.pop() {
        if *budget == 0 {
            *incomplete = true;
            break;
        }
        *budget -= 1;
        let Ok(rd) = fs::read_dir(&cur) else {
            *incomplete = true;
            continue;
        };
        for entry in rd.flatten() {
            if *budget == 0 {
                *incomplete = true;
                return total;
            }
            *budget -= 1;
            match entry.file_type() {
                Ok(ft) if ft.is_dir() => stack.push(entry.path()),
                Ok(ft) if ft.is_file() => match entry.metadata() {
                    Ok(m) => total = total.saturating_add(m.len()),
                    Err(_) => *incomplete = true,
                },
                Ok(_) => {}
                Err(_) => *incomplete = true,
            }
        }
    }
    total
}

struct CacheLease {
    _stable: fs::File,
    _legacy_snapshot: Option<olem_proto::LeaderLock>,
}

fn remove_leased_dir(path: &Path, mut lease: CacheLease) -> bool {
    lease._legacy_snapshot = None;
    make_tree_writable_for_remove(path);
    fs::remove_dir_all(path).is_ok()
}

fn try_cache_lease(entry: &Path, snapshot: bool) -> Result<Option<CacheLease>> {
    try_cache_lease_inner(entry, snapshot, false, true)
}

fn try_cache_lease_inner(
    entry: &Path,
    snapshot: bool,
    shared: bool,
    create_if_missing: bool,
) -> Result<Option<CacheLease>> {
    let parent = entry.parent().context("cache entry has no parent")?;
    let name = entry.file_name().context("cache entry has no name")?;
    let lease_dir = parent.join(".leases");
    fs::create_dir_all(&lease_dir)?;
    let stable = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lease_dir.join(name))?;
    match if shared {
        stable.try_lock_shared()
    } else {
        stable.try_lock()
    } {
        Ok(()) => {}
        Err(fs::TryLockError::WouldBlock) => return Ok(None),
        Err(fs::TryLockError::Error(e)) => return Err(e.into()),
    }
    let legacy_snapshot = if snapshot && (create_if_missing || entry.exists()) {
        let Some(lock) = olem_proto::LeaderLock::try_acquire(entry.join(".snap.lock"))? else {
            return Ok(None);
        };
        Some(lock)
    } else {
        None
    };
    Ok(Some(CacheLease {
        _stable: stable,
        _legacy_snapshot: legacy_snapshot,
    }))
}

fn prune_dead_worktree_entries(root: &Path, keep: &Path, snapshot: bool) {
    let Ok(rd) = fs::read_dir(root) else { return };
    for item in rd.flatten() {
        let p = item.path();
        if item.file_name() == ".leases" || p == keep || !p.is_dir() {
            continue;
        }
        if read_cache_entry_meta(&p).is_some_and(|m| !m.worktree_root.exists())
            && let Ok(Some(lease)) = try_cache_lease_inner(&p, snapshot, false, false)
            && p.exists()
            && !read_cache_entry_meta(&p).is_some_and(|m| m.worktree_root.exists())
        {
            let _ = remove_leased_dir(&p, lease);
        }
    }
}

fn prepare_verify_target_cache_dir(repo: &olem_proto::RepoIdentity) -> Result<SnapshotTempDir> {
    let verify_root = olem_cache_root().join("verify");
    fs::create_dir_all(&verify_root)?;
    let entry_dir = verify_root.join(format!(
        "{}-{}",
        &repo.repo_id[..12],
        &repo.worktree_id[..8]
    ));
    let Some(lease) = try_cache_lease_inner(&entry_dir, false, true, true)? else {
        return Ok(SnapshotTempDir {
            backing: SnapshotBacking::Ephemeral(TempDirGuard::new("olem-private-target")?),
            restricted_dirs: Vec::new(),
        });
    };
    fs::create_dir_all(&entry_dir)?;
    write_cache_entry_meta(
        &entry_dir,
        &VerifyCacheEntryMeta {
            worktree_root: repo.worktree_root.clone(),
            repo_id: repo.repo_id.clone(),
            worktree_id: repo.worktree_id.clone(),
            last_used_epoch_secs: current_epoch_secs(),
        },
    );
    prune_dead_worktree_entries(&verify_root, &entry_dir, false);
    Ok(SnapshotTempDir {
        backing: SnapshotBacking::Persistent {
            work_dir: entry_dir.clone(),
            meta_dir: entry_dir,
            _lock: lease,
        },
        restricted_dirs: Vec::new(),
    })
}

pub fn gc_verify_cache(max_bytes: u64, remove_all: bool) -> Result<VerifyCacheGcReport> {
    let mut report = gc_verify_cache_in(&olem_cache_root(), max_bytes, remove_all)?;
    let legacy_tmp = std::env::temp_dir().join("olem-verify-cache");
    if legacy_tmp.exists() {
        let (mut budget, mut inc) = (5_000_000usize, false);
        let bytes = dir_size_bytes(&legacy_tmp, &mut budget, &mut inc);
        if fs::remove_dir_all(&legacy_tmp).is_ok() {
            report.legacy_tmp_removed = true;
            report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(bytes);
        }
    }
    Ok(report)
}

fn gc_verify_cache_in(
    cache_base: &Path,
    max_bytes: u64,
    remove_all: bool,
) -> Result<VerifyCacheGcReport> {
    let verify_root = cache_base.join("verify");
    let snapshots_root = cache_base.join("snapshots");
    let node_deps_root = cache_base.join("node_deps");
    let mut report = VerifyCacheGcReport {
        cache_root: verify_root.clone(),
        ..Default::default()
    };
    let (mut budget, mut incomplete) = (5_000_000usize, false);
    let mut cands: Vec<(PathBuf, bool, u64, u64, bool)> = Vec::new();
    for (dir_root, is_snap) in [
        (&verify_root, false),
        (&snapshots_root, true),
        (&node_deps_root, false),
    ] {
        let Ok(rd) = fs::read_dir(dir_root) else {
            continue;
        };
        for entry in rd.flatten() {
            let fname = entry.file_name();
            if fname == ".leases"
                || fname == ".trash"
                || !entry.file_type().is_ok_and(|ft| ft.is_dir())
            {
                continue;
            }
            let p = entry.path();
            let meta = read_cache_entry_meta(&p);
            let last_used = meta
                .as_ref()
                .map(|m| m.last_used_epoch_secs)
                .unwrap_or_else(|| {
                    entry
                        .metadata()
                        .ok()
                        .and_then(|m| m.modified().ok())
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_secs())
                        .unwrap_or(0)
                });
            let dead = meta.as_ref().is_some_and(|m| !m.worktree_root.exists());
            let bytes = dir_size_bytes(&p, &mut budget, &mut incomplete);
            cands.push((p, is_snap, bytes, last_used, dead));
        }
    }
    report.size_scan_incomplete = incomplete;
    cands.sort_by(|a, b| b.4.cmp(&a.4).then_with(|| a.3.cmp(&b.3)));
    let mut total_bytes: u64 = cands.iter().map(|c| c.2).sum();
    for (path, is_snap, bytes, scanned_lu, dead) in cands {
        let over_cap = total_bytes > max_bytes;
        if remove_all || dead || over_cap {
            match try_cache_lease_inner(&path, is_snap, false, false) {
                Ok(Some(lease)) => {
                    let refreshed = !remove_all
                        && read_cache_entry_meta(&path).is_some_and(|m| {
                            m.last_used_epoch_secs > scanned_lu
                                || (dead && m.worktree_root.exists() && !over_cap)
                        });
                    if refreshed {
                        report.remaining_dirs += 1;
                    } else if !path.exists() {
                        total_bytes = total_bytes.saturating_sub(bytes);
                    } else if remove_leased_dir(&path, lease) {
                        report.removed_dirs += 1;
                        report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(bytes);
                        total_bytes = total_bytes.saturating_sub(bytes);
                    } else {
                        report.remaining_dirs += 1;
                    }
                }
                _ => {
                    report.remaining_dirs += 1;
                    report.size_scan_incomplete = true;
                }
            }
        } else {
            report.remaining_dirs += 1;
        }
    }
    report.remaining_bytes = total_bytes;
    Ok(report)
}

pub fn gc_verify_cache_default() -> Result<VerifyCacheGcReport> {
    let cap = std::env::var("OLEM_VERIFY_CACHE_MAX_BYTES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_VERIFY_CACHE_MAX_BYTES);
    gc_verify_cache(cap, false)
}

pub fn clone_or_copy_file(src: &Path, dst: &Path) -> Result<bool> {
    clone_or_copy_with_meta(src, dst, None, true)
}

fn clone_or_copy_with_meta(
    src: &Path,
    dst: &Path,
    known_src_meta: Option<&fs::Metadata>,
    clean_existing_dst: bool,
) -> Result<bool> {
    if clean_existing_dst && let Ok(dm) = fs::symlink_metadata(dst) {
        remove_path_with_meta(dst, &dm);
    }
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        if let (Ok(cs), Ok(cd)) = (
            CString::new(src.as_os_str().as_bytes()),
            CString::new(dst.as_os_str().as_bytes()),
        ) && unsafe { libc::clonefile(cs.as_ptr(), cd.as_ptr(), 0) } == 0
        {
            return Ok(true);
        }
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        if let (Ok(input), Ok(output)) = (fs::File::open(src), fs::File::create(dst)) {
            if unsafe { libc::ioctl(output.as_raw_fd(), libc::FICLONE, input.as_raw_fd()) } == 0 {
                let m_owned;
                let m_opt = match known_src_meta {
                    Some(m) => Some(m),
                    None => {
                        m_owned = input.metadata().ok();
                        m_owned.as_ref()
                    }
                };
                if let Some(m) = m_opt {
                    if let Ok(mt) = m.modified() {
                        let _ = output.set_modified(mt);
                    }
                    let _ = fs::set_permissions(dst, m.permissions());
                }
                return Ok(true);
            }
            drop(output);
            let _ = fs::remove_file(dst);
        }
    }
    let copied = fs::copy(src, dst)
        .with_context(|| format!("failed to copy {} -> {}", src.display(), dst.display()))?;
    olem_proto::record_disk_read(copied);
    olem_proto::record_disk_write(copied);
    let m_owned;
    let m_opt = match known_src_meta {
        Some(m) => Some(m),
        None => {
            m_owned = fs::symlink_metadata(src).ok();
            m_owned.as_ref()
        }
    };
    if let Some(m) = m_opt {
        if let Ok(mt) = m.modified() {
            let _ = set_file_modified_preserving_readonly(dst, mt, Some(m.permissions()));
        } else {
            let _ = fs::set_permissions(dst, m.permissions());
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    const TEST_PY_BIN: &str = if cfg!(windows) { "python" } else { "python3" };

    #[cfg(unix)]
    async fn test_run(root: &Path, command: &str, timeout: Duration) -> CommandRunResult {
        let spec = SandboxSpec {
            seatbelt_profile: None,
            linux_writable_dirs: vec![],
            linux_extra_read_dirs: vec![],
            linux_target_dir: PathBuf::new(),
            linux_landlock_abi: 0,
            isolated_tmpdir: None,
            write_fenced: false,
            network_isolated: false,
            label: "test".into(),
            client_env: BTreeMap::new(),
        };
        execute_process_without_queue(
            &spec,
            build_sandboxed_command(&spec, command),
            command,
            root,
            root,
            tokio::time::Instant::now() + timeout,
        )
        .await
        .unwrap()
    }

    #[cfg(unix)]
    async fn assert_process_stopped(pid: i32) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            if unsafe { libc::kill(pid, 0) } != 0 {
                return;
            }
            #[cfg(target_os = "linux")]
            if fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| {
                s.rsplit_once(')')
                    .is_some_and(|(_, r)| r.trim_start().starts_with('Z'))
            }) {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "process {pid} still alive"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn command_deadline_and_cancellation_reap_descendants() {
        let dir = tempdir().unwrap();
        let out = test_run(
            dir.path(),
            "sleep 30 & printf '%s' \"$!\" > pid1; printf leader-finished; exit 0",
            Duration::from_millis(250),
        )
        .await;
        assert!(
            out.timed_out
                && out.exit_code == 124
                && String::from_utf8_lossy(&out.stdout).contains("leader-finished")
        );
        assert_process_stopped(
            fs::read_to_string(dir.path().join("pid1"))
                .unwrap()
                .parse()
                .unwrap(),
        )
        .await;

        let root = dir.path().to_path_buf();
        let task = tokio::spawn(async move {
            test_run(
                &root,
                "sleep 30 & printf '%s' \"$!\" > pid2; wait",
                Duration::from_secs(30),
            )
            .await
        });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        let pid2 = loop {
            if let Ok(p) = fs::read_to_string(dir.path().join("pid2"))
                .and_then(|t| t.parse::<i32>().map_err(std::io::Error::other))
            {
                break p;
            }
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        task.abort();
        assert!(matches!(task.await, Err(e) if e.is_cancelled()));
        assert_process_stopped(pid2).await;
    }

    #[test]
    fn shell_precheck_and_cargo_selection_work() {
        assert!(check_shell_syntax("cargo test --lib").valid);
        assert!(
            !check_shell_syntax_for_platform("if true; then echo hi", false).valid
                && !check_shell_syntax("   ").valid
        );
        assert!(
            check_shell_syntax_for_platform(r#"if exist src (echo it's ok) && .\mvnw.cmd -B test"#, true)
                .valid
        );
        let commands = CargoTargetSelection {
            lib_filters: ["billing", "billing::tests", "other"]
                .map(str::to_string)
                .into(),
            bins: ["worker", "server"].map(str::to_string).into(),
            tests: ["checkout"].map(str::to_string).into(),
        }
        .commands(" -p store");
        assert_eq!(
            commands,
            vec![
                "cargo test -p store --lib -- billing other",
                "cargo test -p store --bin server --bin worker --test checkout"
            ]
        );
    }

    #[tokio::test]
    async fn detects_taint_for_expected_and_unrelated_worktree_edits_and_write_fences_host() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("repo");
        fs::create_dir_all(root.join("src")).unwrap();
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&root)
            .status()
            .unwrap();
        let (canon_root, common_dir) = (
            fs::canonicalize(&root).unwrap(),
            fs::canonicalize(root.join(".git")).unwrap(),
        );
        let orig_src = "pub fn val() -> i32 { 1 }\n";
        fs::write(canon_root.join("src/lib.rs"), orig_src).unwrap();
        fs::write(
            canon_root.join("src/other.rs"),
            "pub fn other() -> i32 { 2 }\n",
        )
        .unwrap();
        let expected = BTreeMap::from([(
            "src/lib.rs".into(),
            blake3::hash(orig_src.as_bytes()).to_hex().to_string(),
        )]);

        let invalid = VerifyRequest {
            expected_post_apply_hashes: BTreeMap::from([(
                "src/lib.rs".into(),
                "界".repeat(21) + "a",
            )]),
            ..Default::default()
        };
        let err = run_verify_with_hook(
            &canon_root,
            &invalid,
            None,
            Some(&|_| panic!("must reject before snapshot")),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("src/lib.rs") && err.to_string().contains("BLAKE3"));

        let mut absolute = VerifyRequest {
            commands: vec!["echo ok".into()],
            ..Default::default()
        };
        let source = canon_root.join("src/lib.rs");
        let hash = blake3::hash(orig_src.as_bytes())
            .to_hex()
            .to_string()
            .to_uppercase();
        absolute
            .expected_post_apply_hashes
            .insert(source.to_string_lossy().into_owned(), hash.clone());
        let before = file_stamp_from_meta(&source, &fs::metadata(&source).unwrap());
        let verified = run_verify(&canon_root, &absolute, None).await.unwrap();
        assert!(verified.passed, "{}", verified.output);
        assert_eq!(
            verified.input_snapshot_id,
            compute_input_snapshot_id(&canon_root, &[]).unwrap()
        );
        assert_eq!(
            before,
            file_stamp_from_meta(&source, &fs::metadata(&source).unwrap())
        );
        absolute
            .expected_post_apply_hashes
            .insert("../outside".into(), hash);
        let err = run_verify_with_hook(
            &canon_root,
            &absolute,
            None,
            Some(&|_| panic!("must reject before snapshot")),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("../outside"));

        let taint1 = run_verify_with_hook(
            &canon_root,
            &VerifyRequest {
                scope: VerifyScope::Affected,
                changed_files: vec!["src/lib.rs".into()],
                commands: vec!["echo ok".into()],
                expected_post_apply_hashes: expected,
                ..Default::default()
            },
            None,
            Some(&|r| fs::write(r.join("src/lib.rs"), "pub fn val() -> i32 { 999 }\n").unwrap()),
        )
        .await
        .unwrap();
        assert!(taint1.tainted_by_concurrent_edit && !taint1.passed);

        let taint2 = run_verify_with_hook(
            &canon_root,
            &VerifyRequest {
                scope: VerifyScope::Affected,
                changed_files: vec!["src/lib.rs".into()],
                commands: vec!["echo ok".into()],
                ..Default::default()
            },
            None,
            Some(&|r| {
                fs::write(r.join("src/other.rs"), "pub fn other() -> i32 { 999999 }\n").unwrap()
            }),
        )
        .await
        .unwrap();
        assert!(
            taint2.tainted_by_concurrent_edit && !taint2.passed,
            "full-worktree freeze taint check must catch edits to unrelated files"
        );

        let (pwn_repo, pwn_git) = (
            canon_root.join("pwned_repo.txt"),
            common_dir.join("pwned_git.txt"),
        );
        let rogue_cmd = format!(
            "echo pwn > '{}' || echo pwn > '{}'",
            pwn_repo.display(),
            pwn_git.display()
        );
        #[cfg_attr(not(target_os = "macos"), allow(unused_variables))]
        let sb_resp = run_verify(
            &canon_root,
            &VerifyRequest {
                scope: VerifyScope::Full,
                commands: vec![rogue_cmd],
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        #[cfg(target_os = "macos")]
        assert!(
            !sb_resp.passed
                && !pwn_repo.exists()
                && !pwn_git.exists()
                && sb_resp.write_fenced
                && sb_resp.sandbox_backend.contains("seatbelt")
        );
    }

    #[test]
    fn transient_staging_filter_skips_only_olem_atomic_stage_and_keeps_legacy_fixtures() {
        assert!(is_olem_transient_staging_file(
            ".olem-atomic-stage-1234-1.tmp",
            false
        ));
        assert!(!is_olem_transient_staging_file(
            ".olem-atomic-stage-1234-1.tmp",
            true
        ));
        assert!(!is_olem_transient_staging_file(
            ".olem-tmp-00000000000000000000000000000000",
            false
        ));
        assert!(!is_olem_transient_staging_file(".olem.toml", false));
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/lib.rs"), "pub fn ok() -> i32 { 1 }\n").unwrap();
        fs::write(
            root.join("src/.olem-tmp-00000000000000000000000000000000"),
            "tracked fixture\n",
        )
        .unwrap();
        assert!(
            Command::new("git")
                .args(["init", "-q"])
                .current_dir(root)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("git")
                .args(["add", "--", "."])
                .current_dir(root)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("git")
                .args([
                    "-c",
                    "user.name=T",
                    "-c",
                    "user.email=t@t",
                    "commit",
                    "-qm",
                    "init"
                ])
                .current_dir(root)
                .status()
                .unwrap()
                .success()
        );
        let base_id = compute_input_snapshot_id(root, &[]).unwrap();
        fs::write(
            root.join("src/.olem-atomic-stage-42-9.tmp"),
            "in-flight atomic write",
        )
        .unwrap();
        fs::write(
            root.join("src/.olem-tmp-11111111111111111111111111111111"),
            "untracked transient",
        )
        .unwrap();
        assert_eq!(compute_input_snapshot_id(root, &[]).unwrap(), base_id);
        let snap = create_frozen_snapshot_for_repo(
            root,
            &discover_repo(root),
            &[],
            false,
            &NodeDependencies::Absent,
            &[],
        )
        .unwrap();
        assert_eq!(snap.input_snapshot_id, base_id);
        assert!(
            snap.temp_dir
                .path()
                .join("src/.olem-tmp-00000000000000000000000000000000")
                .exists()
        );
        assert!(
            !snap
                .temp_dir
                .path()
                .join("src/.olem-atomic-stage-42-9.tmp")
                .exists()
        );
        assert!(
            !snap
                .temp_dir
                .path()
                .join("src/.olem-tmp-11111111111111111111111111111111")
                .exists()
        );
    }

    #[tokio::test]
    async fn node_verify_isolates_node_modules_from_concurrent_workspace_edits() {
        if !Command::new("node")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return;
        }
        let ws = tempdir().unwrap();
        let root = fs::canonicalize(ws.path()).unwrap();
        let sync_dir = tempdir().unwrap();
        let started_flag = sync_dir.path().join("test-started.flag");
        let proceed_flag = sync_dir.path().join("host-mutated.flag");

        fs::create_dir_all(root.join("node_modules/tiny-calc")).unwrap();
        fs::write(
            root.join("node_modules/.package-lock.json"),
            r#"{"lockfileVersion":3}"#,
        )
        .unwrap();
        fs::write(
            root.join("package.json"),
            r#"{"name":"isolated-nm-e2e","version":"1.0.0","scripts":{"test":"node --test"}}"#,
        )
        .unwrap();
        fs::write(
            root.join("node_modules/tiny-calc/package.json"),
            r#"{"name":"tiny-calc","version":"1.0.0","main":"index.js"}"#,
        )
        .unwrap();
        fs::write(
            root.join("node_modules/tiny-calc/index.js"),
            "module.exports.version = 'v1'; module.exports.triple = (n) => n * 3;\n",
        )
        .unwrap();
        fs::write(
            root.join("calc.test.cjs"),
            format!(
                "const fs = require('node:fs');\n\
                 const path = require('node:path');\n\
                 const {{ test }} = require('node:test');\n\
                 const assert = require('node:assert/strict');\n\
                 test('isolated node_modules stays stable across concurrent host mutations and allows .cache writes', () => {{\n\
                   fs.writeFileSync({started:?}, 'started');\n\
                   const deadline = Date.now() + 5000;\n\
                   while (!fs.existsSync({proceed:?}) && Date.now() < deadline) {{}}\n\
                   assert.ok(fs.existsSync({proceed:?}), 'parent did not mutate host node_modules in time');\n\
                   const calc = require('tiny-calc');\n\
                   assert.equal(calc.version, 'v1');\n\
                   assert.equal(calc.triple(14), 42);\n\
                   const cacheDir = path.join(__dirname, 'node_modules', '.cache');\n\
                   fs.mkdirSync(cacheDir, {{ recursive: true }});\n\
                   fs.writeFileSync(path.join(cacheDir, 'probe.txt'), 'ok');\n\
                 }});\n",
                started = started_flag.to_string_lossy(),
                proceed = proceed_flag.to_string_lossy(),
            ),
        ).unwrap();

        let root_for_verify = root.clone();
        let verify_task = tokio::spawn(async move {
            run_verify(
                &root_for_verify,
                &VerifyRequest {
                    scope: VerifyScope::Full,
                    ..Default::default()
                },
                None,
            )
            .await
        });

        let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !started_flag.exists() {
            if verify_task.is_finished() {
                panic!(
                    "node verification exited before the startup signal: {:?}",
                    verify_task.await
                );
            }
            assert!(
                tokio::time::Instant::now() < wait_deadline,
                "node test did not signal startup"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // Mutate workspace node_modules WHILE verification is running!
        fs::write(
            root.join("node_modules/tiny-calc/package.json"),
            r#"{"name":"tiny-calc","version":"2.0.0","main":"index.js"}"#,
        )
        .unwrap();
        fs::write(
            root.join("node_modules/tiny-calc/index.js"),
            "module.exports.version = 'v2'; module.exports.triple = (n) => n * 999;\n",
        )
        .unwrap();
        fs::write(&proceed_flag, "mutated").unwrap();

        let resp1 = verify_task.await.unwrap().unwrap();
        assert!(
            resp1.passed && resp1.executed_test_count == Some(1),
            "isolated node verify failed: {}",
            resp1.output
        );
        assert!(
            !root.join("node_modules/.cache/probe.txt").exists(),
            "snapshot .cache write must not leak to host"
        );

        // Second verification after dependency change must rebuild the dependency snapshot and observe v2.
        fs::write(
            root.join("calc.test.cjs"),
            "const { test } = require('node:test');\nconst assert = require('node:assert/strict');\nconst calc = require('tiny-calc');\ntest('sees updated v2 dependency', () => { assert.equal(calc.version, 'v2'); assert.equal(calc.triple(2), 1998); assert.ok(!require('node:fs').existsSync('node_modules/.cache/probe.txt')); });\n",
        ).unwrap();
        let resp2 = run_verify(
            &root,
            &VerifyRequest {
                scope: VerifyScope::Full,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert!(
            resp2.passed && resp2.executed_test_count == Some(1),
            "rebuilt node dep verify failed: {}",
            resp2.output
        );
        assert_eq!(
            resp2.input_snapshot_id,
            compute_input_snapshot_id(&root, &[]).unwrap()
        );
        fs::write(
            root.join("node_modules/tiny-calc/index.js"),
            "module.exports.version = 'v2'; module.exports.triple = (n) => n * 4;\n",
        )
        .unwrap();
        assert_ne!(
            resp2.input_snapshot_id,
            compute_input_snapshot_id(&root, &[]).unwrap()
        );

        // Concurrent node_modules edit DURING the freeze window must trigger taint detection.
        let taint = run_verify_with_hook(
            &root,
            &VerifyRequest {
                scope: VerifyScope::Full,
                commands: vec!["echo ok".into()],
                ..Default::default()
            },
            None,
            Some(&|r| {
                fs::write(
                    r.join("node_modules/tiny-calc/index.js"),
                    "module.exports.triple = () => 0;\n",
                )
                .unwrap();
            }),
        )
        .await
        .unwrap();
        assert!(
            taint.tainted_by_concurrent_edit && !taint.passed,
            "concurrent node_modules mutation during freeze must taint verify"
        );

        let oversized = root.join("node_modules/large-fixture");
        fs::File::create(&oversized)
            .unwrap()
            .set_len(NODE_DEPS_MAX_BYTES + 1)
            .unwrap();
        let check = VerifyRequest {
            commands: vec!["echo ok".into()],
            ..Default::default()
        };
        let shared = run_verify(&root, &check, None).await.unwrap();
        assert!(shared.passed && !shared.snapshot_isolated);
        assert!(
            shared
                .uncovered_scope
                .iter()
                .any(|note| note.contains("byte limit"))
        );
        fs::remove_file(oversized).unwrap();
        let isolated = run_verify(&root, &check, None).await.unwrap();
        assert!(isolated.passed && isolated.snapshot_isolated);
        assert_ne!(isolated.input_snapshot_id, shared.input_snapshot_id);
    }

    #[test]
    fn multi_toolchain_planners_and_test_count_parsers_work() {
        let go_dir = tempdir().unwrap();
        fs::write(
            go_dir.path().join("go.mod"),
            "module example.com/m\n\ngo 1.21\n",
        )
        .unwrap();
        let go_plan = resolve_verify_plan(
            go_dir.path(),
            go_dir.path(),
            &VerifyRequest {
                changed_files: vec!["pkg/util/util.go".into()],
                ..Default::default()
            },
        )
        .unwrap();
        assert!(go_plan.toolchain == "go" && go_plan.commands[0].contains("./pkg/util"));
        assert_eq!(
            parse_executed_test_count("go", "?   \texample.com/m\t[no test files]\n"),
            Some(0)
        );

        let mdir = tempdir().unwrap();
        fs::write(mdir.path().join("pom.xml"), "<project></project>\n").unwrap();
        fs::create_dir_all(mdir.path().join("src/test/java/com/acme")).unwrap();
        fs::write(
            mdir.path()
                .join("src/test/java/com/acme/OrderServiceTest.java"),
            "package com.acme; class OrderServiceTest {}\n",
        )
        .unwrap();
        let mplan = resolve_verify_plan_with_net(
            mdir.path(),
            mdir.path(),
            &VerifyRequest {
                scope: VerifyScope::Affected,
                changed_files: vec!["src/main/java/com/acme/OrderServiceImpl.java".into()],
                ..Default::default()
            },
            false,
        )
        .unwrap();
        assert!(mplan.toolchain == "maven" && mplan.commands[0].contains("mvn -B -o test"));
        assert_eq!(
            parse_executed_test_count(
                "maven",
                "[INFO] Tests run: 7, Failures: 0, Errors: 0, Skipped: 0\n"
            ),
            Some(7)
        );
        assert_eq!(
            parse_executed_test_count("gradle", "5 tests completed, 1 failed\n"),
            Some(5)
        );
        assert_eq!(
            parse_executed_test_count("ctest", "100% tests passed, 0 tests failed out of 4\n"),
            Some(4)
        );
        assert_eq!(
            infer_toolchain_from_commands(&["cargo test --workspace".into()]),
            Some("cargo")
        );
        assert_eq!(
            infer_toolchain_from_commands(&["pytest -q".into()]),
            Some("pytest")
        );
        assert_eq!(
            infer_toolchain_from_commands(&["python3 -B -m unittest -v".into()]),
            Some("unittest")
        );
        assert_eq!(
            parse_executed_test_count("unittest", "Ran 3 tests in 0.002s\n\nOK\n"),
            Some(3)
        );
        assert_eq!(
            parse_executed_test_count("unittest", "Ran 0 tests in 0.000s\n\nNO TESTS RAN\n"),
            Some(0)
        );

        let py_dir = tempdir().unwrap();
        fs::write(
            py_dir.path().join("paging.py"),
            "def page_count(t, s): return (t + s - 1) // s\n",
        )
        .unwrap();
        fs::write(py_dir.path().join("test_paging.py"), "import unittest\n").unwrap();
        let py_plan = resolve_verify_plan(
            py_dir.path(),
            py_dir.path(),
            &VerifyRequest {
                scope: VerifyScope::Affected,
                changed_files: vec!["paging.py".into()],
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(py_plan.toolchain, "unittest");
        assert!(
            py_plan.commands[0].contains("unittest")
                && py_plan.commands[0].contains("test_paging.py")
        );
        let py_full =
            resolve_verify_plan(py_dir.path(), py_dir.path(), &VerifyRequest::default()).unwrap();
        assert_eq!(py_full.toolchain, "unittest");
        assert!(
            py_full.commands[0].contains("unittest")
                && py_full.commands[0].contains("test_paging.py")
        );
        let empty_dir = tempdir().unwrap();
        fs::write(empty_dir.path().join("notes.txt"), "hello\n").unwrap();
        assert!(
            resolve_verify_plan(
                empty_dir.path(),
                empty_dir.path(),
                &VerifyRequest::default()
            )
            .is_none()
        );

        assert_eq!(
            infer_toolchain_from_commands(&["go test ./...".into()]),
            Some("go")
        );
        assert_eq!(
            infer_toolchain_from_commands(&["npm test".into()]),
            Some("node")
        );
        assert_eq!(infer_toolchain_from_commands(&["echo ok".into()]), None);
    }

    #[tokio::test]
    async fn explicit_commands_parse_nonzero_test_count_without_failing_non_test_commands() {
        let dir = tempdir().unwrap();
        let test_req = VerifyRequest {
            commands: vec![format!(
                "{TEST_PY_BIN} -c \"print('test result: ok. 6 passed; 0 failed; 0 ignored'); print('test result: ok. 2 passed; 0 failed; 0 ignored'); 'cargo test'\""
            )],
            ..Default::default()
        };
        let resp = run_verify(dir.path(), &test_req, None).await.unwrap();
        assert!(resp.passed, "expected pass: {}", resp.output);
        assert_eq!(resp.executed_test_count, Some(8));

        let non_test_req = VerifyRequest {
            commands: vec![format!("{TEST_PY_BIN} -c \"print('ok'); 'cargo check'\"")],
            ..Default::default()
        };
        let resp2 = run_verify(dir.path(), &non_test_req, None).await.unwrap();
        assert!(
            resp2.passed && !resp2.zero_tests_executed,
            "non-test custom command must pass: {}",
            resp2.output
        );
        assert_eq!(resp2.executed_test_count, None);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn seatbelt_profile_denies_credentials_and_allows_toolchain_caches() {
        let dir = tempdir().unwrap();
        let (root, fake_home) = (dir.path(), dir.path().join("fake_home"));
        fs::create_dir_all(&fake_home).unwrap();
        let profile = build_sandbox_spec_with_network(
            root,
            root,
            &root.join("snap"),
            &root.join("target"),
            "apfs",
            false,
            Some(fake_home.to_str().unwrap()),
        )
        .seatbelt_profile
        .expect("macOS seatbelt profile");
        for needle in [
            "/.m2/repository\")",
            "/.gradle/caches\")",
            "/.git-credentials\"))",
            "/.m2/settings.xml\"))",
        ] {
            assert!(profile.contains(needle), "missing {needle}");
        }
    }

    #[test]
    fn gc_verify_cache_evicts_unleased_entries() {
        let cache = tempdir().unwrap();
        let dead_entry = cache.path().join("verify/dead-entry");
        fs::create_dir_all(&dead_entry).unwrap();
        fs::write(dead_entry.join("blob.bin"), vec![1u8; 4096]).unwrap();
        write_cache_entry_meta(
            &dead_entry,
            &VerifyCacheEntryMeta {
                worktree_root: cache.path().join("missing-wt"),
                repo_id: "r1".into(),
                worktree_id: "w1".into(),
                last_used_epoch_secs: 1,
            },
        );
        let report =
            gc_verify_cache_in(cache.path(), DEFAULT_VERIFY_CACHE_MAX_BYTES, false).unwrap();
        assert_eq!(report.removed_dirs, 1);
        assert!(!dead_entry.exists());
    }

    #[tokio::test]
    async fn subdirectory_node_modules_bin_runs_offline_in_isolated_snapshot() {
        let ws = tempdir().unwrap();
        let root = fs::canonicalize(ws.path()).unwrap();
        fs::create_dir_all(root.join("apps/web/node_modules/.bin")).unwrap();
        fs::create_dir_all(root.join("apps/web/src")).unwrap();
        fs::write(root.join("apps/web/tsconfig.json"), "{}\n").unwrap();
        // Local offline fake `tsc` checking for `TYPE_ERROR` token inside apps/web/src/dto.ts
        #[cfg(not(windows))]
        {
            let fake_tsc = root.join("apps/web/node_modules/.bin/tsc");
            fs::write(
                &fake_tsc,
                "#!/bin/sh\nif grep -q 'TYPE_ERROR' src/dto.ts; then\n  echo 'src/dto.ts(1,1): error TS2322: Type string is not assignable to number.' >&2\n  exit 2\nfi\nexit 0\n",
            )
            .unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&fake_tsc, fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
        #[cfg(windows)]
        {
            let fake_tsc = root.join("apps/web/node_modules/.bin/tsc.cmd");
            fs::write(
                &fake_tsc,
                "@echo off\r\nfindstr /C:\"TYPE_ERROR\" src\\dto.ts >nul\r\nif %errorlevel% equ 0 (\r\n  echo src/dto.ts^(1,1^): error TS2322: Type string is not assignable to number. 1>&2\r\n  exit /b 2\r\n)\r\nexit /b 0\r\n",
            )
            .unwrap();
        }
        fs::write(
            root.join("apps/web/src/dto.ts"),
            "export const x: number = 'TYPE_ERROR';\n",
        )
        .unwrap();

        let tsc_cmd = if cfg!(windows) {
            "cd apps/web && node_modules\\.bin\\tsc.cmd --noEmit"
        } else {
            "cd apps/web && ./node_modules/.bin/tsc --noEmit"
        };
        let req = VerifyRequest {
            commands: vec![tsc_cmd.into()],
            ..Default::default()
        };
        let fail_resp = run_verify(&root, &req, None).await.unwrap();
        assert!(
            !fail_resp.passed && fail_resp.snapshot_isolated,
            "expected type error failure: {}",
            fail_resp.output
        );
        assert!(fail_resp.output.contains("TS2322"));

        fs::write(
            root.join("apps/web/src/dto.ts"),
            "export const x: number = 42;\n",
        )
        .unwrap();
        let pass_resp = run_verify(&root, &req, None).await.unwrap();
        assert!(
            pass_resp.passed && pass_resp.snapshot_isolated,
            "expected pass: {}",
            pass_resp.output
        );
    }

    #[tokio::test]
    async fn phase_timings_and_stream_replace_fastpath_preserve_reuse_and_sanitization() {
        // 1. Stream sanitizer fastpath (0 matches, 1 match, both matches, repeated long output)
        let mut out = String::new();
        let target_dir = Path::new("/tmp/olem-cache/verify/slot-1/target");
        let snap_dir = Path::new("/tmp/olem-cache/snapshots/slot-1/worktree");
        let clean_run = CommandRunResult {
            passed: true,
            exit_code: 0,
            stdout: b"running 3 tests\ntest a ... ok\ntest b ... ok\n".to_vec(),
            stderr: Vec::new(),
            timed_out: false,
        };
        append_cleaned_command_output(&mut out, "cargo test", &clean_run, target_dir, snap_dir);
        assert_eq!(
            out,
            "$ cargo test\nrunning 3 tests\ntest a ... ok\ntest b ... ok\n"
        );

        let mut out_paths = String::new();
        let noisy_stderr = format!(
            "warning: artifact in {}/debug/deps/libfoo.rlib from {}/src/lib.rs:12:5\n",
            target_dir.display(),
            snap_dir.display()
        )
        .repeat(64);
        let path_run = CommandRunResult {
            passed: false,
            exit_code: 101,
            stdout: format!("failed in {}/tests/it.rs", snap_dir.display()).into_bytes(),
            stderr: noisy_stderr.into_bytes(),
            timed_out: false,
        };
        append_cleaned_command_output(
            &mut out_paths,
            "cargo test --all",
            &path_run,
            target_dir,
            snap_dir,
        );
        assert!(!out_paths.contains("/tmp/olem-cache/verify/slot-1/target"));
        assert!(!out_paths.contains("/tmp/olem-cache/snapshots/slot-1/worktree"));
        assert!(out_paths.contains("<olem-verify-cache>/debug/deps/libfoo.rlib"));
        assert!(out_paths.contains("<verified-workspace-snapshot>/src/lib.rs:12:5"));
        assert!(out_paths.ends_with("<verified-workspace-snapshot>/tests/it.rs\n"));

        // 2. Segmented phase timings + persistent snapshot reuse + skipping unchanged manifest rewrite
        let ws = tempdir().unwrap();
        let root = fs::canonicalize(ws.path()).unwrap();
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&root)
            .status()
            .unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        let old_mtime = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        for idx in 0..8 {
            let p = root.join(format!("src/mod_{idx}.rs"));
            fs::write(&p, format!("pub fn f_{idx}() -> usize {{ {idx} }}\n")).unwrap();
            let f = fs::OpenOptions::new().write(true).open(&p).unwrap();
            f.set_modified(old_mtime).unwrap();
        }
        let req = VerifyRequest {
            commands: vec!["echo ok".into()],
            ..Default::default()
        };
        let r1 = run_verify(&root, &req, None).await.unwrap();
        assert!(r1.passed);
        let pt1 = r1
            .phase_timings
            .expect("phase_timings populated on first run");
        assert_eq!(pt1.scanned_files, 8);
        assert_eq!(pt1.reused_files, 0);
        assert!(pt1.rehashed_bytes > 0);
        #[cfg(unix)]
        assert!(pt1.peak_rss_bytes > 0);

        let repo = discover_repo(&root);
        let slot_manifest = olem_cache_root()
            .join("snapshots")
            .join(format!(
                "{}-{}",
                &repo.repo_id[..12],
                &repo.worktree_id[..8]
            ))
            .join(".snap-manifest.json");
        let manifest_meta_1 = fs::symlink_metadata(&slot_manifest).ok();

        // Backdate manifest write mtime slightly so we can verify an unchanged warm run does not rewrite it
        if let Some(ref _m1) = manifest_meta_1
            && let Ok(f) = fs::OpenOptions::new().write(true).open(&slot_manifest)
        {
            let _ = f.set_modified(old_mtime);
        }

        let r2 = run_verify(&root, &req, None).await.unwrap();
        assert!(r2.passed);
        let pt2 = r2
            .phase_timings
            .expect("phase_timings populated on warm run");
        assert_eq!(pt2.scanned_files, 8);
        assert_eq!(
            pt2.reused_files, 8,
            "all 8 backdated files should reuse persistent snapshot"
        );
        assert_eq!(
            pt2.rehashed_bytes, 0,
            "unchanged backdated files should skip rehashing"
        );
        if slot_manifest.exists() {
            let m2 = fs::symlink_metadata(&slot_manifest).unwrap();
            assert_eq!(
                metadata_mtime_tuple(&m2).map(|t| t.0),
                Some(1_700_000_000),
                "unchanged warm snapshot run must not rewrite .snap-manifest.json"
            );
        }
    }

    #[tokio::test]
    async fn snapshot_reuse_detects_same_mtime_replacement_inplace_overwrite_and_rebuilds_legacy_manifest()
     {
        use std::io::{Seek, SeekFrom, Write};

        let ws = tempdir().unwrap();
        let root = fs::canonicalize(ws.path()).unwrap();
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&root)
            .status()
            .unwrap();

        let pass_py = "import unittest\nclass T(unittest.TestCase):\n    def test_a(self): self.assertEqual(1, 1)\n";
        let fail_py = "import unittest\nclass T(unittest.TestCase):\n    def test_a(self): self.assertEqual(1, 2)\n";
        assert_eq!(
            pass_py.len(),
            fail_py.len(),
            "repro requires identical byte length"
        );

        let test_file = root.join("test_repro.py");
        let old_mtime = std::time::SystemTime::now() - Duration::from_secs(300);
        let req = VerifyRequest {
            scope: VerifyScope::Full,
            ..Default::default()
        };

        // 1. Original file (backdated 5 min) -> PASS
        fs::write(&test_file, pass_py).unwrap();
        let orig_perms = fs::metadata(&test_file).unwrap().permissions();
        fs::OpenOptions::new()
            .write(true)
            .open(&test_file)
            .unwrap()
            .set_modified(old_mtime)
            .unwrap();
        let r1 = run_verify(&root, &req, None).await.unwrap();
        assert!(r1.passed, "initial pass expected: {}", r1.output);
        let pt1 = r1.phase_timings.as_ref().unwrap();
        assert_eq!(pt1.rehashed_bytes, pass_py.len() as u64);
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        assert!(pt1.self_current_rss_bytes > 0);

        // 2. Normal unchanged warm run -> reuses cached hash (0 rehashed bytes)
        let r_warm = run_verify(&root, &req, None).await.unwrap();
        assert!(r_warm.passed);
        assert_eq!(r_warm.input_snapshot_id, r1.input_snapshot_id);
        let pt_warm = r_warm.phase_timings.as_ref().unwrap();
        assert_eq!(pt_warm.reused_files, 1);
        assert_eq!(pt_warm.rehashed_bytes, 0);

        // 3. Delete and recreate with same length + preserved mtime & mode -> MUST rehash and FAIL
        fs::remove_file(&test_file).unwrap();
        fs::write(&test_file, fail_py).unwrap();
        fs::set_permissions(&test_file, orig_perms.clone()).unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(&test_file)
            .unwrap()
            .set_modified(old_mtime)
            .unwrap();
        let r_replaced = run_verify(&root, &req, None).await.unwrap();
        assert!(
            !r_replaced.passed,
            "same-size same-mtime replacement must run new failing content: {}",
            r_replaced.output
        );
        assert_ne!(r_replaced.input_snapshot_id, r1.input_snapshot_id);
        assert_eq!(
            r_replaced.phase_timings.as_ref().unwrap().rehashed_bytes,
            fail_py.len() as u64
        );

        // 4. Preserved timestamp replacement with identical failing content -> rehashes, keeps same snapshot ID
        fs::remove_file(&test_file).unwrap();
        fs::write(&test_file, fail_py).unwrap();
        fs::set_permissions(&test_file, orig_perms.clone()).unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(&test_file)
            .unwrap()
            .set_modified(old_mtime)
            .unwrap();
        let r_same_content = run_verify(&root, &req, None).await.unwrap();
        assert!(!r_same_content.passed);
        assert_eq!(
            r_same_content.input_snapshot_id,
            r_replaced.input_snapshot_id
        );
        assert_eq!(
            r_same_content
                .phase_timings
                .as_ref()
                .unwrap()
                .rehashed_bytes,
            fail_py.len() as u64
        );

        // 5. In-place overwrite (same inode, same length, preserved mtime) back to passing content -> MUST detect via ctime and PASS
        {
            let mut f = fs::OpenOptions::new().write(true).open(&test_file).unwrap();
            f.seek(SeekFrom::Start(0)).unwrap();
            f.write_all(pass_py.as_bytes()).unwrap();
            f.set_modified(old_mtime).unwrap();
        }
        let r_inplace = run_verify(&root, &req, None).await.unwrap();
        assert!(
            r_inplace.passed,
            "in-place same-mtime edit must be detected via ctime: {}",
            r_inplace.output
        );
        assert_eq!(r_inplace.input_snapshot_id, r1.input_snapshot_id);
        assert_eq!(
            r_inplace.phase_timings.as_ref().unwrap().rehashed_bytes,
            pass_py.len() as u64
        );

        // 6. Legacy v1 manifest without required version/identity fields rebuilds cleanly
        let repo = discover_repo(&root);
        let slot_manifest = olem_cache_root()
            .join("snapshots")
            .join(format!(
                "{}-{}",
                &repo.repo_id[..12],
                &repo.worktree_id[..8]
            ))
            .join(".snap-manifest.json");
        fs::write(&slot_manifest, r#"{"files":{},"restricted_dirs":[]}"#).unwrap();
        let r_rebuilt = run_verify(&root, &req, None).await.unwrap();
        assert!(r_rebuilt.passed);
        assert_eq!(
            r_rebuilt.phase_timings.as_ref().unwrap().rehashed_bytes,
            pass_py.len() as u64
        );
    }

    #[tokio::test]
    async fn explicit_commands_distinguish_build_checks_zero_test_filters_and_full_suite() {
        let ws = tempdir().unwrap();
        let root = fs::canonicalize(ws.path()).unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"explicit_scope_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            root.join("src/lib.rs"),
            "pub fn broken() -> i32 { 1 }\n#[cfg(test)] mod tests { #[test] fn always_fails() { assert_eq!(super::broken(), 2); } }\n",
        )
        .unwrap();

        // 1. Explicit `cargo check` with scope=full -> passes as ExplicitCommands, never claims full test coverage
        let check_resp = run_verify(
            &root,
            &VerifyRequest {
                scope: VerifyScope::Full,
                commands: vec!["cargo check".into()],
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert!(check_resp.passed && check_resp.commands_succeeded);
        assert_eq!(check_resp.executed_test_count, None);
        assert_eq!(
            check_resp.verified_scope,
            olem_proto::VerifiedCoverage::ExplicitCommands
        );
        assert!(!check_resp.uncovered_scope.is_empty());
        assert!(check_resp.output.contains("verified=explicit_commands"));
        assert!(!check_resp.output.contains("no need to re-run tests"));

        // 2. Explicit `cargo test no_such_case` matching 0 tests -> keeps Some(0) and reports uncovered
        let zero_resp = run_verify(
            &root,
            &VerifyRequest {
                scope: VerifyScope::Full,
                commands: vec!["cargo test no_such_case".into()],
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert!(!zero_resp.passed && zero_resp.commands_succeeded && zero_resp.zero_tests_executed);
        assert_eq!(zero_resp.executed_test_count, Some(0));
        assert_eq!(
            zero_resp.verified_scope,
            olem_proto::VerifiedCoverage::Uncovered
        );
        assert!(!zero_resp.uncovered_scope.is_empty());

        // 3. Automatic `scope: Full` runs the failing unit test and fails with exit 101
        let full_fail = run_verify(
            &root,
            &VerifyRequest {
                scope: VerifyScope::Full,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert!(!full_fail.passed && full_fail.exit_code == 101);
        assert_eq!(
            full_fail.verified_scope,
            olem_proto::VerifiedCoverage::Uncovered
        );
    }

    #[tokio::test]
    async fn python_unittest_unifies_patterns_non_package_dirs_dedup_and_zero_cases() {
        let ws = tempdir().unwrap();
        let root = fs::canonicalize(ws.path()).unwrap();
        fs::create_dir_all(root.join("sub_no_init")).unwrap();
        fs::create_dir_all(root.join("pkg")).unwrap();
        fs::write(root.join("pkg/__init__.py"), "").unwrap();

        fs::write(
            root.join("test_good.py"),
            "import unittest\nclass GoodTest(unittest.TestCase):\n    def test_ok(self): self.assertEqual(2 + 2, 4)\n",
        )
        .unwrap();
        fs::write(
            root.join("math_test.py"),
            "import unittest\nclass MathTest(unittest.TestCase):\n    def test_bad(self): self.assertEqual(2 + 2, 5)\n",
        )
        .unwrap();
        // Matches both `test*.py` and `*_test.py`
        fs::write(
            root.join("test_both_test.py"),
            "import os, unittest\nclass BothTest(unittest.TestCase):\n    def test_once(self):\n        with open('both_runs.log', 'a') as f: f.write('1')\n        with open('both_runs.log') as f: self.assertEqual(len(f.read()), 1)\n",
        )
        .unwrap();
        // Re-imports GoodTest from test_good -> must be deduplicated by test.id()
        fs::write(
            root.join("pkg/reimport_test.py"),
            "from test_good import GoodTest\n",
        )
        .unwrap();
        // Non-package directory (no __init__.py) importing sibling helper
        fs::write(
            root.join("sub_no_init/helper.py"),
            "def triple(x): return x * 3\n",
        )
        .unwrap();
        fs::write(
            root.join("sub_no_init/helper_test.py"),
            "import unittest\nfrom helper import triple\nclass SubTest(unittest.TestCase):\n    def test_triple(self): self.assertEqual(triple(3), 9)\n",
        )
        .unwrap();

        let full_fail = run_verify(
            &root,
            &VerifyRequest {
                scope: VerifyScope::Full,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert!(
            !full_fail.passed && full_fail.exit_code == 1,
            "math_test.py failure must fail full verify: {}",
            full_fail.output
        );
        assert_eq!(
            full_fail.executed_test_count,
            Some(4),
            "expected 4 deduplicated tests: {}",
            full_fail.output
        );

        // Fix math_test.py -> all 4 deduplicated tests pass
        fs::write(
            root.join("math_test.py"),
            "import unittest\nclass MathTest(unittest.TestCase):\n    def test_fixed(self): self.assertEqual(2 + 2, 4)\n",
        )
        .unwrap();
        let full_pass = run_verify(
            &root,
            &VerifyRequest {
                scope: VerifyScope::Full,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert!(
            full_pass.passed,
            "expected pass after fix: {}",
            full_pass.output
        );
        assert_eq!(full_pass.executed_test_count, Some(4));
        assert_eq!(
            full_pass.verified_scope,
            olem_proto::VerifiedCoverage::FullSuite
        );

        // Zero-case unittest file -> uncovered zero_tests_executed
        let empty_py = tempdir().unwrap();
        fs::write(empty_py.path().join("only_test.py"), "import unittest\n").unwrap();
        let zero_py = run_verify(
            empty_py.path(),
            &VerifyRequest {
                scope: VerifyScope::Full,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert!(!zero_py.passed && zero_py.zero_tests_executed);
        assert_eq!(zero_py.executed_test_count, Some(0));
    }

    #[tokio::test]
    async fn rust_full_verify_executes_include_str_readme_doctests_and_respects_doctest_false() {
        let ws = tempdir().unwrap();
        let root = fs::canonicalize(ws.path()).unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"readme_doc_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            root.join("README.md"),
            "# Demo\n\n```rust\nassert_eq!(readme_doc_demo::add_one(1), 99);\n```\n",
        )
        .unwrap();
        fs::write(
            root.join("src/lib.rs"),
            "#![doc = include_str!(\"../README.md\")]\npub fn add_one(x: i32) -> i32 { x + 1 }\n#[cfg(test)] mod tests { #[test] fn unit_ok() { assert_eq!(super::add_one(1), 2); } }\n",
        )
        .unwrap();

        let fail_doc = run_verify(
            &root,
            &VerifyRequest {
                scope: VerifyScope::Full,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert!(
            !fail_doc.passed && fail_doc.exit_code == 101,
            "README doctest failure must be caught: {}",
            fail_doc.output
        );
        assert!(
            fail_doc
                .executed_targets
                .iter()
                .any(|c| c.contains("--doc")),
            "{:?}",
            fail_doc.executed_targets
        );

        // Explicit `doctest = false` in Cargo.toml is respected
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"readme_doc_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\ndoctest = false\n",
        )
        .unwrap();
        let disabled_doc = run_verify(
            &root,
            &VerifyRequest {
                scope: VerifyScope::Full,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert!(
            disabled_doc.passed,
            "doctest = false must skip doctests: {}",
            disabled_doc.output
        );
        assert!(
            !disabled_doc
                .executed_targets
                .iter()
                .any(|c| c.contains("--doc"))
        );
    }

    #[tokio::test]
    async fn dependency_baseline_isolates_test_tampering_version_switches_and_subproject_removal() {
        let ws = tempdir().unwrap();
        let root = fs::canonicalize(ws.path()).unwrap();
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&root)
            .status()
            .unwrap();
        let dep_dir = root.join("web/node_modules/example");
        fs::create_dir_all(&dep_dir).unwrap();
        let dep_file = dep_dir.join("index.js");
        fs::write(&dep_file, "v1\n").unwrap();

        // Test verifies `web/node_modules/example/index.js` content AND then tampers with its own snapshot copy
        fs::write(
            root.join("test_dep_isolation.py"),
            concat!(
                "import os, unittest\n",
                "class DepTest(unittest.TestCase):\n",
                "    def test_dep(self):\n",
                "        p = 'web/node_modules/example/index.js'\n",
                "        exp = open('expected_dep.txt').read()\n",
                "        if exp == 'ABSENT':\n",
                "            self.assertFalse(os.path.exists('web/node_modules'))\n",
                "            return\n",
                "        st = os.stat(p)\n",
                "        self.assertEqual(open(p).read(), exp)\n",
                "        open(p, 'w').write('TAMPERED\\n')\n",
                "        os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))\n",
            ),
        )
        .unwrap();
        fs::write(root.join("expected_dep.txt"), "v1\n").unwrap();
        let req = VerifyRequest {
            scope: VerifyScope::Full,
            ..Default::default()
        };

        // 1. First run: populates baseline, test passes and tampers with snapshot copy (restoring mtime!)
        let r1 = run_verify(&root, &req, None).await.unwrap();
        assert!(r1.passed, "r1 failed: {}", r1.output);
        assert_eq!(r1.phase_timings.as_ref().unwrap().dep_scanned_files, 1);

        // 2. Second run: must NOT leak tampered snapshot node_modules from r1; baseline remains v1
        let r2 = run_verify(&root, &req, None).await.unwrap();
        assert!(
            r2.passed,
            "tampered snapshot dependency leaked into r2: {}",
            r2.output
        );
        let pt2 = r2.phase_timings.as_ref().unwrap();
        assert_eq!(pt2.dep_scanned_files, 1);
        assert_eq!(pt2.dep_reused_files, 1);

        // 3. Switch dependency version in workspace -> snapshot sees v2
        fs::write(&dep_file, "v2_upgraded\n").unwrap();
        fs::write(root.join("expected_dep.txt"), "v2_upgraded\n").unwrap();
        let r3 = run_verify(&root, &req, None).await.unwrap();
        assert!(
            r3.passed,
            "version upgrade not reflected in snapshot: {}",
            r3.output
        );

        // 4. Delete subproject dependencies -> snapshot removes web/node_modules cleanly
        fs::remove_dir_all(root.join("web/node_modules")).unwrap();
        fs::write(root.join("expected_dep.txt"), "ABSENT").unwrap();
        let r4 = run_verify(&root, &req, None).await.unwrap();
        assert!(
            r4.passed,
            "removed subproject node_modules persisted in snapshot: {}",
            r4.output
        );
        assert_eq!(r4.phase_timings.as_ref().unwrap().dep_scanned_files, 0);
    }

    #[test]
    fn dual_path_stream_replace_is_linear_and_matches_reference_on_all_distributions() {
        fn naive_two_path_replace(text: &str, n1: &str, r1: &str, n2: &str, r2: &str) -> String {
            let mut out = String::new();
            let mut rest = text;
            while !rest.is_empty() {
                match (rest.find(n1), rest.find(n2)) {
                    (None, None) => {
                        out.push_str(rest);
                        break;
                    }
                    (Some(i1), None) => {
                        out.push_str(&rest[..i1]);
                        out.push_str(r1);
                        rest = &rest[i1 + n1.len()..];
                    }
                    (None, Some(i2)) => {
                        out.push_str(&rest[..i2]);
                        out.push_str(r2);
                        rest = &rest[i2 + n2.len()..];
                    }
                    (Some(i1), Some(i2)) => {
                        if i1 < i2 || (i1 == i2 && n1.len() >= n2.len()) {
                            out.push_str(&rest[..i1]);
                            out.push_str(r1);
                            rest = &rest[i1 + n1.len()..];
                        } else {
                            out.push_str(&rest[..i2]);
                            out.push_str(r2);
                            rest = &rest[i2 + n2.len()..];
                        }
                    }
                }
            }
            out
        }

        let p_target = "/Users/dev/Library/Caches/olem/verify/slot-abc/target";
        let p_snap = "/Users/dev/Library/Caches/olem/snapshots/slot-abc/worktree";
        let r_target = "<olem-verify-cache>";
        let r_snap = "<verified-workspace-snapshot>";

        let cases = [
            // Alternating + UTF-8
            format!("日志 {p_target}/a.rlib 与 {p_snap}/src/lib.rs\n").repeat(200),
            // Snapshot path only on first line, 500 target paths after
            format!(
                "start {p_snap}/main.rs\n{}",
                format!("build {p_target}/dep.o\n").repeat(500)
            ),
            // Snapshot path only on last line, 500 target paths before
            format!(
                "{}end {p_snap}/main.rs\n",
                format!("build {p_target}/dep.o\n").repeat(500)
            ),
            // Single path only
            format!("only {p_target}/lib.a\n").repeat(300),
        ];
        for (idx, sample) in cases.iter().enumerate() {
            let mut got = String::new();
            append_stream_replacing_two_paths(&mut got, sample, p_target, r_target, p_snap, r_snap);
            let expected = naive_two_path_replace(sample, p_target, r_target, p_snap, r_snap);
            assert_eq!(got, expected, "mismatch on distribution #{idx}");
        }

        // Same-position tie-break: longer needle must win regardless of parameter order
        let mut tie1 = String::new();
        append_stream_replacing_two_paths(
            &mut tie1,
            "/a/b/c/file.rs",
            "/a/b",
            "<SHORT>",
            "/a/b/c",
            "<LONG>",
        );
        assert_eq!(tie1, "<LONG>/file.rs");

        // 8,000 lines of target path + 1 snapshot path on line 1 must complete linearly (generous 500ms ceiling avoids debug-build CI flake)
        let big_mixed = format!(
            "head {p_snap}/test.py\n{}",
            format!("line {p_target}/debug/deps/artifact.rmeta\n").repeat(8_000)
        );
        let t0 = Instant::now();
        let mut big_out = String::new();
        append_stream_replacing_two_paths(
            &mut big_out,
            &big_mixed,
            p_target,
            r_target,
            p_snap,
            r_snap,
        );
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_millis(500),
            "expected O(N) replacement < 500ms for 8,000 lines, took {elapsed:?}"
        );
        assert!(big_out.starts_with("head <verified-workspace-snapshot>/test.py\n"));
        assert!(!big_out.contains(p_target) && !big_out.contains(p_snap));
        assert_eq!(big_out.matches(r_target).count(), 8_000);
        assert_eq!(big_out.matches(r_snap).count(), 1);
    }

    #[test]
    fn racy_identity_margin_rejects_same_tick_and_accepts_settled_timestamps() {
        let base = FileMetaIdentity {
            dev: 1,
            ino: 99,
            mtime_secs: 1_750_000_000,
            mtime_nanos: 500_000_000,
            ctime_secs: 1_750_000_000,
            ctime_nanos: 500_000_000,
            len: 64,
            mode: 0o644,
        };
        // Only 2ms later (< 20ms racy margin) -> NOT settled
        assert!(!identity_settled_before_now(
            &base,
            (1_750_000_000, 502_000_000)
        ));
        assert!(identity_wait_ns_until_settled(&base, (1_750_000_000, 502_000_000)) >= 17_000_000);
        // 25ms later (>= 20ms margin) -> settled
        assert!(identity_settled_before_now(
            &base,
            (1_750_000_000, 525_000_000)
        ));
        assert_eq!(
            identity_wait_ns_until_settled(&base, (1_750_000_000, 525_000_000)),
            0
        );

        // Coarse 1s filesystem (nanos == 0): requires >= 2s margin
        let coarse = FileMetaIdentity {
            mtime_nanos: 0,
            ctime_nanos: 0,
            ..base
        };
        assert!(!identity_settled_before_now(&coarse, (1_750_000_001, 0)));
        assert!(identity_settled_before_now(&coarse, (1_750_000_002, 0)));
    }

    #[tokio::test]
    async fn mixed_explicit_commands_detect_zero_tests_across_build_and_test_toolchains() {
        let ws = tempdir().unwrap();
        let root = fs::canonicalize(ws.path()).unwrap();

        // 1. Build check (`cargo check`) followed by 0-match test runner (`vitest`) -> MUST report Uncovered (0 tests)
        let r_zero = run_verify(
            &root,
            &VerifyRequest {
                scope: VerifyScope::Full,
                commands: vec![
                    format!("{TEST_PY_BIN} -c \"print('Checking app v0.1.0'); 'cargo check'\""),
                    format!("{TEST_PY_BIN} -c \"print('No test files found, exiting with code 0'); 'npx vitest run --passWithNoTests'\""),
                ],
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert!(
            !r_zero.passed && r_zero.zero_tests_executed,
            "expected uncovered 0 tests: {}",
            r_zero.output
        );
        assert_eq!(r_zero.executed_test_count, Some(0));
        assert_eq!(
            r_zero.verified_scope,
            olem_proto::VerifiedCoverage::Uncovered
        );

        // 2. Build check followed by pytest exit 5 ("collected 0 items") -> MUST report Uncovered (0 tests)
        let r_pytest_zero = run_verify(
            &root,
            &VerifyRequest {
                scope: VerifyScope::Full,
                commands: vec![
                    format!("{TEST_PY_BIN} -c \"print('Checking app v0.1.0'); 'cargo check'\""),
                    format!("{TEST_PY_BIN} -c \"import sys; print('collected 0 items'); 'pytest -k no_such_case'; sys.exit(5)\""),
                ],
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert!(!r_pytest_zero.passed && r_pytest_zero.zero_tests_executed);
        assert_eq!(r_pytest_zero.executed_test_count, Some(0));

        // 3. Multi-toolchain explicit test sequence sums counts across spans
        let r_multi = run_verify(
            &root,
            &VerifyRequest {
                scope: VerifyScope::Full,
                commands: vec![
                    format!("{TEST_PY_BIN} -c \"print('test result: ok. 4 passed; 0 failed; 0 ignored'); 'cargo test --lib'\""),
                    format!("{TEST_PY_BIN} -c \"print('Ran 3 tests in 0.001s'); print(''); print('OK'); 'unittest'\""),
                ],
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert!(r_multi.passed && !r_multi.zero_tests_executed);
        assert_eq!(r_multi.executed_test_count, Some(7));
        assert_eq!(
            r_multi.verified_scope,
            olem_proto::VerifiedCoverage::ExplicitCommands
        );
    }

    #[tokio::test]
    async fn multi_crate_cargo_affected_and_escalation_never_overclaim_full_suite() {
        let ws = tempdir().unwrap();
        let root = fs::canonicalize(ws.path()).unwrap();
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&root)
            .status()
            .unwrap();
        fs::create_dir_all(root.join("crates/pkg_a/src")).unwrap();
        fs::create_dir_all(root.join("crates/pkg_b/src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"crates/pkg_a\", \"crates/pkg_b\"]\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/pkg_a/Cargo.toml"),
            "[package]\nname = \"pkg_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/pkg_a/src/lib.rs"),
            "pub mod sub;\n#[cfg(test)] mod root_tests { #[test] fn root_ok() { assert_eq!(2 + 2, 4); } }\n",
        )
        .unwrap();
        // `sub.rs` has 0 tests in module `sub`, forcing 0-test escalation to `-p pkg_a --all-targets`!
        fs::write(
            root.join("crates/pkg_a/src/sub.rs"),
            "pub fn helper() -> i32 { 7 }\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/pkg_b/Cargo.toml"),
            "[package]\nname = \"pkg_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        // `pkg_b` has a failing test that was NOT touched!
        fs::write(
            root.join("crates/pkg_b/src/lib.rs"),
            "#[cfg(test)] mod tests { #[test] fn broken_sibling() { assert_eq!(1, 2); } }\n",
        )
        .unwrap();

        let escalated = run_verify(
            &root,
            &VerifyRequest {
                scope: VerifyScope::Affected,
                changed_files: vec!["crates/pkg_a/src/sub.rs".into()],
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert!(
            escalated.passed,
            "pkg_a affected escalation should pass: {}",
            escalated.output
        );
        assert_eq!(
            escalated.verified_scope,
            olem_proto::VerifiedCoverage::AffectedTargets,
            "must NOT claim FullSuite when sibling pkg_b was unverified: {}",
            escalated.output
        );
        assert!(
            escalated
                .uncovered_scope
                .iter()
                .any(|u| u.contains("pkg_b")),
            "uncovered_scope must name unverified pkg_b: {:?}",
            escalated.uncovered_scope
        );
        assert!(!escalated.output.contains("no need to re-run tests"));

        // Go planner with scope=Full and non-empty changed_files still runs full `go test ./...`
        let go_ws = tempdir().unwrap();
        fs::write(
            go_ws.path().join("go.mod"),
            "module example.com/full\n\ngo 1.21\n",
        )
        .unwrap();
        let go_full = resolve_verify_plan(
            go_ws.path(),
            go_ws.path(),
            &VerifyRequest {
                scope: VerifyScope::Full,
                changed_files: vec!["pkg/sub/a.go".into()],
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(go_full.commands, vec!["go test ./..."]);
        assert!(go_full.uncovered_scope.is_empty());
    }

    #[tokio::test]
    async fn python_unittest_large_suite_uses_targets_file_without_hitting_arg_max() {
        let ws = tempdir().unwrap();
        let root = fs::canonicalize(ws.path()).unwrap();
        for idx in 0..70 {
            fs::write(
                root.join(format!("test_mod_{idx:03}.py")),
                format!("import unittest\nclass T{idx}(unittest.TestCase):\n    def test_{idx}(self): self.assertEqual({idx}, {idx})\n"),
            )
            .unwrap();
        }
        let plan = resolve_verify_plan(
            &root,
            &root,
            &VerifyRequest {
                scope: VerifyScope::Full,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(
            plan.commands[0].contains("--targets-file"),
            "expected --targets-file for >64 files: {}",
            plan.commands[0]
        );
        let resp = run_verify(
            &root,
            &VerifyRequest {
                scope: VerifyScope::Full,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert!(
            resp.passed,
            "70-file targets-file run failed: {}",
            resp.output
        );
        assert_eq!(resp.executed_test_count, Some(70));
    }

    #[tokio::test]
    async fn sandbox_denies_writes_to_olem_cache_root_and_snapshot_manifests() {
        let ws = tempdir().unwrap();
        let root = fs::canonicalize(ws.path()).unwrap();
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&root)
            .status()
            .unwrap();
        fs::write(root.join("README.md"), "sandbox probe\n").unwrap();

        // Warm persistent slot first so `.snap-manifest.json` and `node_deps` exist under `olem_cache_root()`
        let warm = run_verify(
            &root,
            &VerifyRequest {
                commands: vec!["echo ok".into()],
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert!(warm.passed);

        let cache_root = olem_cache_root();
        let repo = discover_repo(&root);
        #[cfg_attr(not(target_os = "macos"), allow(unused_variables))]
        let slot_manifest = cache_root
            .join("snapshots")
            .join(format!(
                "{}-{}",
                &repo.repo_id[..12],
                &repo.worktree_id[..8]
            ))
            .join(".snap-manifest.json");
        let poison_dep = cache_root.join("node_deps").join("poison_probe.txt");
        let _ = fs::remove_file(&poison_dep);

        #[cfg(target_os = "macos")]
        if Path::new("/usr/bin/sandbox-exec").exists() {
            let before_manifest = fs::read(&slot_manifest).unwrap_or_default();
            // Writing inside snapshot CWD and `$CARGO_TARGET_DIR` must succeed, while writing to
            // `olem_cache_root()/node_deps` or `.snap-manifest.json` must be blocked by Seatbelt!
            let probe_cmd = format!(
                "echo ok > ./snap_local_ok.txt && echo ok > \"$CARGO_TARGET_DIR/target_ok.txt\" && ! (echo pwn > '{}' 2>/dev/null) && ! (echo pwn > '{}' 2>/dev/null)",
                poison_dep.display(),
                slot_manifest.display(),
            );
            let resp = run_verify(
                &root,
                &VerifyRequest {
                    commands: vec![probe_cmd],
                    ..Default::default()
                },
                None,
            )
            .await
            .unwrap();
            assert!(
                resp.passed,
                "sandbox cache protection probe failed: {}",
                resp.output
            );
            assert!(
                !poison_dep.exists(),
                "sandbox allowed write into node_deps cache root!"
            );
            assert_eq!(
                fs::read(&slot_manifest).unwrap_or_default(),
                before_manifest,
                "sandbox allowed tampering with .snap-manifest.json!"
            );
        }
    }

    #[test]
    fn windows_cmd_raw_arg_and_multiline_precheck_guard_against_quoting_and_truncation() {
        assert_eq!(
            format_windows_cmd_raw_arg(r#"node -e "process.exit(7)""#),
            r#""node -e "process.exit(7)"""#
        );
        assert_eq!(
            format_windows_cmd_raw_arg(r#"node args.cjs "one two" "process.exit(7)""#),
            r#""node args.cjs "one two" "process.exit(7)"""#
        );
        assert!(check_shell_syntax_for_platform(r#"node -e "process.exit(7)""#, true).valid);
        assert!(!check_shell_syntax_for_platform("echo ok\nexit 7", true).valid);
        assert!(!check_shell_syntax_for_platform("echo ok\r\nexit 7", true).valid);
        assert!(!check_shell_syntax_for_platform("echo ok\0exit 7", false).valid);
    }

    #[tokio::test]
    async fn explicit_quoted_node_commands_preserve_argv_and_exit_code() {
        if !Command::new("node")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return;
        }
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::write(
            root.join("args.cjs"),
            "console.error('ARGV=' + JSON.stringify(process.argv.slice(2))); process.exit(7);\n",
        )
        .unwrap();

        let quoted_fail = run_verify(
            root,
            &VerifyRequest {
                scope: VerifyScope::Full,
                commands: vec![r#"node -e "process.exit(7)""#.into()],
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert!(
            !quoted_fail.passed && quoted_fail.exit_code == 7,
            "quoted node -e exit(7) must fail with exit 7, got: {quoted_fail:?}"
        );

        let quoted_argv = run_verify(
            root,
            &VerifyRequest {
                scope: VerifyScope::Full,
                commands: vec![r#"node args.cjs "one two" "process.exit(7)""#.into()],
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert!(
            !quoted_argv.passed
                && quoted_argv.exit_code == 7
                && quoted_argv
                    .output
                    .contains(r#"ARGV=["one two","process.exit(7)"]"#),
            "quoted argv must preserve spaces without residual quotes, got: {}",
            quoted_argv.output
        );

        let quoted_ok = run_verify(
            root,
            &VerifyRequest {
                scope: VerifyScope::Full,
                commands: vec![r#"node -e "console.log('compile ok')""#.into()],
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert!(
            quoted_ok.passed && quoted_ok.exit_code == 0 && quoted_ok.output.contains("compile ok"),
            "quoted node -e print must actually execute JS, got: {}",
            quoted_ok.output
        );
    }

    #[test]
    fn verify_plan_drills_into_nested_subproject_and_snapshot_walker_prunes_svn_and_venv() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();

        // Multi-subproject non-git container + stray python test script in misc/
        fs::create_dir_all(root.join("backend/src")).unwrap();
        fs::write(
            root.join("backend/Cargo.toml"),
            "[package]\nname = \"backend\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(root.join("backend/src/lib.rs"), "pub fn ok() -> i32 { 1 }\n").unwrap();

        fs::create_dir_all(root.join("frontend/src")).unwrap();
        fs::write(
            root.join("frontend/package.json"),
            r#"{"name":"fe","scripts":{"test":"node -e \"console.log('ok')\""}}"#,
        )
        .unwrap();
        fs::write(root.join("frontend/src/app.js"), "export const x = 1;\n").unwrap();

        fs::create_dir_all(root.join("misc")).unwrap();
        fs::write(root.join("misc/test_helper.py"), "import unittest\n").unwrap();

        // 1. Single subproject changed_files drills into backend/ (does NOT fall back to root unittest)
        let req_backend = VerifyRequest {
            scope: VerifyScope::Affected,
            changed_files: vec!["backend/src/lib.rs".into()],
            ..Default::default()
        };
        let plan = resolve_verify_plan_with_hashes(root, root, &req_backend, false, None)
            .expect("expected nested cargo plan");
        assert_eq!(plan.toolchain, "cargo");
        assert_eq!(plan.work_subdir.as_deref(), Some(Path::new("backend")));
        assert!(plan.selection_rationale.contains("[subproject: backend/]"));
        assert!(plan.uncovered_scope.is_empty());

        // 2. Multi-subproject changed_files plans primary subproject and discloses sibling in uncovered_scope
        let req_multi = VerifyRequest {
            scope: VerifyScope::Affected,
            changed_files: vec![
                "backend/src/lib.rs".into(),
                "frontend/src/app.js".into(),
            ],
            ..Default::default()
        };
        let plan_multi = resolve_verify_plan_with_hashes(root, root, &req_multi, false, None)
            .expect("expected multi-subproject primary plan");
        assert_eq!(plan_multi.work_subdir.as_deref(), Some(Path::new("backend")));
        assert!(
            plan_multi
                .uncovered_scope
                .iter()
                .any(|u| u.contains("frontend/")),
            "sibling subproject must be disclosed in uncovered_scope: {:?}",
            plan_multi.uncovered_scope
        );

        // 3. Snapshot walker prunes SVN pristine & python venv while keeping legit build/ scripts
        let svn_root = tempfile::tempdir().unwrap();
        fs::create_dir_all(svn_root.path().join(".svn/pristine/aa")).unwrap();
        fs::write(svn_root.path().join(".svn/pristine/aa/blob.svn-base"), "x").unwrap();
        fs::create_dir_all(svn_root.path().join(".venv/lib")).unwrap();
        fs::write(svn_root.path().join(".venv/pyvenv.cfg"), "home = /usr/bin\n").unwrap();
        fs::write(svn_root.path().join(".venv/lib/site.py"), "x").unwrap();
        fs::create_dir_all(svn_root.path().join("build/scripts")).unwrap();
        fs::write(svn_root.path().join("build/scripts/ci.sh"), "echo ok\n").unwrap();
        fs::write(svn_root.path().join("app.py"), "print(1)\n").unwrap();

        let walked: Vec<String> = build_verify_snapshot_walker(svn_root.path())
            .build()
            .flatten()
            .filter(|e| e.file_type().is_some_and(|ft| ft.is_file()))
            .filter_map(|e| {
                e.path()
                    .strip_prefix(svn_root.path())
                    .ok()
                    .map(|p| p.to_string_lossy().replace('\\', "/"))
            })
            .collect();
        assert!(walked.contains(&"app.py".to_string()), "walked={walked:?}");
        assert!(
            walked.contains(&"build/scripts/ci.sh".to_string()),
            "legit build/ scripts must remain in snapshot: {walked:?}"
        );
        assert!(
            !walked
                .iter()
                .any(|p| p.contains(".svn") || p.contains(".venv")),
            "SVN pristine and venv must be excluded from snapshot: {walked:?}"
        );
    }

    #[tokio::test]
    async fn polyglot_node_and_python_verify_catches_python_failure_and_skips_tooling_package_json()
    {
        // 1. Tooling-only package.json (no scripts.test, 0 JS test files) must not hijack Python verify
        let tooling_dir = tempdir().unwrap();
        fs::write(
            tooling_dir.path().join("package.json"),
            r#"{"name":"prettier-config","private":true,"devDependencies":{"prettier":"^3.0.0"}}"#,
        )
        .unwrap();
        fs::write(
            tooling_dir.path().join("test_calc.py"),
            "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self): self.assertEqual(2 + 2, 4)\n",
        )
        .unwrap();
        let tooling_plan = resolve_verify_plan(
            tooling_dir.path(),
            tooling_dir.path(),
            &VerifyRequest {
                scope: VerifyScope::Full,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            tooling_plan.toolchain, "unittest",
            "tooling-only package.json must not hijack Python test suite: {:?}",
            tooling_plan.commands
        );

        // 2. Real Node.js + Python mixed project where JS test passes and 1 of 2 Python tests fails
        if !Command::new("node")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return;
        }
        let mix_dir = tempdir().unwrap();
        let root = mix_dir.path();
        fs::write(
            root.join("package.json"),
            r#"{"name":"mixed-node-py","version":"1.0.0"}"#,
        )
        .unwrap();
        fs::write(
            root.join("math.test.js"),
            "const test = require('node:test');\nconst assert = require('node:assert');\ntest('js add', () => { assert.strictEqual(1 + 2, 3); });\n",
        )
        .unwrap();
        fs::write(
            root.join("calc.py"),
            "def mul(a, b):\n    return a * b\n",
        )
        .unwrap();
        fs::write(
            root.join("test_calc.py"),
            concat!(
                "import unittest\n",
                "from calc import mul\n",
                "class CalcTest(unittest.TestCase):\n",
                "    def test_pass(self):\n",
                "        self.assertEqual(mul(2, 2), 4)\n",
                "    def test_fail(self):\n",
                "        self.assertEqual(mul(2, 3), 4)\n",
            ),
        )
        .unwrap();

        let full_fail = run_verify(
            root,
            &VerifyRequest {
                scope: VerifyScope::Full,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert!(
            !full_fail.passed,
            "mixed Node+Python full verify MUST fail when Python test fails: {}",
            full_fail.output
        );
        assert_eq!(full_fail.toolchain, "node+unittest");
        assert_eq!(
            full_fail.verified_scope,
            olem_proto::VerifiedCoverage::Uncovered
        );
        assert!(
            full_fail.output.contains("AssertionError: 6 != 4"),
            "output must surface failing Python assertion: {}",
            full_fail.output
        );

        // 3. Fix failing Python test -> scope="affected" on calc.py runs Python only and marks node uncovered
        fs::write(
            root.join("test_calc.py"),
            concat!(
                "import unittest\n",
                "from calc import mul\n",
                "class CalcTest(unittest.TestCase):\n",
                "    def test_pass(self):\n",
                "        self.assertEqual(mul(2, 2), 4)\n",
                "    def test_fixed(self):\n",
                "        self.assertEqual(mul(2, 3), 6)\n",
            ),
        )
        .unwrap();
        let affected_py = run_verify(
            root,
            &VerifyRequest {
                scope: VerifyScope::Affected,
                changed_files: vec!["calc.py".into()],
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert!(affected_py.passed, "{}", affected_py.output);
        assert_eq!(affected_py.toolchain, "unittest");
        assert_eq!(
            affected_py.verified_scope,
            olem_proto::VerifiedCoverage::AffectedTargets,
            "skipping node suite in affected mode must NOT claim FullSuite"
        );
        assert!(
            affected_py
                .uncovered_scope
                .iter()
                .any(|u| u.contains("node")),
            "uncovered_scope must disclose skipped node suite: {:?}",
            affected_py.uncovered_scope
        );

        // 4. scope="full" after fix runs BOTH Node (1 test) and Python (2 tests) = 3 tests -> FullSuite!
        let full_pass = run_verify(
            root,
            &VerifyRequest {
                scope: VerifyScope::Full,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert!(full_pass.passed, "{}", full_pass.output);
        assert_eq!(full_pass.toolchain, "node+unittest");
        assert_eq!(full_pass.executed_test_count, Some(3));
        assert!(
            full_pass.uncovered_scope.is_empty(),
            "unexpected uncovered_scope: {:?}",
            full_pass.uncovered_scope
        );
        assert_eq!(
            full_pass.verified_scope,
            olem_proto::VerifiedCoverage::FullSuite
        );
    }

    #[test]
    fn verify_snapshot_walker_prunes_cachedir_tag_extra_config_junk_and_global_gitignore() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();

        fs::create_dir_all(root.join("src/target")).unwrap();
        fs::write(root.join("Cargo.toml"), "[package]\nname=\"demo\"\n").unwrap();
        fs::write(root.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
        fs::write(root.join("src/target/mod.rs"), "pub fn target_mod() {}\n").unwrap();

        for (rel, body) in [
            ("target/out.txt", "build artifact"),
            (".svn/pristine/a.svn-base", "svn"),
            (".venv/lib/site.py", "venv without pyvenv.cfg"),
            (".idea/workspace.xml", "<project/>"),
            (".hg/store/x", "hg"),
            (".terraform/providers/x.json", "{}"),
            (".pytest_cache/x", "cache"),
            ("any_cache/CACHEDIR.TAG", "Signature: 8a477f597d28d172789f06886806bc55\n"),
            ("any_cache/item.rs", "cached"),
            ("custom_global_junk/drop.rs", "global ignored"),
            ("extra_dir/drop.rs", "extra_dir ignored"),
            ("src/drop.gen.rs", "extra_pattern ignored"),
            (".DS_Store", "os junk"),
            ("src/lib.rs~", "editor backup"),
            ("testdata/fixture.orig", "orig fixture"),
            ("testdata/fixture.bak", "bak fixture"),
        ] {
            let p = root.join(rel);
            if let Some(par) = p.parent() {
                fs::create_dir_all(par).unwrap();
            }
            fs::write(p, body).unwrap();
        }

        fs::create_dir_all(root.join(".olem")).unwrap();
        fs::write(
            root.join(".olem/config.toml"),
            "[ignore]\nextra_dirs = [\"extra_dir\"]\nextra_patterns = [\"*.gen.rs\"]\n",
        )
        .unwrap();

        let global_dir = tempfile::tempdir().unwrap();
        let global_ignore = global_dir.path().join("ignore");
        fs::write(&global_ignore, ".svn/\ncustom_global_junk/\n").unwrap();

        let walked: Vec<String> =
            build_verify_snapshot_walker_with_global_ignore(root, Some(global_ignore))
                .build()
                .flatten()
                .filter(|e| e.file_type().is_some_and(|ft| ft.is_file()))
                .filter_map(|e| {
                    e.path()
                        .strip_prefix(root)
                        .ok()
                        .map(|p| p.to_string_lossy().replace('\\', "/"))
                })
                .collect();

        assert!(walked.contains(&"src/lib.rs".to_string()), "walked={walked:?}");
        assert!(
            walked.contains(&"src/target/mod.rs".to_string()),
            "legit src/target/mod.rs must remain in verify snapshot: {walked:?}"
        );
        assert!(
            walked.contains(&"testdata/fixture.orig".to_string())
                && walked.contains(&"testdata/fixture.bak".to_string()),
            "non-Git .orig/.bak test fixtures must remain in verify snapshot: {walked:?}"
        );
        for forbidden in [
            "target/out.txt",
            ".svn",
            ".venv",
            ".idea",
            ".hg",
            ".terraform",
            ".pytest_cache",
            "any_cache",
            "custom_global_junk",
            "extra_dir",
            "drop.gen.rs",
            ".DS_Store",
            "lib.rs~",
        ] {
            assert!(
                !walked.iter().any(|p| p.contains(forbidden)),
                "verify snapshot must exclude '{forbidden}', walked={walked:?}"
            );
        }
    }

    #[tokio::test]
    async fn full_scope_verify_runs_all_nested_subprojects_even_with_changed_files() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();

        fs::create_dir_all(root.join("svc-a")).unwrap();
        fs::write(
            root.join("svc-a/package.json"),
            r#"{"name":"svc-a","scripts":{"test":"node -e \"console.log('1 passing')\""}}"#,
        )
        .unwrap();
        fs::write(root.join("svc-a/index.js"), "export const a = 1;\n").unwrap();

        fs::create_dir_all(root.join("svc-b")).unwrap();
        fs::write(
            root.join("svc-b/package.json"),
            r#"{"name":"svc-b","scripts":{"test":"node -e \"console.error('svc-b failed'); process.exit(1)\""}}"#,
        )
        .unwrap();
        fs::write(root.join("svc-b/index.js"), "export const b = 2;\n").unwrap();

        let req = VerifyRequest {
            scope: VerifyScope::Full,
            changed_files: vec!["svc-a/index.js".into(), "svc-b/index.js".into()],
            ..Default::default()
        };

        let plan = resolve_verify_plan_with_hashes(root, root, &req, false, None)
            .expect("expected multi-subproject full plan");
        let subdirs: Vec<String> = plan
            .subplans
            .iter()
            .filter_map(|s| {
                s.work_subdir
                    .as_ref()
                    .map(|p| p.to_string_lossy().replace('\\', "/"))
            })
            .collect();
        assert!(
            subdirs.contains(&"svc-a".to_string()) && subdirs.contains(&"svc-b".to_string()),
            "full scope must plan all supported nested subprojects, got subdirs={subdirs:?}, rationale={}",
            plan.selection_rationale
        );

        let resp = run_verify_with_hook(root, &req, None, None).await.unwrap();
        assert!(
            !resp.passed,
            "full scope must execute svc-b and fail when svc-b tests fail, got resp={resp:?}"
        );
    }

    #[tokio::test]
    async fn nested_cargo_subprojects_run_mutation_inside_selected_subproject() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();

        fs::create_dir_all(root.join("crate-a/src")).unwrap();
        fs::write(
            root.join("crate-a/Cargo.toml"),
            "[package]\nname = \"crate_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            root.join("crate-a/src/lib.rs"),
            "pub fn inc(x: i32) -> i32 { x + 1 }\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn works() { assert_eq!(inc(2), 3); }\n}\n",
        )
        .unwrap();

        fs::create_dir_all(root.join("crate-b/src")).unwrap();
        fs::write(
            root.join("crate-b/Cargo.toml"),
            "[package]\nname = \"crate_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        // `x > 10` vs `x >= 10` boundary mutant survives because `x == 10` is untested,
        // proving mutation ran crate-b's real cargo test rather than failing in container root.
        fs::write(
            root.join("crate-b/src/lib.rs"),
            "pub fn is_big(x: i32) -> bool { x > 10 }\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn checks() { assert!(is_big(20)); assert!(!is_big(5)); }\n}\n",
        )
        .unwrap();

        let req = VerifyRequest {
            scope: VerifyScope::Full,
            changed_files: vec!["crate-b/src/lib.rs".into()],
            mutate: true,
            ..Default::default()
        };

        let resp = run_verify_with_hook(root, &req, None, None).await.unwrap();
        assert!(resp.passed, "baseline full verify must pass: {resp:?}");
        let mr = resp
            .mutation_report
            .expect("expected mutation report for crate-b");
        assert_eq!(
            mr.infra_errors, 0,
            "mutation must execute inside crate-b/ without missing-Cargo.toml errors: {mr:?}"
        );
        assert!(
            mr.effective_samples > 0 && mr.survived > 0,
            "boundary mutant in crate-b must survive rather than falsely reporting 100% killed: {mr:?}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn command_sequence_stops_at_overall_deadline_without_running_remaining_commands() {
        let dir = tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let spec = build_sandbox_spec(&root, &root, &root, &root.join("target"), "none");
        let cmds: Vec<String> = (1..=9)
            .map(|i| format!("sleep 0.2 && echo cmd-{i}"))
            .collect();
        let mut combined_raw = String::new();
        let mut actual_targets = Vec::new();
        let mut spans = Vec::new();
        let mut log_clean_ns = 0u64;

        let started = Instant::now();
        let deadline = started + Duration::from_millis(450);
        let (passed, exit_code) = run_command_sequence(
            &cmds,
            &spec,
            &root,
            &root,
            &root.join("target"),
            deadline,
            &mut combined_raw,
            &mut actual_targets,
            &mut spans,
            None,
            &mut log_clean_ns,
        )
        .await
        .unwrap();
        let elapsed = started.elapsed();

        assert!(!passed, "expired deadline must fail verification");
        assert_eq!(exit_code, 124, "expired deadline must return timeout exit 124");
        assert!(
            actual_targets.len() < cmds.len(),
            "remaining commands must not launch after deadline expires; executed={actual_targets:?}"
        );
        assert!(
            elapsed < Duration::from_millis(1200),
            "command sequence must stop promptly at deadline instead of granting 100ms per trailing command, elapsed={elapsed:?}"
        );
        assert!(
            combined_raw.contains("[olem_verify timeout]"),
            "timeout banner missing in output: {combined_raw}"
        );
    }

    #[tokio::test]
    async fn verify_snapshot_preserves_git_force_tracked_fixtures_despite_ignore_rules() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let git = |args: &[&str]| {
            assert!(
                std::process::Command::new("git")
                    .args(args)
                    .current_dir(root)
                    .status()
                    .unwrap()
                    .success(),
                "git {args:?} failed"
            );
        };
        git(&["init", "-q"]);
        git(&["config", "user.name", "Test"]);
        git(&["config", "user.email", "t@example.com"]);

        fs::write(root.join(".gitignore"), "*.log\n").unwrap();
        fs::create_dir_all(root.join("tests/fixtures")).unwrap();
        fs::write(root.join("tests/fixtures/tracked.log"), "expected log\n").unwrap();
        fs::write(root.join("untracked.log"), "noise log\n").unwrap();
        git(&["add", ".gitignore"]);
        git(&["add", "-f", "tests/fixtures/tracked.log"]);
        git(&["commit", "-q", "-m", "add tracked fixture"]);

        let req = VerifyRequest {
            scope: VerifyScope::Full,
            commands: vec![
                "python3 -c \"import os, sys; ok = os.path.isfile('tests/fixtures/tracked.log') and not os.path.exists('untracked.log'); print('OK' if ok else 'FAIL'); sys.exit(0 if ok else 1)\"".into(),
            ],
            ..Default::default()
        };
        let resp = run_verify(root, &req, None).await.unwrap();
        assert!(
            resp.passed,
            "git-tracked fixture must survive ignore rules in verify snapshot while untracked.log is excluded:\n{}",
            resp.output
        );
    }

    #[test]
    fn php_composer_repo_plans_via_main_entry_and_mirrors_gitignored_vendor_into_snapshot() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::create_dir_all(root.join("vendor/composer")).unwrap();
        fs::create_dir_all(root.join("vendor/bin")).unwrap();
        fs::write(root.join(".gitignore"), "/vendor/\n").unwrap();
        fs::write(
            root.join("composer.json"),
            r#"{"autoload":{"psr-4":{"App\\":"src/"}}}"#,
        )
        .unwrap();
        fs::write(
            root.join("phpunit.xml.dist"),
            "<phpunit bootstrap=\"vendor/autoload.php\"/>",
        )
        .unwrap();
        fs::write(
            root.join("src/Calc.php"),
            "<?php\nnamespace App;\nclass Calc {}\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/CalcTest.php"),
            "<?php\nclass CalcTest {}\n",
        )
        .unwrap();
        fs::write(
            root.join("vendor/autoload.php"),
            "<?php\nreturn require __DIR__ . '/composer/autoload_real.php';\n",
        )
        .unwrap();
        fs::write(
            root.join("vendor/composer/autoload_real.php"),
            "<?php\n$baseDir = dirname(dirname(__DIR__));\n",
        )
        .unwrap();
        fs::write(
            root.join("vendor/composer/installed.json"),
            "{\"packages\":[]}",
        )
        .unwrap();
        fs::write(
            root.join("vendor/bin/phpunit"),
            "#!/usr/bin/env php\n<?php\n",
        )
        .unwrap();

        // 1. Pure Composer repo (no Cargo/npm/... manifest) must resolve through the main planner.
        let plan = resolve_verify_plan(root, root, &VerifyRequest::default())
            .expect("pure PHP repo must produce a verify plan");
        assert_eq!(plan.toolchain, "phpunit");

        // 2. Gitignored vendor/ is mirrored into the snapshot as REAL files (not symlinks), so
        //    Composer's `dirname(__DIR__)`-based autoloader resolves to the snapshot sources.
        let snap = create_frozen_snapshot_for_repo(
            root,
            &discover_repo(root),
            &[],
            false,
            &NodeDependencies::Absent,
            &[],
        )
        .unwrap();
        let snap_root = snap.temp_dir.path();
        assert!(!snap.file_hashes.contains_key("vendor/autoload.php"));
        let mirrored = snap_root.join("vendor/composer/autoload_real.php");
        assert!(
            mirrored.is_file(),
            "vendor/ must be mirrored into the snapshot"
        );
        assert!(
            !fs::symlink_metadata(snap_root.join("vendor"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            fs::read_to_string(&mirrored).unwrap(),
            "<?php\n$baseDir = dirname(dirname(__DIR__));\n"
        );
        let snap_plan = resolve_verify_plan(root, snap_root, &VerifyRequest::default()).unwrap();
        assert!(
            snap_plan.commands[0].contains("vendor/bin/phpunit")
                || snap_plan.commands[0].contains("vendor\\bin\\phpunit"),
            "snapshot plan must use the mirrored local runner: {:?}",
            snap_plan.commands
        );

        // 3. Input snapshot id matches the frozen id and tracks dependency-set changes.
        let id_before = compute_input_snapshot_id(root, &[]).unwrap();
        assert_eq!(snap.input_snapshot_id, id_before);
        fs::write(
            root.join("vendor/composer/installed.json"),
            "{\"packages\":[{\"name\":\"acme/lib\"}]}",
        )
        .unwrap();
        assert_ne!(compute_input_snapshot_id(root, &[]).unwrap(), id_before);
    }

    #[test]
    fn nested_composer_subproject_vendor_is_mirrored_and_keyed_in_snapshot_id() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let api = root.join("services/api");
        fs::create_dir_all(api.join("src")).unwrap();
        fs::create_dir_all(api.join("tests")).unwrap();
        fs::create_dir_all(api.join("vendor/composer")).unwrap();
        fs::write(root.join(".gitignore"), "vendor/\n").unwrap();
        fs::write(api.join("composer.json"), "{}").unwrap();
        fs::write(api.join("phpunit.xml"), "<phpunit/>").unwrap();
        fs::write(api.join("src/Api.php"), "<?php class Api {}\n").unwrap();
        fs::write(api.join("tests/ApiTest.php"), "<?php class ApiTest {}\n").unwrap();
        fs::write(api.join("vendor/autoload.php"), "<?php\n").unwrap();
        fs::write(api.join("vendor/composer/installed.json"), "{}").unwrap();

        let snap = create_frozen_snapshot_for_repo(
            root,
            &discover_repo(root),
            &[],
            false,
            &NodeDependencies::Absent,
            &[],
        )
        .unwrap();
        assert!(
            snap.temp_dir
                .path()
                .join("services/api/vendor/autoload.php")
                .is_file(),
            "nested subproject vendor/ must be mirrored"
        );
        let stamps = php_vendor_mirror_stamps(root, &snap.file_hashes);
        assert_eq!(
            stamps.keys().collect::<Vec<_>>(),
            vec!["services/api/vendor"]
        );
        assert_eq!(
            snap.input_snapshot_id,
            compute_input_snapshot_id(root, &[]).unwrap()
        );
    }

    #[cfg(unix)]
    #[test]
    fn php_vendor_mirror_reroots_worktree_links_and_tracks_direct_dependency_edits() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let root = root.as_path();
        fs::create_dir_all(root.join("packages/local/src")).unwrap();
        fs::create_dir_all(root.join("vendor/composer")).unwrap();
        fs::create_dir_all(root.join("vendor/acme")).unwrap();
        fs::write(root.join(".gitignore"), "/vendor/\n").unwrap();
        fs::write(root.join("composer.json"), "{}").unwrap();
        fs::write(
            root.join("packages/local/src/Lib.php"),
            "<?php class Lib {}\n",
        )
        .unwrap();
        fs::write(root.join("vendor/autoload.php"), "<?php\n").unwrap();
        fs::write(root.join("vendor/acme/dep.php"), "<?php // v1\n").unwrap();
        fs::write(outside.path().join("secret.php"), "<?php\n").unwrap();
        // Composer path repository installed as an ABSOLUTE link into the live worktree.
        std::os::unix::fs::symlink(root.join("packages/local"), root.join("vendor/acme/local"))
            .unwrap();
        std::os::unix::fs::symlink("../../packages/local", root.join("vendor/acme/rel")).unwrap();
        std::os::unix::fs::symlink(outside.path(), root.join("vendor/acme/outside")).unwrap();

        let take = || {
            create_frozen_snapshot_for_repo(
                root,
                &discover_repo(root),
                &[],
                false,
                &NodeDependencies::Absent,
                &[],
            )
            .unwrap()
        };
        let snap = take();
        let sr = snap.temp_dir.path();
        assert_eq!(
            fs::read_link(sr.join("vendor/acme/local")).unwrap(),
            sr.join("packages/local"),
            "absolute worktree link must be re-rooted onto the snapshot"
        );
        assert_eq!(
            fs::read_link(sr.join("vendor/acme/rel")).unwrap(),
            PathBuf::from("../../packages/local")
        );
        assert!(
            fs::symlink_metadata(sr.join("vendor/acme/outside")).is_err(),
            "links escaping the worktree must be dropped"
        );
        assert!(sr.join("vendor/acme/local/src/Lib.php").is_file());

        // Editing a dependency source directly (Composer metadata untouched) must invalidate.
        let id_before = snap.input_snapshot_id.clone();
        drop(snap);
        std::thread::sleep(Duration::from_millis(20));
        fs::write(root.join("vendor/acme/dep.php"), "<?php // v2\n").unwrap();
        assert_ne!(compute_input_snapshot_id(root, &[]).unwrap(), id_before);
        let snap2 = take();
        assert_eq!(
            fs::read_to_string(snap2.temp_dir.path().join("vendor/acme/dep.php")).unwrap(),
            "<?php // v2\n"
        );
    }

    #[test]
    fn snapshot_flags_git_tracked_files_under_pruned_dirs_as_out_of_walk() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("build")).unwrap();
        fs::write(root.join("CMakeLists.txt"), "project(demo)\n").unwrap();
        fs::write(root.join("src/main.c"), "int main(void) { return 0; }\n").unwrap();
        let take = || {
            create_frozen_snapshot_for_repo(
                root,
                &discover_repo(root),
                &[],
                false,
                &NodeDependencies::Absent,
                &[],
            )
            .unwrap()
        };
        let git = |args: &[&str]| {
            assert!(
                Command::new("git")
                    .args(args)
                    .current_dir(root)
                    .status()
                    .unwrap()
                    .success()
            );
        };
        git(&["init", "-q"]);
        git(&["add", "--", "."]);
        assert!(!take().has_out_of_walk_files);

        // `build/` becomes a fingerprinted CMake dir (pruned from the walk) that still holds a
        // git-tracked fixture: the snapshot supplements it, so the watcher fast path is unsafe.
        fs::write(root.join("build/fixture.php"), "<?php\n").unwrap();
        git(&["add", "--", "build/fixture.php"]);
        fs::write(
            root.join("build/CMakeCache.txt"),
            "CMAKE_BUILD_TYPE:STRING=Debug\n",
        )
        .unwrap();
        let snap = take();
        assert!(snap.file_hashes.contains_key("build/fixture.php"));
        assert!(snap.has_out_of_walk_files);
    }

    #[test]
    fn tooling_only_composer_root_still_drills_into_nested_subprojects() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::create_dir_all(root.join("svc/src")).unwrap();
        fs::write(
            root.join("composer.json"),
            r#"{"require-dev":{"friendsofphp/php-cs-fixer":"*"}}"#,
        )
        .unwrap();
        fs::write(
            root.join("svc/Cargo.toml"),
            "[package]\nname = \"svc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(root.join("svc/src/lib.rs"), "pub fn ok() {}\n").unwrap();
        assert!(!has_supported_verify_manifest(root));
        let plan = resolve_verify_plan(root, root, &VerifyRequest::default())
            .expect("nested cargo subproject plan");
        assert_eq!(plan.toolchain, "cargo");
    }

    #[test]
    fn persistent_snapshot_reuses_php_vendor_mirror_until_dependency_set_changes() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("vendor/composer")).unwrap();
        fs::write(root.join(".gitignore"), "/vendor/\n").unwrap();
        fs::write(root.join("composer.json"), "{}").unwrap();
        fs::write(root.join("src/A.php"), "<?php class A {}\n").unwrap();
        fs::write(root.join("vendor/autoload.php"), "<?php\n").unwrap();
        fs::write(root.join("vendor/composer/installed.json"), "{}").unwrap();
        fs::create_dir_all(root.join("vendor/acme")).unwrap();
        fs::write(root.join("vendor/acme/keep.php"), "<?php // keep\n").unwrap();
        fs::write(root.join("vendor/acme/changed.php"), "<?php // v1\n").unwrap();
        fs::write(root.join("vendor/acme/gone.php"), "<?php // gone\n").unwrap();
        let repo = discover_repo(root);
        let snapshot = || {
            create_frozen_snapshot_for_repo(root, &repo, &[], true, &NodeDependencies::Absent, &[])
                .unwrap()
        };

        let first = snapshot();
        let work = first.temp_dir.path().to_path_buf();
        let slot_root = work.parent().unwrap().to_path_buf();
        // Guard the cleanup below: only ever delete a real persistent slot directory.
        assert!(
            work.ends_with("worktree"),
            "expected persistent slot: {work:?}"
        );
        assert!(
            slot_root
                .parent()
                .is_some_and(|p| p.ends_with("snapshots") && p.starts_with(olem_cache_root())),
            "unexpected slot location: {slot_root:?}"
        );
        assert!(work.join("vendor/autoload.php").is_file());
        // A marker dropped into the mirror survives while the dependency stamp is unchanged.
        fs::write(work.join("vendor/.reuse-marker"), "1").unwrap();
        drop(first);

        let second = snapshot();
        assert!(
            second
                .temp_dir
                .path()
                .join("vendor/.reuse-marker")
                .is_file()
        );
        drop(second);

        // `composer update` rewrites installer metadata -> the mirror is synced incrementally:
        // unchanged package files are kept as-is, changed/new ones copied, vanished ones removed.
        #[cfg(unix)]
        let ino = |p: &Path| {
            use std::os::unix::fs::MetadataExt;
            fs::metadata(p).unwrap().ino()
        };
        #[cfg(unix)]
        let kept_ino_before = ino(&work.join("vendor/acme/keep.php"));
        std::thread::sleep(Duration::from_millis(20));
        fs::write(
            root.join("vendor/acme/changed.php"),
            "<?php // v2, longer\n",
        )
        .unwrap();
        fs::remove_file(root.join("vendor/acme/gone.php")).unwrap();
        fs::write(root.join("vendor/acme/new.php"), "<?php // new\n").unwrap();
        fs::write(
            root.join("vendor/composer/installed.json"),
            "{\"packages\":[1]}",
        )
        .unwrap();
        let third = snapshot();
        let tw = third.temp_dir.path();
        assert!(tw.join("vendor/autoload.php").is_file());
        assert!(!tw.join("vendor/.reuse-marker").exists());
        assert!(!tw.join("vendor/acme/gone.php").exists());
        assert_eq!(
            fs::read_to_string(tw.join("vendor/acme/changed.php")).unwrap(),
            "<?php // v2, longer\n"
        );
        assert!(tw.join("vendor/acme/new.php").is_file());
        #[cfg(unix)]
        assert_eq!(
            ino(&tw.join("vendor/acme/keep.php")),
            kept_ino_before,
            "unchanged vendor files must not be re-copied"
        );
        drop(third);

        // Removing vendor/ from the worktree prunes the stale mirror from the persistent slot.
        fs::remove_dir_all(root.join("vendor")).unwrap();
        let fourth = snapshot();
        assert!(!fourth.temp_dir.path().join("vendor").exists());
        drop(fourth);

        make_tree_writable_for_remove(&slot_root);
        let _ = fs::remove_dir_all(&slot_root);
    }

    #[test]
    fn php_verify_planner_and_test_count_parser_cover_phpunit_pest_and_composer() {
        // 1. PHPUnit project with affected test mapping
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(root.join("composer.json"), r#"{"name":"demo/app"}"#).unwrap();
        fs::write(root.join("phpunit.xml.dist"), "<phpunit/>").unwrap();
        fs::write(root.join("src/OrderService.php"), "<?php class OrderService {}").unwrap();
        fs::write(
            root.join("tests/OrderServiceTest.php"),
            "<?php class OrderServiceTest {}",
        )
        .unwrap();
        fs::write(
            root.join("tests/BillingTest.php"),
            "<?php class BillingTest {}",
        )
        .unwrap();

        let req = VerifyRequest {
            scope: VerifyScope::Affected,
            changed_files: vec!["src/OrderService.php".into()],
            ..Default::default()
        };
        let plan = resolve_verify_plan_direct(root, root, &req, false, None)
            .expect("expected PHP verify plan");
        assert_eq!(plan.toolchain, "phpunit");
        assert_eq!(plan.commands.len(), 1);
        assert!(
            plan.commands[0].contains("tests/OrderServiceTest.php"),
            "expected targeted OrderServiceTest.php, got {:?}",
            plan.commands
        );
        assert_eq!(plan.fallback_commands, vec!["phpunit".to_string()]);

        // 2. Pest project detected via vendor/bin/pest
        let pest_tmp = tempfile::tempdir().unwrap();
        let pest_root = pest_tmp.path();
        fs::create_dir_all(pest_root.join("vendor/bin")).unwrap();
        fs::write(pest_root.join("composer.json"), r#"{"require-dev":{"pestphp/pest":"^3.0"}}"#)
            .unwrap();
        #[cfg(windows)]
        fs::write(pest_root.join("vendor/bin/pest.bat"), "@echo off").unwrap();
        #[cfg(not(windows))]
        fs::write(pest_root.join("vendor/bin/pest"), "#!/bin/sh\n").unwrap();
        let pest_plan = resolve_verify_plan_direct(
            pest_root,
            pest_root,
            &VerifyRequest::default(),
            false,
            None,
        )
        .expect("expected Pest verify plan");
        assert_eq!(pest_plan.toolchain, "pest");
        assert!(
            pest_plan.commands[0].contains("pest"),
            "expected pest command, got {:?}",
            pest_plan.commands
        );

        // 3. Composer scripts.test fallback when no phpunit.xml or vendor runner
        let comp_tmp = tempfile::tempdir().unwrap();
        let comp_root = comp_tmp.path();
        fs::write(
            comp_root.join("composer.json"),
            r#"{"scripts":{"test":"php run-tests.php"}}"#,
        )
        .unwrap();
        let comp_plan = resolve_verify_plan_direct(
            comp_root,
            comp_root,
            &VerifyRequest::default(),
            false,
            None,
        )
        .expect("expected composer test plan");
        assert_eq!(comp_plan.toolchain, "composer");
        assert_eq!(comp_plan.commands, vec!["composer test".to_string()]);

        // 4. Test count parsing across PHPUnit & Pest output formats
        assert_eq!(
            parse_executed_test_count("phpunit", "OK (12 tests, 24 assertions)\n"),
            Some(12)
        );
        assert_eq!(
            parse_executed_test_count(
                "phpunit",
                "FAILURES!\nTests: 8, Assertions: 16, Failures: 1.\n"
            ),
            Some(8)
        );
        assert_eq!(
            parse_executed_test_count("phpunit", "No tests executed!\n"),
            Some(0)
        );
        assert_eq!(
            parse_executed_test_count("pest", "  Tests:    2 failed, 10 passed (24 assertions)\n"),
            Some(12)
        );
        assert_eq!(
            parse_executed_test_count("pest", "  Tests:    3 skipped\n"),
            Some(0)
        );
        assert_eq!(
            infer_toolchain_from_commands(&["./vendor/bin/phpunit tests/FooTest.php".into()]),
            Some("phpunit")
        );
        assert_eq!(
            infer_toolchain_from_commands(&["./vendor/bin/pest".into()]),
            Some("pest")
        );
        assert_eq!(
            infer_toolchain_from_commands(&["composer test".into()]),
            Some("composer")
        );
    }
}
