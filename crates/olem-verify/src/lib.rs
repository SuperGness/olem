pub mod dap;
pub mod mutation;

use anyhow::{Context, Result};
use ignore::WalkBuilder;
use olem_firewall::process_output;
use olem_graph::{extract_outline, is_sensitive_path, parse_tree};
use olem_proto::{
    DecodedFile, GrammarId, ShellCheckResult, VerifyRequest, VerifyResponse, VerifyScope,
    discover_repo,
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
use tempfile::TempDir;
use tokio::io::AsyncReadExt;
use tokio::sync::Semaphore;
use tree_sitter::Node;

const DEFAULT_VERIFY_TIMEOUT_SECS: u64 = 120;
const MAX_CONCURRENT_SNAPSHOTS: usize = 4;
const MAX_STREAM_CAPTURE_BYTES: usize = 2 * 1024 * 1024;

fn snapshot_semaphore() -> &'static Semaphore {
    static SEM: OnceLock<Semaphore> = OnceLock::new();
    SEM.get_or_init(|| Semaphore::new(MAX_CONCURRENT_SNAPSHOTS))
}

fn verify_command_timeout() -> Duration {
    let secs = std::env::var("OLEM_VERIFY_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&n| n >= 1)
        .unwrap_or(DEFAULT_VERIFY_TIMEOUT_SECS);
    Duration::from_secs(secs)
}

/// Optional deterministic hook invoked during snapshot freeze (before hashing/ownership check)
/// so tests can deterministically inject concurrent edits during the copy window.
pub type FreezeWindowHook<'a> = Option<&'a (dyn Fn(&Path) + Send + Sync)>;

/// Validates shell command syntax via `tree-sitter-bash` before execution.
pub fn check_shell_syntax(cmd: &str) -> ShellCheckResult {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return ShellCheckResult {
            command: cmd.to_string(),
            valid: false,
            error: Some("empty shell command".to_string()),
        };
    }

    let Some(tree) = parse_tree(GrammarId::Bash, trimmed) else {
        return ShellCheckResult {
            command: cmd.to_string(),
            valid: false,
            error: Some("failed to initialize bash parser".to_string()),
        };
    };

    let mut err_msg = None;
    find_bash_syntax_error(tree.root_node(), &mut err_msg);
    if let Some(err) = err_msg {
        ShellCheckResult {
            command: cmd.to_string(),
            valid: false,
            error: Some(err),
        }
    } else {
        ShellCheckResult {
            command: cmd.to_string(),
            valid: true,
            error: None,
        }
    }
}

fn find_bash_syntax_error(node: Node<'_>, out: &mut Option<String>) {
    if out.is_some() {
        return;
    }
    if node.is_missing() {
        let pos = node.start_position();
        *out = Some(format!(
            "shell syntax error: MISSING({}) at L{}:C{}",
            node.kind(),
            pos.row + 1,
            pos.column + 1
        ));
        return;
    }
    if node.is_error() {
        let pos = node.start_position();
        *out = Some(format!(
            "shell syntax error: unexpected syntax at L{}:C{}",
            pos.row + 1,
            pos.column + 1
        ));
        return;
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        find_bash_syntax_error(child, out);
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

pub async fn run_verify_with_hook(
    root: &Path,
    request: &VerifyRequest,
    store: Option<&StoreHandle>,
    freeze_hook: FreezeWindowHook<'_>,
) -> Result<VerifyResponse> {
    let started = Instant::now();
    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let repo = discover_repo(&canon_root);

    // 1. Pre-check any explicit custom commands with tree-sitter-bash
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
            return Ok(VerifyResponse {
                passed: false,
                exit_code: 2,
                scope: request.scope,
                toolchain: "shell-precheck".to_string(),
                executed_targets: vec![],
                executed_test_count: None,
                zero_tests_executed: false,
                selection_rationale: "aborted before execution due to shell syntax error"
                    .to_string(),
                uncovered_scope: vec!["all tests skipped due to invalid shell command".to_string()],
                shell_checks,
                raw_bytes: err_summary.len(),
                folded_bytes: err_summary.len(),
                output: err_summary,
                spill_id: None,
                input_snapshot_id: String::new(),
                plan_id: String::new(),
                sandbox_backend: "none".to_string(),
                tainted_by_concurrent_edit: false,
                workspace_cloned: false,
                write_fenced: false,
                network_isolated: false,
                snapshot_isolated: false,
                queue_wait_ms: 0,
                duration_ms: started.elapsed().as_millis() as u64,
                diagnostic_snapshot: None,
                mutation_report: None,
                persistence_warning: None,
            });
        }
    }

    // Optional deterministic fault-injection hook right before freezing snapshot
    if let Some(hook) = freeze_hook {
        hook(&canon_root);
    }

    // 2. Acquire verification concurrency permit for the ENTIRE snapshot + execution lifecycle
    //    so concurrent `verify` calls never exceed MAX_CONCURRENT_SNAPSHOTS live snapshots/processes!
    let queue_started = Instant::now();
    let _verify_permit = snapshot_semaphore()
        .acquire()
        .await
        .map_err(|_| anyhow::anyhow!("snapshot semaphore closed"))?;
    let queue_wait_ms = queue_started.elapsed().as_millis() as u64;

    let root_for_snap = canon_root.clone();
    let repo_for_snap = repo.clone();
    let expected_keys: Vec<String> = request.expected_post_apply_hashes.keys().cloned().collect();
    let frozen = tokio::task::spawn_blocking(move || {
        create_frozen_snapshot_for_repo(&root_for_snap, &repo_for_snap, &expected_keys, true)
    })
    .await
    .context("snapshot worker task panicked")??;

    let snap_path = fs::canonicalize(frozen.temp_dir.path())
        .unwrap_or_else(|_| frozen.temp_dir.path().to_path_buf());

    // 3. Ownership check: verify `expected_post_apply_hashes` match frozen snapshot!
    if !request.expected_post_apply_hashes.is_empty() {
        for (rel_path, expected_hash) in &request.expected_post_apply_hashes {
            let norm = rel_path.replace('\\', "/");
            let actual = frozen.file_hashes.get(&norm);
            if actual != Some(expected_hash) {
                let msg = format!(
                    "[Verify Aborted: tainted_by_concurrent_edit] Concurrent external edit modified '{}' before verification snapshot '{}' froze (expected={}, actual={:?}). Committed edits remain on disk; re-run olem_verify to verify current workspace.",
                    rel_path,
                    frozen.input_snapshot_id,
                    &expected_hash[..16.min(expected_hash.len())],
                    actual.map(|s| &s[..16.min(s.len())])
                );
                return Ok(VerifyResponse {
                    passed: false,
                    exit_code: 75,
                    scope: request.scope,
                    toolchain: "snapshot-guard".to_string(),
                    executed_targets: vec![],
                    executed_test_count: None,
                    zero_tests_executed: false,
                    selection_rationale:
                        "aborted because frozen snapshot diverged from expected_post_apply_hashes"
                            .to_string(),
                    uncovered_scope: vec![
                        "entire verification skipped due to concurrent edit".to_string(),
                    ],
                    shell_checks,
                    raw_bytes: msg.len(),
                    folded_bytes: msg.len(),
                    output: msg,
                    spill_id: None,
                    input_snapshot_id: frozen.input_snapshot_id,
                    plan_id: String::new(),
                    sandbox_backend: frozen.cow_backend,
                    tainted_by_concurrent_edit: true,
                    workspace_cloned: true,
                    write_fenced: false,
                    network_isolated: false,
                    snapshot_isolated: false,
                    queue_wait_ms,
                    duration_ms: started.elapsed().as_millis() as u64,
                    diagnostic_snapshot: None,
                    mutation_report: None,
                    persistence_warning: None,
                });
            }
        }
    }

    // Scope target cache by both repo_id AND worktree_id in OS cache dir with LRU + dead-worktree GC!
    let shared_target_dir = prepare_verify_target_cache_dir(&repo)?;
    let canon_target_dir =
        fs::canonicalize(&shared_target_dir).unwrap_or_else(|_| shared_target_dir.clone());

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

    // 4. Determine execution plan
    let plan_opt = {
        let root_for_plan = canon_root.clone();
        let snap_for_plan = snap_path.clone();
        let req_for_plan = request.clone();
        tokio::task::spawn_blocking(move || {
            resolve_verify_plan(&root_for_plan, &snap_for_plan, &req_for_plan)
        })
        .await
        .context("verify planner panicked")?
    };
    let Some(mut plan) = plan_opt else {
        return Ok(VerifyResponse {
            passed: false,
            exit_code: 1,
            scope: request.scope,
            toolchain: "unknown".to_string(),
            executed_targets: vec![],
            executed_test_count: None,
            zero_tests_executed: false,
            selection_rationale:
                "no supported toolchain manifest (Cargo.toml / package.json / pyproject.toml / go.mod) found"
                    .to_string(),
            uncovered_scope: vec!["entire repository".to_string()],
            shell_checks,
            raw_bytes: 0,
            folded_bytes: 0,
            output: "Unable to detect verification toolchain; provide explicit `commands`."
                .to_string(),
            spill_id: None,
            input_snapshot_id: frozen.input_snapshot_id,
            plan_id: String::new(),
            sandbox_backend: sandbox_spec.label,
            tainted_by_concurrent_edit: false,
            workspace_cloned: true,
            write_fenced: sandbox_spec.write_fenced,
            network_isolated: sandbox_spec.network_isolated,
            snapshot_isolated: true,
            queue_wait_ms,
            duration_ms: started.elapsed().as_millis() as u64,
            diagnostic_snapshot: None,
            mutation_report: None,
            persistence_warning: None,
        });
    };
    let plan_id = hash_verify_plan_id(request.scope, &plan);

    if request.commands.is_empty() {
        for cmd in &plan.commands {
            shell_checks.push(check_shell_syntax(cmd));
        }
    }

    // 5. Execute commands inside the isolated snapshot with OS write-fence & streaming timeout
    let timeout_dur = verify_command_timeout();
    let mut combined_raw = String::new();
    let mut actual_executed_targets = Vec::new();
    let mut final_exit = 0i32;
    let mut all_passed = true;

    let baseline_exec_started = Instant::now();
    for cmd_str in &plan.commands {
        actual_executed_targets.push(cmd_str.clone());
        let run_out = execute_command_with_limits(
            &sandbox_spec,
            cmd_str,
            &snap_path,
            &canon_target_dir,
            timeout_dur,
        )
        .await?;

        append_cleaned_command_output(
            &mut combined_raw,
            cmd_str,
            &run_out,
            &canon_target_dir,
            &snap_path,
        );

        if !run_out.passed {
            all_passed = false;
            final_exit = run_out.exit_code;
            break;
        }
    }

    let mut executed_test_count = if request.commands.is_empty() {
        parse_executed_test_count(&plan.toolchain, &combined_raw)
    } else {
        None
    };

    // 6. Zero-test guard & automatic fallback escalation:
    // If targeted `affected` tests succeeded with 0 executed tests and fallback package/workspace
    // suite commands exist, automatically run the fallback suite so exported/integration tests cannot slip by!
    if all_passed
        && request.commands.is_empty()
        && executed_test_count == Some(0)
        && !plan.fallback_commands.is_empty()
    {
        combined_raw.push_str(
            "\n[olem_verify] Targeted affected filter executed 0 tests; escalating to package/workspace test targets...\n",
        );
        for fb_cmd in &plan.fallback_commands {
            shell_checks.push(check_shell_syntax(fb_cmd));
            actual_executed_targets.push(fb_cmd.clone());
            let run_out = execute_command_with_limits(
                &sandbox_spec,
                fb_cmd,
                &snap_path,
                &canon_target_dir,
                timeout_dur,
            )
            .await?;

            append_cleaned_command_output(
                &mut combined_raw,
                fb_cmd,
                &run_out,
                &canon_target_dir,
                &snap_path,
            );

            if !run_out.passed {
                all_passed = false;
                final_exit = run_out.exit_code;
                break;
            }
        }
        plan.selection_rationale = format!(
            "{} -> escalated to package/workspace targets after 0 isolated tests matched",
            plan.selection_rationale
        );
        plan.uncovered_scope.clear();
        executed_test_count = parse_executed_test_count(&plan.toolchain, &combined_raw);
    }

    let mut zero_tests_executed = false;
    if all_passed && request.commands.is_empty() && executed_test_count == Some(0) {
        // Never report `passed = true` when 0 tests ran!
        all_passed = false;
        zero_tests_executed = true;
        final_exit = 68;
        combined_raw.push_str(
            "\n[olem_verify] 0 test cases were executed; refusing to report behavioral verification PASS.\n",
        );
    }

    let baseline_exec_ms = baseline_exec_started.elapsed().as_millis() as u64;

    // Capture bounded, secret-redacted DAP snapshot (or fallback backtrace + static slice)
    // BEFORE releasing the frozen snapshot directory!
    let diagnostic_snapshot = if !all_passed && !zero_tests_executed {
        Some(
            dap::capture_failure_diagnostic(
                &sandbox_spec,
                &snap_path,
                &canon_target_dir,
                &plan.toolchain,
                &combined_raw,
                &actual_executed_targets,
            )
            .await,
        )
    } else {
        None
    };

    // Run parallel isolated mutation testing (<= 4 mutants, 3s timeout each) on passing runs
    // when in ultra mode, explicitly requested, or touching configured core dirs — BEFORE dropping snapshot!
    let mutation_report = if all_passed {
        if let Some((trigger, core_filters)) =
            mutation::resolve_mutation_trigger(&canon_root, request)
        {
            mutation::run_mutation_testing(
                &canon_root,
                &repo.common_dir,
                &snap_path,
                &canon_target_dir,
                &frozen.cow_backend,
                &plan.toolchain,
                &actual_executed_targets,
                &request.changed_files,
                &core_filters,
                trigger,
                baseline_exec_ms,
                &sandbox_spec.client_env,
            )
            .await
            .ok()
        } else {
            None
        }
    } else {
        None
    };

    // Release frozen snapshot temp dir BEFORE freeing verification concurrency permit!
    drop(frozen.temp_dir);
    drop(_verify_permit);

    let processed = process_output(
        store,
        "olem_verify",
        &combined_raw,
        Some("error FAILED panicked assertion timeout"),
    )
    .await?;

    let banner = if all_passed {
        let coverage_note = if plan.uncovered_scope.is_empty() {
            "Workspace changes verified; no need to re-run tests."
        } else {
            "Targeted affected tests passed (review `uncovered_scope` if public cross-module APIs changed)."
        };
        let tests_label = executed_test_count
            .map(|n| n.to_string())
            .unwrap_or_else(|| "unknown".to_string());
        let mut_line = mutation_report
            .as_ref()
            .map(mutation::format_mutation_summary_line)
            .unwrap_or_default();
        format!(
            "[Verified PASS | scope={:?} | tests={} | snapshot={} | sandbox={}] {}\n{mut_line}",
            request.scope, tests_label, frozen.input_snapshot_id, sandbox_spec.label, coverage_note
        )
    } else if zero_tests_executed {
        format!(
            "[Verified UNCOVERED | scope={:?} | tests=0 | snapshot={}] Build succeeded, but 0 tests executed; cannot certify PASS.\n",
            request.scope, frozen.input_snapshot_id
        )
    } else {
        let diag_line = diagnostic_snapshot
            .as_ref()
            .map(dap::format_snapshot_summary_line)
            .unwrap_or_default();
        format!(
            "[Verified FAIL | scope={:?} | snapshot={} | exit={}]\n{diag_line}",
            request.scope, frozen.input_snapshot_id, final_exit
        )
    };

    Ok(VerifyResponse {
        passed: all_passed,
        exit_code: final_exit,
        scope: request.scope,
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
        snapshot_isolated: true,
        queue_wait_ms,
        duration_ms: started.elapsed().as_millis() as u64,
        diagnostic_snapshot,
        mutation_report,
        persistence_warning: None,
    })
}

enum SnapshotBacking {
    Ephemeral(TempDir),
    Persistent {
        work_dir: PathBuf,
        _lock: olem_proto::LeaderLock,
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
    }
}

struct FrozenSnapshot {
    temp_dir: SnapshotTempDir,
    input_snapshot_id: String,
    file_hashes: BTreeMap<String, String>,
    cow_backend: String,
}

fn resolve_verify_plan(
    orig_root: &Path,
    work_root: &Path,
    request: &VerifyRequest,
) -> Option<VerifyPlan> {
    if !request.commands.is_empty() {
        Some(VerifyPlan {
            toolchain: "custom-shell".to_string(),
            commands: request.commands.clone(),
            fallback_commands: vec![],
            selection_rationale: "explicit commands supplied by caller".to_string(),
            uncovered_scope: vec![],
        })
    } else if work_root.join("Cargo.toml").exists() {
        Some(plan_cargo_verify(orig_root, work_root, request))
    } else if work_root.join("package.json").exists() {
        Some(plan_node_verify(work_root, request))
    } else if work_root.join("pyproject.toml").exists() || work_root.join("pytest.ini").exists() {
        Some(VerifyPlan {
            toolchain: "pytest".to_string(),
            commands: vec!["pytest -q".to_string()],
            fallback_commands: vec![],
            selection_rationale: "detected Python test project; running pytest".to_string(),
            uncovered_scope: vec![],
        })
    } else if work_root.join("go.mod").exists() {
        Some(plan_go_verify(request))
    } else {
        None
    }
}

fn plan_go_verify(request: &VerifyRequest) -> VerifyPlan {
    let mut dirs: BTreeSet<String> = BTreeSet::new();
    for f in &request.changed_files {
        let norm = f.replace('\\', "/");
        if !norm.ends_with(".go") {
            continue;
        }
        let dir = Path::new(&norm)
            .parent()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();
        dirs.insert(dir);
    }
    if dirs.is_empty() {
        return VerifyPlan {
            toolchain: "go".to_string(),
            commands: vec!["go test ./...".to_string()],
            fallback_commands: vec![],
            selection_rationale: "detected Go module; running go test ./...".to_string(),
            uncovered_scope: vec![],
        };
    }
    let commands: Vec<String> = dirs
        .iter()
        .map(|d| {
            if d.is_empty() || d == "." {
                "go test .".to_string()
            } else {
                format!("go test {}", dap::quote_shell_arg(&format!("./{d}")))
            }
        })
        .collect();
    VerifyPlan {
        toolchain: "go".to_string(),
        selection_rationale: format!(
            "detected Go module; running go test for {} changed package dir(s)",
            commands.len()
        ),
        commands,
        fallback_commands: vec![],
        uncovered_scope: vec![],
    }
}

fn parse_go_test_count(raw_output: &str) -> Option<usize> {
    let mut package_lines = 0usize;
    let mut all_empty = true;
    for line in raw_output.lines() {
        let t = line.trim_start();
        let is_pkg_line = ["ok", "?", "FAIL"].iter().any(|p| {
            t.strip_prefix(p)
                .is_some_and(|rest| rest.starts_with(char::is_whitespace))
        });
        if !is_pkg_line {
            continue;
        }
        package_lines += 1;
        if !(t.contains("[no test files]") || t.contains("[no tests to run]")) {
            all_empty = false;
        }
    }
    (package_lines > 0 && all_empty).then_some(0)
}

fn resolve_user_verify_allow_network() -> bool {
    if let Ok(raw) = std::env::var("OLEM_VERIFY_ALLOW_NETWORK") {
        let v = raw.trim().to_ascii_lowercase();
        if matches!(v.as_str(), "1" | "true" | "yes" | "on") {
            return true;
        }
        if matches!(v.as_str(), "0" | "false" | "no" | "off") {
            return false;
        }
    }
    // Read ONLY from user-global `~/.config/olem/config.toml` (outside model-editable worktrees!)
    let mut candidates = Vec::new();
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.trim().is_empty()
    {
        candidates.push(PathBuf::from(xdg).join("olem").join("config.toml"));
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        candidates.push(
            PathBuf::from(home)
                .join(".config")
                .join("olem")
                .join("config.toml"),
        );
    }
    #[cfg(windows)]
    if let Ok(appdata) = std::env::var("APPDATA")
        && !appdata.trim().is_empty()
    {
        candidates.push(PathBuf::from(appdata).join("olem").join("config.toml"));
    }

    for cfg_path in candidates {
        let Ok(raw) = fs::read_to_string(&cfg_path) else {
            continue;
        };
        let mut in_verify_section = false;
        for line in raw.lines() {
            let trimmed = line.split('#').next().unwrap_or("").trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                let sec = trimmed[1..trimmed.len() - 1].trim();
                in_verify_section = sec == "verify";
                continue;
            }
            if in_verify_section
                && let Some((k, v)) = trimmed.split_once('=')
                && k.trim() == "allow_network"
            {
                let val = v.trim().trim_matches('"').trim_matches('\'');
                return val.eq_ignore_ascii_case("true") || val == "1";
            }
        }
    }
    false
}

fn hash_verify_plan_id(scope: VerifyScope, plan: &VerifyPlan) -> String {
    let mut h = blake3::Hasher::new();
    h.update(format!("scope:{scope:?}\0toolchain:{}\0", plan.toolchain).as_bytes());
    for cmd in &plan.commands {
        h.update(b"cmd:");
        h.update(cmd.as_bytes());
        h.update(&[0]);
    }
    for fb in &plan.fallback_commands {
        h.update(b"fb:");
        h.update(fb.as_bytes());
        h.update(&[0]);
    }
    let hex = h.finalize().to_hex().to_string();
    format!("plan-{}", &hex[..16])
}

/// Computes the deterministic verification plan fingerprint (`plan-<16 hex>`) for `request`
/// without creating a snapshot or executing tests, so idempotent retries reuse prior reports
/// only when BOTH scope and planned commands match.
pub fn compute_verify_plan_id(
    orig_root: &Path,
    work_root: &Path,
    request: &VerifyRequest,
) -> Option<String> {
    let canon_orig = fs::canonicalize(orig_root).unwrap_or_else(|_| orig_root.to_path_buf());
    let canon_work = fs::canonicalize(work_root).unwrap_or_else(|_| work_root.to_path_buf());
    let plan = resolve_verify_plan(&canon_orig, &canon_work, request)?;
    Some(hash_verify_plan_id(request.scope, &plan))
}

#[derive(Clone)]
pub(crate) struct SandboxSpec {
    seatbelt_profile: Option<String>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    linux_writable_dirs: Vec<PathBuf>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    linux_target_dir: PathBuf,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    linux_landlock_abi: i32,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    linux_isolate_net: bool,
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
fn discover_all_repo_worktree_roots(orig_root: &Path, common_dir: &Path) -> Vec<PathBuf> {
    let mut roots = BTreeSet::new();
    roots.insert(orig_root.to_path_buf());
    if common_dir.file_name().and_then(|s| s.to_str()) == Some(".git")
        && let Some(main_root) = common_dir.parent()
    {
        roots.insert(fs::canonicalize(main_root).unwrap_or_else(|_| main_root.to_path_buf()));
    }
    let wt_admin = common_dir.join("worktrees");
    if let Ok(entries) = fs::read_dir(&wt_admin) {
        for entry in entries.flatten() {
            let gitdir_file = entry.path().join("gitdir");
            if let Ok(raw) = fs::read_to_string(&gitdir_file) {
                let p = PathBuf::from(raw.trim());
                if let Some(wt_root) = p.parent()
                    && wt_root.exists()
                {
                    roots.insert(
                        fs::canonicalize(wt_root).unwrap_or_else(|_| wt_root.to_path_buf()),
                    );
                }
            }
        }
    }
    roots.into_iter().collect()
}

#[cfg(target_os = "macos")]
fn collect_macos_home_variants(extra_home: Option<&str>) -> Vec<PathBuf> {
    let mut raw_homes: Vec<PathBuf> = Vec::new();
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
    // Also query real OS account `pw_dir` so spoofing or stripping `HOME` cannot bypass `$HOME` fences!
    unsafe {
        let pw = libc::getpwuid(libc::getuid());
        if !pw.is_null() && !(*pw).pw_dir.is_null() {
            let cstr = std::ffi::CStr::from_ptr((*pw).pw_dir);
            if let Ok(s) = cstr.to_str()
                && !s.trim().is_empty()
            {
                raw_homes.push(PathBuf::from(s));
            }
        }
    }

    let mut out: Vec<PathBuf> = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if p != Path::new("/") && !out.contains(&p) {
            out.push(p);
        }
    };
    for hp in raw_homes {
        push_unique(hp.clone());
        if let Ok(canon) = fs::canonicalize(&hp) {
            push_unique(canon.clone());
            if let Ok(rel) = canon.strip_prefix("/") {
                let data_firm = Path::new("/System/Volumes/Data").join(rel);
                if data_firm.exists() {
                    push_unique(data_firm);
                }
            }
        }
        if let Ok(rel) = hp.strip_prefix("/") {
            let data_firm = Path::new("/System/Volumes/Data").join(rel);
            if data_firm.exists() {
                push_unique(data_firm);
            }
        }
    }
    out
}

#[cfg(target_os = "macos")]
fn append_ancestor_metadata_allows(clauses: &mut String, target: &Path, home: &Path) {
    for p in [
        target.to_path_buf(),
        fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf()),
    ] {
        if !p.starts_with(home) {
            continue;
        }
        let mut cur = Some(p.as_path());
        while let Some(anc) = cur {
            if !anc.starts_with(home) {
                break;
            }
            let s = escape_sbpl_string(anc);
            clauses.push_str(&format!("(allow file-read-metadata (literal \"{s}\")) "));
            if anc == home {
                break;
            }
            cur = anc.parent();
        }
    }
}

#[cfg(target_os = "macos")]
fn append_macos_home_allowlist_rules(
    clauses: &mut String,
    allow_network: bool,
    extra_home: Option<&str>,
    snap_path: &Path,
    target_dir: &Path,
) {
    let homes = collect_macos_home_variants(extra_home);
    let safe_read_dirs = [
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
        ".local/share/uv",
        ".local/share/mise",
        "go/pkg",
        "hostedtoolcache",
        "Library/Developer",
        ".npm/_cacache",
        ".cache/pip",
        ".cache/uv",
        ".cache/go-build",
        ".cache/ms-playwright",
    ];
    let safe_read_literals = [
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
    let safe_write_dirs = [
        ".cargo/.package-cache",
        ".cargo/.package-cache-mutate",
        ".cache/go-build",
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
    ];
    if !allow_network {
        hard_deny_files.push(".npmrc");
    }

    let cur_exe = std::env::current_exe().ok();

    for home_p in &homes {
        let home_s = escape_sbpl_string(home_p);
        // Default-deny ALL file reads and writes anywhere under `$HOME` (strict allowlist model!)
        clauses.push_str(&format!(
            "(deny file-read* (subpath \"{home_s}\")) \
             (deny file-write* (subpath \"{home_s}\")) \
             (allow file-read-metadata (literal \"{home_s}\")) "
        ));

        append_ancestor_metadata_allows(clauses, snap_path, home_p);
        append_ancestor_metadata_allows(clauses, target_dir, home_p);
        if let Some(ref exe) = cur_exe {
            append_ancestor_metadata_allows(clauses, exe, home_p);
            if exe.starts_with(home_p) {
                let es = escape_sbpl_string(exe);
                clauses.push_str(&format!("(allow file-read* (literal \"{es}\")) "));
            }
        }

        for rel in safe_read_dirs {
            let p = home_p.join(rel);
            append_ancestor_metadata_allows(clauses, &p, home_p);
            let ps = escape_sbpl_string(&p);
            clauses.push_str(&format!("(allow file-read* (subpath \"{ps}\")) "));
            if let Ok(cp) = fs::canonicalize(&p)
                && cp != p
            {
                let cps = escape_sbpl_string(&cp);
                clauses.push_str(&format!("(allow file-read* (subpath \"{cps}\")) "));
            }
        }
        if let Ok(tc) = std::env::var("RUNNER_TOOL_CACHE")
            && !tc.trim().is_empty()
        {
            let tc_p = PathBuf::from(tc);
            for cand in [tc_p.clone(), fs::canonicalize(&tc_p).unwrap_or(tc_p)] {
                if cand != Path::new("/") && cand != *home_p && cand.starts_with(home_p) {
                    append_ancestor_metadata_allows(clauses, &cand, home_p);
                    let cs = escape_sbpl_string(&cand);
                    clauses.push_str(&format!("(allow file-read* (subpath \"{cs}\")) "));
                }
            }
        }
        for rel in safe_read_literals {
            let p = home_p.join(rel);
            append_ancestor_metadata_allows(clauses, &p, home_p);
            let ps = escape_sbpl_string(&p);
            clauses.push_str(&format!("(allow file-read* (literal \"{ps}\")) "));
        }
        for rel in safe_write_dirs {
            let p = home_p.join(rel);
            let ps = escape_sbpl_string(&p);
            clauses.push_str(&format!("(allow file-write* (subpath \"{ps}\")) "));
            if let Ok(cp) = fs::canonicalize(&p)
                && cp != p
            {
                let cps = escape_sbpl_string(&cp);
                clauses.push_str(&format!("(allow file-write* (subpath \"{cps}\")) "));
            }
        }
        for rel in &hard_deny_files {
            let p = home_p.join(rel);
            let ps = escape_sbpl_string(&p);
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
    let mut candidates: Vec<PathBuf> = vec![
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
        for sub in [".package-cache", ".package-cache-mutate"] {
            candidates.push(ch_p.join(sub));
        }
    }

    let orig_canon = fs::canonicalize(orig_root).unwrap_or_else(|_| orig_root.to_path_buf());
    let common_canon = fs::canonicalize(common_dir).unwrap_or_else(|_| common_dir.to_path_buf());
    let mut seen = HashSet::new();
    for cand in candidates {
        for p in [cand.clone(), fs::canonicalize(&cand).unwrap_or(cand)] {
            // Never allow an env override (like `XDG_CACHE_HOME=$HOME`) to re-open `$HOME` or `/`!
            if p == Path::new("/")
                || homes.iter().any(|h| p == *h || h.starts_with(&p))
                || p == orig_root
                || p == orig_canon
                || p.starts_with(orig_root)
                || p.starts_with(&orig_canon)
                || p == common_dir
                || p == common_canon
                || p.starts_with(common_dir)
                || p.starts_with(&common_canon)
            {
                continue;
            }
            if seen.insert(p.clone()) {
                let ps = escape_sbpl_string(&p);
                clauses.push_str(&format!("(allow file-write* (subpath \"{ps}\")) "));
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn collect_linux_toolchain_writable_dirs(orig_root: &Path, common_dir: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut candidates = Vec::new();
    if let Ok(ch) = std::env::var("CARGO_HOME")
        && !ch.trim().is_empty()
    {
        let ch_p = PathBuf::from(ch);
        for sub in ["registry", "git", ".package-cache", ".package-cache-mutate"] {
            candidates.push(ch_p.join(sub));
        }
    }
    if let Ok(gc) = std::env::var("GOCACHE")
        && !gc.trim().is_empty()
    {
        candidates.push(PathBuf::from(gc));
    }
    if let Ok(nc) = std::env::var("NPM_CONFIG_CACHE")
        && !nc.trim().is_empty()
    {
        candidates.push(PathBuf::from(nc));
    }
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME")
        && !xdg.trim().is_empty()
    {
        candidates.push(PathBuf::from(xdg));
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
        ] {
            candidates.push(hp.join(sub));
        }
        candidates.push(hp.join(".cache"));
        candidates.push(hp.join(".npm"));
    }
    for cand in candidates {
        if !cand.exists() {
            continue;
        }
        let canon = fs::canonicalize(&cand).unwrap_or(cand);
        if canon.starts_with(orig_root)
            || orig_root.starts_with(&canon)
            || canon.starts_with(common_dir)
            || common_dir.starts_with(&canon)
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
    {
        if Path::new("/usr/bin/sandbox-exec").exists() {
            let common_s = escape_sbpl_string(common_dir);
            let common_canon =
                fs::canonicalize(common_dir).unwrap_or_else(|_| common_dir.to_path_buf());
            let common_cs = escape_sbpl_string(&common_canon);
            let snap_s = escape_sbpl_string(snap_path);
            let snap_canon =
                fs::canonicalize(snap_path).unwrap_or_else(|_| snap_path.to_path_buf());
            let snap_cs = escape_sbpl_string(&snap_canon);
            let target_s = escape_sbpl_string(target_dir);
            let target_canon =
                fs::canonicalize(target_dir).unwrap_or_else(|_| target_dir.to_path_buf());
            let target_cs = escape_sbpl_string(&target_canon);
            let tmp_raw = std::env::temp_dir();
            let tmp_canon = fs::canonicalize(&tmp_raw).unwrap_or_else(|_| tmp_raw.clone());
            let tmp_s = escape_sbpl_string(&tmp_raw);
            let tmp_cs = escape_sbpl_string(&tmp_canon);

            let mut allow_write_clauses = String::from(
                "(allow file-write* \
                 (literal \"/dev/null\") \
                 (literal \"/dev/zero\") \
                 (literal \"/dev/dtracehelper\") \
                 (literal \"/dev/tty\") \
                 (subpath \"/dev/fd\")) ",
            );
            append_macos_toolchain_write_allows(
                &mut allow_write_clauses,
                orig_root,
                common_dir,
                extra_home,
            );

            let mut deny_clauses = String::new();
            append_macos_home_allowlist_rules(
                &mut deny_clauses,
                allow_network,
                extra_home,
                snap_path,
                target_dir,
            );
            for wt_root in discover_all_repo_worktree_roots(orig_root, common_dir) {
                let wt_s = escape_sbpl_string(&wt_root);
                deny_clauses.push_str(&format!("(deny file-write* (subpath \"{wt_s}\")) "));
                if let Ok(wt_canon) = fs::canonicalize(&wt_root)
                    && wt_canon != wt_root
                {
                    let wt_cs = escape_sbpl_string(&wt_canon);
                    deny_clauses.push_str(&format!("(deny file-write* (subpath \"{wt_cs}\")) "));
                }
            }
            deny_clauses.push_str(&format!("(deny file-write* (subpath \"{common_s}\")) "));
            if common_cs != common_s {
                deny_clauses.push_str(&format!("(deny file-write* (subpath \"{common_cs}\")) "));
            }

            let net_clauses = if allow_network {
                String::new()
            } else {
                format!(
                    "(deny network*) \
                     (allow network-bind (local ip \"localhost:*\")) \
                     (allow network-inbound (local ip \"localhost:*\")) \
                     (allow network-outbound (remote ip \"localhost:*\")) \
                     (allow network* (local unix-socket (subpath \"{snap_s}\")) (remote unix-socket (subpath \"{snap_s}\"))) \
                     (allow network* (local unix-socket (subpath \"{tmp_s}\")) (remote unix-socket (subpath \"{tmp_s}\"))) \
                     (allow network* (local unix-socket (subpath \"{tmp_cs}\")) (remote unix-socket (subpath \"{tmp_cs}\"))) "
                )
            };

            // 4-layer strict write allowlist:
            // 1. Default-deny all filesystem writes (blocks `$HOME` pollution like `touch ~/xxx`).
            // 2. Allow devices, temp dirs, and safe toolchain caches.
            // 3. Re-deny ALL repository worktree roots (even when located under `/tmp` or `/var/folders`),
            //    Git `common_dir`, and sensitive `$HOME` credentials.
            // 4. Re-allow the isolated `snap_path` and `target_dir` build cache.
            let mut final_allows = format!(
                "(allow file-read* (subpath \"{snap_s}\")) \
                 (allow file-write* (subpath \"{snap_s}\")) \
                 (allow file-read* (subpath \"{target_s}\")) \
                 (allow file-write* (subpath \"{target_s}\"))"
            );
            if snap_cs != snap_s {
                final_allows.push_str(&format!(
                    " (allow file-read* (subpath \"{snap_cs}\")) \
                      (allow file-write* (subpath \"{snap_cs}\"))"
                ));
            }
            if target_cs != target_s {
                final_allows.push_str(&format!(
                    " (allow file-read* (subpath \"{target_cs}\")) \
                      (allow file-write* (subpath \"{target_cs}\"))"
                ));
            }
            let profile = format!(
                "(version 1) (allow default) \
                 (deny file-write*) \
                 {allow_write_clauses}\
                 {deny_clauses}\
                 {net_clauses}\
                 {final_allows}"
            );
            return SandboxSpec {
                seatbelt_profile: Some(profile),
                linux_writable_dirs: vec![],
                linux_target_dir: PathBuf::new(),
                linux_landlock_abi: 0,
                linux_isolate_net: false,
                write_fenced: true,
                network_isolated: !allow_network,
                label: format!("{cow_backend}+seatbelt"),
                client_env: BTreeMap::new(),
            };
        }
    }

    #[cfg(target_os = "linux")]
    {
        let abi = linux_landlock_abi_version();
        if abi >= 1 {
            let mut writable = vec![
                snap_path.to_path_buf(),
                std::env::temp_dir(),
                PathBuf::from("/dev"),
            ];
            writable.extend(collect_linux_toolchain_writable_dirs(orig_root, common_dir));
            writable.dedup();
            let isolate_net = !allow_network && abi >= 4;
            return SandboxSpec {
                seatbelt_profile: None,
                linux_writable_dirs: writable,
                linux_target_dir: target_dir.to_path_buf(),
                linux_landlock_abi: abi,
                linux_isolate_net: isolate_net,
                write_fenced: true,
                network_isolated: isolate_net,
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
        linux_target_dir: PathBuf::new(),
        linux_landlock_abi: 0,
        linux_isolate_net: false,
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
    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
    // SAFETY: Querying Landlock ABI version passes NULL attr & 0 size, side-effect free.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    rc as i32
}

#[cfg(target_os = "linux")]
fn apply_linux_landlock_write_fence(
    writable_dirs: &[PathBuf],
    target_dir: &Path,
    extra_read_exec: &[PathBuf],
    abi: i32,
    isolate_net: bool,
) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    #[repr(C)]
    struct LandlockRulesetAttrV1 {
        handled_access_fs: u64,
    }
    #[repr(C)]
    struct LandlockRulesetAttrV4 {
        handled_access_fs: u64,
        handled_access_net: u64,
    }
    #[repr(C)]
    #[derive(Copy, Clone)]
    struct LandlockPathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }

    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
    // ABI v1 FS access rights (bits 0..=12)
    const ACCESS_FS_READ_EXEC: u64 = (1 << 0) | (1 << 2) | (1 << 3);
    const ACCESS_FS_WRITE_ALL: u64 = (1 << 1)
        | (1 << 4)
        | (1 << 5)
        | (1 << 6)
        | (1 << 7)
        | (1 << 8)
        | (1 << 9)
        | (1 << 10)
        | (1 << 11)
        | (1 << 12);
    const ACCESS_FS_REFER: u64 = 1 << 13;
    const ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;

    let writable_access = ACCESS_FS_READ_EXEC | ACCESS_FS_WRITE_ALL;
    // Rustc atomically moves metadata from a temporary subdirectory into the target directory.
    // Cross-directory renames are denied by default and can only be allowed since ABI v2.
    let target_access = writable_access | if abi >= 2 { ACCESS_FS_REFER } else { 0 };

    unsafe {
        let ruleset_fd = if isolate_net {
            let attr = LandlockRulesetAttrV4 {
                handled_access_fs: target_access,
                handled_access_net: ACCESS_NET_CONNECT_TCP,
            };
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                &attr as *const LandlockRulesetAttrV4,
                std::mem::size_of::<LandlockRulesetAttrV4>(),
                0u32,
            ) as i32
        } else {
            let attr = LandlockRulesetAttrV1 {
                handled_access_fs: target_access,
            };
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                &attr as *const LandlockRulesetAttrV1,
                std::mem::size_of::<LandlockRulesetAttrV1>(),
                0u32,
            ) as i32
        };
        if ruleset_fd < 0 {
            return Err(std::io::Error::last_os_error());
        }

        // Non-directory inodes only accept file-applicable Landlock rights (EXECUTE | WRITE_FILE | READ_FILE);
        // passing directory-only bits like READ_DIR or REFER on a regular file causes EINVAL.
        const ACCESS_FS_FILE_MASK: u64 = (1 << 0) | (1 << 1) | (1 << 2);

        let add_dir_rule = |path: &Path, access: u64| {
            if let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) {
                let fd = libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC);
                if fd >= 0 {
                    let mut effective_access = access;
                    let mut st: libc::stat = std::mem::zeroed();
                    if libc::fstat(fd, &mut st) == 0 && (st.st_mode & libc::S_IFMT) != libc::S_IFDIR
                    {
                        effective_access &= ACCESS_FS_FILE_MASK;
                    }
                    if effective_access != 0 {
                        let pb = LandlockPathBeneathAttr {
                            allowed_access: effective_access,
                            parent_fd: fd,
                        };
                        let _ = libc::syscall(
                            libc::SYS_landlock_add_rule,
                            ruleset_fd,
                            LANDLOCK_RULE_PATH_BENEATH,
                            &pb as *const LandlockPathBeneathAttr,
                            0u32,
                        );
                    }
                    let _ = libc::close(fd);
                }
            }
        };

        // Strict `$HOME` read allowlist on Linux Landlock: only system roots and explicit toolchain
        // directories under `$HOME` receive `ACCESS_FS_READ_EXEC` (all personal `$HOME` files stay kernel-inaccessible)!
        if let Some(home) = std::env::var("HOME").ok().filter(|s| !s.trim().is_empty())
            && Path::new("/usr").exists()
        {
            for sys_dir in [
                "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libexec", "/etc", "/opt",
                "/proc", "/sys", "/dev", "/run", "/var", "/tmp", "/nix",
            ] {
                let p = Path::new(sys_dir);
                if p.exists() {
                    add_dir_rule(p, ACCESS_FS_READ_EXEC);
                }
            }
            let home_p = PathBuf::from(&home);
            for rel in [
                ".rustup",
                ".cargo/bin",
                ".cargo/registry",
                ".cargo/git",
                ".cargo/.package-cache",
                ".cargo/.package-cache-mutate",
                ".cargo/env",
                ".cargo/config",
                ".cargo/config.toml",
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
                ".local/share/uv",
                ".local/share/mise",
                "go/pkg",
                "hostedtoolcache",
                ".npm/_cacache",
                ".cache/pip",
                ".cache/uv",
                ".cache/go-build",
                ".cache/ms-playwright",
            ] {
                let p = home_p.join(rel);
                if p.exists() {
                    add_dir_rule(&p, ACCESS_FS_READ_EXEC);
                }
            }
            if let Ok(tc) = std::env::var("RUNNER_TOOL_CACHE")
                && !tc.trim().is_empty()
            {
                let tc_p = PathBuf::from(tc);
                if tc_p.exists()
                    && tc_p != Path::new("/")
                    && tc_p != home_p
                    && !home_p.starts_with(&tc_p)
                {
                    add_dir_rule(&tc_p, ACCESS_FS_READ_EXEC);
                }
            }
        } else {
            add_dir_rule(Path::new("/"), ACCESS_FS_READ_EXEC);
        }

        for extra in extra_read_exec {
            if extra.exists() {
                add_dir_rule(extra, ACCESS_FS_READ_EXEC);
            }
        }

        for dir in writable_dirs {
            add_dir_rule(dir, writable_access);
        }
        add_dir_rule(target_dir, target_access);

        let _ = libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        let restrict_rc = libc::syscall(libc::SYS_landlock_restrict_self, ruleset_fd, 0u32);
        let _ = libc::close(ruleset_fd);
        if restrict_rc < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

fn build_sandboxed_command(spec: &SandboxSpec, shell_cmd: &str) -> tokio::process::Command {
    if spec.seatbelt_profile.is_some() {
        build_sandboxed_argv_command(
            spec,
            OsStr::new("/bin/sh"),
            &["-c".to_string(), shell_cmd.to_string()],
        )
    } else if cfg!(windows) {
        build_sandboxed_argv_command(
            spec,
            OsStr::new("cmd.exe"),
            &[
                "/d".to_string(),
                "/s".to_string(),
                "/c".to_string(),
                shell_cmd.to_string(),
            ],
        )
    } else {
        build_sandboxed_argv_command(
            spec,
            OsStr::new("sh"),
            &["-c".to_string(), shell_cmd.to_string()],
        )
    }
}

#[cfg_attr(not(unix), allow(unused_mut))]
pub(crate) fn build_sandboxed_argv_command(
    spec: &SandboxSpec,
    program: &OsStr,
    args: &[String],
) -> tokio::process::Command {
    let mut cmd = if let Some(ref profile) = spec.seatbelt_profile {
        #[cfg(target_os = "macos")]
        let effective_profile = {
            let prog_p = Path::new(program);
            if prog_p.is_file() {
                let homes = collect_macos_home_variants(None);
                let mut extra = String::new();
                for hp in &homes {
                    for cand in [
                        prog_p.to_path_buf(),
                        fs::canonicalize(prog_p).unwrap_or_else(|_| prog_p.to_path_buf()),
                    ] {
                        if cand.starts_with(hp) {
                            append_ancestor_metadata_allows(&mut extra, &cand, hp);
                            let cs = escape_sbpl_string(&cand);
                            extra.push_str(&format!(" (allow file-read* (literal \"{cs}\"))"));
                        }
                    }
                }
                if extra.is_empty() {
                    profile.clone()
                } else {
                    format!("{profile} {extra}")
                }
            } else {
                profile.clone()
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
    {
        // Isolate into its own process group so timeouts terminate spawned test child binaries cleanly.
        cmd.process_group(0);
    }

    #[cfg(target_os = "linux")]
    if spec.linux_landlock_abi >= 1 {
        let writable = spec.linux_writable_dirs.clone();
        let target = spec.linux_target_dir.clone();
        let mut extra_read_exec = Vec::new();
        let prog_path = Path::new(program);
        if prog_path.is_file() {
            extra_read_exec.push(prog_path.to_path_buf());
            if let Ok(canon) = fs::canonicalize(prog_path)
                && canon != prog_path
            {
                extra_read_exec.push(canon);
            }
        }
        let abi = spec.linux_landlock_abi;
        let isolate_net = spec.linux_isolate_net;
        unsafe {
            cmd.pre_exec(move || {
                apply_linux_landlock_write_fence(
                    &writable,
                    &target,
                    &extra_read_exec,
                    abi,
                    isolate_net,
                )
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
) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    let mut omitted = 0usize;
    loop {
        match reader.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                if out.len() + n <= max_bytes {
                    out.extend_from_slice(&buf[..n]);
                } else {
                    let remain = max_bytes.saturating_sub(out.len());
                    if remain > 0 {
                        out.extend_from_slice(&buf[..remain]);
                    }
                    omitted += n - remain;
                }
            }
            Err(_) => break,
        }
    }
    if omitted > 0 {
        let note = format!("\n...[truncated {omitted} excessive output bytes]...\n");
        out.extend_from_slice(note.as_bytes());
    }
    out
}

pub(crate) async fn execute_command_with_limits(
    spec: &SandboxSpec,
    cmd_str: &str,
    snap_path: &Path,
    canon_target_dir: &Path,
    timeout_dur: Duration,
) -> Result<CommandRunResult> {
    let mut proc_cmd = build_sandboxed_command(spec, cmd_str);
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
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("failed to spawn verification command: {cmd_str}"))?;

    let tree_guard = olem_proto::ProcessTreeGuard::attach_tokio_child(
        &child,
        olem_proto::JobQuotaLimits {
            process_memory_bytes: Some(4usize * 1024 * 1024 * 1024),
            active_processes: Some(64),
            isolate_ui: true,
        },
    );
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let out_task = tokio::spawn(async move {
        match stdout_pipe {
            Some(s) => read_stream_bounded(s, MAX_STREAM_CAPTURE_BYTES).await,
            None => Vec::new(),
        }
    });
    let err_task = tokio::spawn(async move {
        match stderr_pipe {
            Some(s) => read_stream_bounded(s, MAX_STREAM_CAPTURE_BYTES).await,
            None => Vec::new(),
        }
    });

    match tokio::time::timeout(timeout_dur, child.wait()).await {
        Ok(wait_res) => {
            let status = wait_res
                .with_context(|| format!("failed waiting on verification command: {cmd_str}"))?;
            let stdout = out_task.await.unwrap_or_default();
            let stderr = err_task.await.unwrap_or_default();
            Ok(CommandRunResult {
                passed: status.success(),
                exit_code: status.code().unwrap_or(-1),
                stdout,
                stderr,
                timed_out: false,
            })
        }
        Err(_) => {
            tree_guard.kill_tree();
            let _ = child.kill().await;
            let stdout = out_task.await.unwrap_or_default();
            let mut stderr = err_task.await.unwrap_or_default();
            let tmo_msg = format!(
                "\n[olem_verify timeout] Command exceeded {}s limit and was terminated: {cmd_str}\n",
                timeout_dur.as_secs()
            );
            stderr.extend_from_slice(tmo_msg.as_bytes());
            Ok(CommandRunResult {
                passed: false,
                exit_code: 124,
                stdout,
                stderr,
                timed_out: true,
            })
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
    combined_raw.push_str(&format!("$ {cmd_str}\n"));
    let target_prefix = canon_target_dir.to_string_lossy();
    let snap_prefix = snap_path.to_string_lossy();
    if !run_out.stderr.is_empty() {
        let stderr_clean = String::from_utf8_lossy(&run_out.stderr)
            .replace(target_prefix.as_ref(), "<olem-verify-cache>")
            .replace(snap_prefix.as_ref(), "<verified-workspace-snapshot>");
        combined_raw.push_str(&stderr_clean);
        if !combined_raw.ends_with('\n') {
            combined_raw.push('\n');
        }
    }
    if !run_out.stdout.is_empty() {
        let stdout_clean = String::from_utf8_lossy(&run_out.stdout)
            .replace(target_prefix.as_ref(), "<olem-verify-cache>")
            .replace(snap_prefix.as_ref(), "<verified-workspace-snapshot>");
        combined_raw.push_str(&stdout_clean);
        if !combined_raw.ends_with('\n') {
            combined_raw.push('\n');
        }
    }
}

fn strip_ansi_escapes(line: &str) -> String {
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
    out
}

fn parse_node_test_count(raw_output: &str) -> Option<usize> {
    let mut node_runner_total = 0usize;
    let mut saw_node_runner = false;
    let mut saw_tap_empty = false;
    let mut mocha_passing: Option<usize> = None;
    let mut mocha_failing: usize = 0;

    for raw_line in raw_output.lines() {
        let cleaned = strip_ansi_escapes(raw_line);
        let t = cleaned.trim();

        // 1. Node built-in `node --test` TAP (`# tests N`) and spec (`ℹ tests N` / `i tests N`) summaries
        for prefix in ["# tests ", "ℹ tests ", "i tests "] {
            if let Some(rest) = t.strip_prefix(prefix)
                && let Some(num_tok) = rest.split_whitespace().next()
                && let Ok(n) = num_tok.parse::<usize>()
            {
                saw_node_runner = true;
                node_runner_total += n;
            }
        }
        if t == "1..0" {
            saw_tap_empty = true;
        }

        // 2. Vitest / Jest empty suite markers
        if t.contains("No tests found") || t.contains("No test files found") {
            return Some(0);
        }

        // 3. Jest (`Tests: 3 passed, 3 total`) & Vitest (`Tests  3 passed (3)`)
        if let Some(rest) = t
            .strip_prefix("Tests:")
            .or_else(|| t.strip_prefix("Tests  "))
        {
            let toks: Vec<&str> = rest
                .split(|c: char| c.is_whitespace() || c == ',')
                .filter(|s| !s.is_empty())
                .collect();
            for win in toks.windows(2) {
                if win[1] == "total"
                    && let Ok(n) = win[0].parse::<usize>()
                {
                    return Some(n);
                }
            }
            let mut passed = 0usize;
            let mut failed = 0usize;
            let mut saw_pf = false;
            for win in toks.windows(2) {
                if win[1] == "passed" {
                    if let Ok(n) = win[0].parse::<usize>() {
                        passed += n;
                        saw_pf = true;
                    }
                } else if win[1] == "failed"
                    && let Ok(n) = win[0].parse::<usize>()
                {
                    failed += n;
                    saw_pf = true;
                }
            }
            if saw_pf {
                return Some(passed + failed);
            }
            if let Some(paren_start) = rest.rfind('(')
                && let Some(paren_end) = rest[paren_start + 1..].find(')')
                && let Ok(n) = rest[paren_start + 1..paren_start + 1 + paren_end]
                    .trim()
                    .parse::<usize>()
            {
                return Some(n);
            }
        }

        // 4. Mocha (`0 passing (1ms)`, `3 passing (5ms)`, `1 failing`)
        let m_toks: Vec<&str> = t.split_whitespace().collect();
        if m_toks.len() >= 2 && m_toks[1] == "passing" {
            if let Ok(n) = m_toks[0].parse::<usize>() {
                mocha_passing = Some(n);
            }
        } else if m_toks.len() >= 2
            && m_toks[1] == "failing"
            && let Ok(n) = m_toks[0].parse::<usize>()
        {
            mocha_failing = n;
        }
    }

    if saw_node_runner {
        return Some(node_runner_total);
    }
    if saw_tap_empty {
        return Some(0);
    }
    if let Some(p) = mocha_passing {
        return Some(p + mocha_failing);
    }
    None
}

fn parse_pytest_test_count(raw_output: &str) -> Option<usize> {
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
        let mut total = 0usize;
        let mut saw_any = false;
        for win in toks.windows(2) {
            if matches!(
                win[1],
                "passed" | "failed" | "error" | "errors" | "xfailed" | "xpassed"
            ) && let Ok(n) = win[0].parse::<usize>()
            {
                total += n;
                saw_any = true;
            }
        }
        if saw_any {
            return Some(total);
        }
    }
    None
}

fn parse_executed_test_count(toolchain: &str, raw_output: &str) -> Option<usize> {
    match toolchain {
        "cargo" => {
            // Parse Cargo's `test result: ok. X passed; Y failed; ...` lines (unit, integration, and doctests)
            let mut saw_test_runner = false;
            let mut total_ran = 0usize;
            for line in raw_output.lines() {
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix("test result:") {
                    saw_test_runner = true;
                    let mut passed = 0usize;
                    let mut failed = 0usize;
                    for part in rest.split(';') {
                        let toks: Vec<&str> = part.split_whitespace().collect();
                        for win in toks.windows(2) {
                            if win[1] == "passed" {
                                passed = win[0].parse::<usize>().unwrap_or(0);
                            } else if win[1] == "failed" {
                                failed = win[0].parse::<usize>().unwrap_or(0);
                            }
                        }
                    }
                    total_ran += passed + failed;
                }
            }
            if saw_test_runner {
                Some(total_ran)
            } else {
                None
            }
        }
        "node" => parse_node_test_count(raw_output),
        "pytest" => parse_pytest_test_count(raw_output),
        "go" => parse_go_test_count(raw_output),
        _ => None,
    }
}

fn plan_node_verify(snap_path: &Path, req: &VerifyRequest) -> VerifyPlan {
    let pkg_json = fs::read_to_string(snap_path.join("package.json"))
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok());
    let test_script = pkg_json
        .as_ref()
        .and_then(|v| v.get("scripts"))
        .and_then(|s| s.get("test"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains("no test specified"));

    let (cmd, rationale) = if test_script.is_some() {
        (
            "npm test".to_string(),
            "detected package.json scripts.test; running npm test with CI=true".to_string(),
        )
    } else {
        (
            "node --test".to_string(),
            "detected package.json without custom scripts.test; running built-in `node --test`"
                .to_string(),
        )
    };
    let uncovered = if req.scope == VerifyScope::Affected {
        vec![format!(
            "node toolchain ran full `{cmd}` (no isolated test mapping)"
        )]
    } else {
        vec![]
    };
    VerifyPlan {
        toolchain: "node".to_string(),
        commands: vec![cmd],
        fallback_commands: vec![],
        selection_rationale: rationale,
        uncovered_scope: uncovered,
    }
}

struct VerifyPlan {
    toolchain: String,
    commands: Vec<String>,
    fallback_commands: Vec<String>,
    selection_rationale: String,
    uncovered_scope: Vec<String>,
}

#[derive(Debug, Clone)]
struct CargoPkgMeta {
    name: String,
    pkg_dir: PathBuf,
    rel_dir: String,
    has_lib: bool,
    lib_src_rel: Option<String>,
    has_doctests: bool,
    bins: Vec<(String, String)>,
    integration_tests: Vec<(String, PathBuf)>,
    deps: BTreeSet<String>,
}

fn pkg_has_any_doctest_source(pkg_dir: &Path, lib_src_rel: Option<&str>) -> bool {
    fn dir_has_doctest(dir: &Path, budget: &mut usize) -> bool {
        if *budget == 0 {
            return true;
        }
        let Ok(rd) = fs::read_dir(dir) else {
            return false;
        };
        for entry in rd.flatten() {
            if *budget == 0 {
                return true;
            }
            let p = entry.path();
            let name = entry.file_name();
            let name_s = name.to_string_lossy();
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_dir() {
                if matches!(
                    name_s.as_ref(),
                    "target" | "tests" | "benches" | "examples" | ".git" | "node_modules"
                ) {
                    continue;
                }
                if dir_has_doctest(&p, budget) {
                    return true;
                }
            } else if ft.is_file() && name_s.ends_with(".rs") {
                *budget = budget.saturating_sub(1);
                let Ok(bytes) = fs::read(&p) else {
                    return true;
                };
                let Ok(text) = std::str::from_utf8(&bytes) else {
                    return true;
                };
                if text.contains("#[doc") {
                    return true;
                }
                if text.contains("```")
                    && (text.contains("///")
                        || text.contains("//!")
                        || text.contains("/**")
                        || text.contains("/*!"))
                {
                    return true;
                }
            }
        }
        false
    }

    let scan_root = lib_src_rel
        .and_then(|rel| Path::new(rel).parent())
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| pkg_dir.join(p))
        .unwrap_or_else(|| {
            let src = pkg_dir.join("src");
            if src.is_dir() {
                src
            } else {
                pkg_dir.to_path_buf()
            }
        });
    let mut file_budget = 256usize;
    dir_has_doctest(&scan_root, &mut file_budget)
}

fn discover_cargo_workspace_packages(snap_path: &Path) -> Vec<CargoPkgMeta> {
    let meta_out = Command::new("cargo")
        .args([
            "metadata",
            "--no-deps",
            "--format-version",
            "1",
            "--offline",
        ])
        .current_dir(snap_path)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .or_else(|| {
            Command::new("cargo")
                .args(["metadata", "--no-deps", "--format-version", "1"])
                .current_dir(snap_path)
                .output()
                .ok()
                .filter(|o| o.status.success())
        });

    let Some(output) = meta_out else {
        return fallback_single_pkg_meta(snap_path);
    };
    let Ok(json) = serde_json::from_slice::<Value>(&output.stdout) else {
        return fallback_single_pkg_meta(snap_path);
    };
    let Some(pkgs) = json.get("packages").and_then(Value::as_array) else {
        return fallback_single_pkg_meta(snap_path);
    };

    let mut result = Vec::new();
    for p in pkgs {
        let Some(name) = p.get("name").and_then(Value::as_str) else {
            continue;
        };
        let Some(manifest_str) = p.get("manifest_path").and_then(Value::as_str) else {
            continue;
        };
        let manifest_p = PathBuf::from(manifest_str);
        let Some(raw_pkg_dir) = manifest_p.parent() else {
            continue;
        };
        let pkg_dir = fs::canonicalize(raw_pkg_dir).unwrap_or_else(|_| raw_pkg_dir.to_path_buf());
        let rel_dir = pkg_dir
            .strip_prefix(snap_path)
            .map(|r| r.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();

        let mut has_lib = false;
        let mut lib_src_rel: Option<String> = None;
        let mut has_doctests = false;
        let mut bins = Vec::new();
        let mut integration_tests = Vec::new();

        if let Some(targets) = p.get("targets").and_then(Value::as_array) {
            for t in targets {
                let t_name = t.get("name").and_then(Value::as_str).unwrap_or("");
                let src_path = t
                    .get("src_path")
                    .and_then(Value::as_str)
                    .map(PathBuf::from)
                    .unwrap_or_default();
                let canon_src = fs::canonicalize(&src_path).unwrap_or_else(|_| src_path.clone());
                let kinds: Vec<&str> = t
                    .get("kind")
                    .and_then(Value::as_array)
                    .map(|arr| arr.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();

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
                    let supports_doc = kinds
                        .iter()
                        .any(|k| matches!(*k, "lib" | "rlib" | "proc-macro"));
                    let doctest_enabled = t.get("doctest").and_then(Value::as_bool).unwrap_or(true);
                    if supports_doc
                        && doctest_enabled
                        && pkg_has_any_doctest_source(&pkg_dir, lib_src_rel.as_deref())
                    {
                        has_doctests = true;
                    }
                }
                if kinds.contains(&"bin") {
                    let rel_src = canon_src
                        .strip_prefix(&pkg_dir)
                        .map(|r| r.to_string_lossy().replace('\\', "/"))
                        .unwrap_or_else(|_| "src/main.rs".to_string());
                    bins.push((t_name.to_string(), rel_src));
                }
                if kinds.contains(&"test") {
                    integration_tests.push((t_name.to_string(), canon_src));
                }
            }
        }

        let mut deps = BTreeSet::new();
        if let Some(dep_arr) = p.get("dependencies").and_then(Value::as_array) {
            for d in dep_arr {
                if let Some(dn) = d.get("name").and_then(Value::as_str) {
                    deps.insert(dn.to_string());
                }
            }
        }

        result.push(CargoPkgMeta {
            name: name.to_string(),
            pkg_dir,
            rel_dir,
            has_lib,
            lib_src_rel,
            has_doctests,
            bins,
            integration_tests,
            deps,
        });
    }

    if result.is_empty() {
        fallback_single_pkg_meta(snap_path)
    } else {
        result
    }
}

fn fallback_single_pkg_meta(snap_path: &Path) -> Vec<CargoPkgMeta> {
    let mut integration_tests = Vec::new();
    let tests_dir = snap_path.join("tests");
    if let Ok(entries) = fs::read_dir(&tests_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) == Some("rs")
                && let Some(stem) = p.file_stem().and_then(|s| s.to_str())
            {
                integration_tests.push((stem.to_string(), p));
            }
        }
    }
    let mut explicit_lib_path: Option<String> = None;
    if let Ok(manifest_txt) = fs::read_to_string(snap_path.join("Cargo.toml")) {
        let mut in_lib = false;
        for raw_line in manifest_txt.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.starts_with('[') && line.ends_with(']') {
                in_lib = line == "[lib]";
                continue;
            }
            if in_lib
                && let Some((k, v)) = line.split_once('=')
                && k.trim() == "path"
            {
                let cleaned = v
                    .trim()
                    .trim_matches('"')
                    .trim_matches('\'')
                    .replace('\\', "/");
                if !cleaned.is_empty() {
                    explicit_lib_path = Some(cleaned);
                }
            }
        }
    }
    let lib_candidate = explicit_lib_path.unwrap_or_else(|| "src/lib.rs".to_string());
    let has_lib = snap_path.join(&lib_candidate).exists();
    vec![CargoPkgMeta {
        name: String::new(),
        pkg_dir: snap_path.to_path_buf(),
        rel_dir: String::new(),
        has_lib,
        lib_src_rel: has_lib.then_some(lib_candidate),
        has_doctests: has_lib,
        bins: if snap_path.join("src/main.rs").exists() {
            vec![("main".to_string(), "src/main.rs".to_string())]
        } else {
            vec![]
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
    let entry_rel = lib_src_rel.unwrap_or("src/lib.rs");
    let entry_file = pkg_dir.join(entry_rel);
    let root_dir = entry_file
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| pkg_dir.join("src"));
    let mut candidates = vec![entry_file];
    if mod_segments.len() > 1 {
        let mut cur = root_dir;
        for seg in &mod_segments[..mod_segments.len() - 1] {
            cur = cur.join(seg);
            candidates.push(cur.join("mod.rs"));
            candidates.push(cur.with_extension("rs"));
        }
    }
    for entry_file in candidates {
        let Ok(src) = fs::read_to_string(&entry_file) else {
            continue;
        };
        for line in src.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") {
                continue;
            }
            if (trimmed.contains("pub use ") || trimmed.contains("pub(crate) use "))
                && (trimmed.contains(first_seg) || trimmed.contains('*'))
            {
                return true;
            }
        }
    }
    false
}

fn extract_file_symbol_identifiers(abs_file: &Path) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let Ok(bytes) = fs::read(abs_file) else {
        return out;
    };
    let dec = DecodedFile::from_bytes(&bytes);
    let outline = extract_outline("", GrammarId::Rust, &dec.text);
    for sym in outline.symbols {
        if sym.kind == "impl" {
            continue;
        }
        if let Some(short) = sym.name.rsplit("::").next()
            && short.len() >= 2
            && short != "tests"
            && short != "new"
        {
            out.insert(short.to_string());
        }
    }
    out
}

fn workspace_full_cargo_commands(pkgs: &[CargoPkgMeta]) -> Vec<String> {
    let mut cmds = vec!["cargo test --workspace --all-targets --no-fail-fast".to_string()];
    let doctest_pkgs: Vec<&CargoPkgMeta> = pkgs.iter().filter(|p| p.has_doctests).collect();
    if !doctest_pkgs.is_empty() {
        if doctest_pkgs.len() == 1 && doctest_pkgs[0].name.is_empty() {
            cmds.push("cargo test --doc".to_string());
        } else if doctest_pkgs.len() == pkgs.len() {
            cmds.push("cargo test --workspace --doc".to_string());
        } else {
            let flags: Vec<String> = doctest_pkgs
                .iter()
                .filter(|p| !p.name.is_empty())
                .map(|p| format!("-p {}", p.name))
                .collect();
            if flags.is_empty() {
                cmds.push("cargo test --doc".to_string());
            } else {
                cmds.push(format!("cargo test {} --doc", flags.join(" ")));
            }
        }
    }
    cmds
}

fn plan_cargo_verify(orig_root: &Path, snap_path: &Path, req: &VerifyRequest) -> VerifyPlan {
    let pkgs = discover_cargo_workspace_packages(snap_path);

    if req.scope == VerifyScope::Full {
        return VerifyPlan {
            toolchain: "cargo".to_string(),
            commands: workspace_full_cargo_commands(&pkgs),
            fallback_commands: vec![],
            selection_rationale: "full verification scope requested (including enabled doctests)"
                .to_string(),
            uncovered_scope: vec![],
        };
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
        return VerifyPlan {
            toolchain: "cargo".to_string(),
            commands: workspace_full_cargo_commands(&pkgs),
            fallback_commands: vec![],
            selection_rationale:
                "no changed files detected; running full workspace test suite (including enabled doctests)"
                    .to_string(),
            uncovered_scope: vec![],
        };
    }

    // Root workspace lockfile or virtual Cargo.toml affects entire workspace
    let has_root_pkg = pkgs.iter().any(|p| p.rel_dir.is_empty());
    let workspace_wide_edit = changed.iter().any(|p| {
        p == "Cargo.lock"
            || p.starts_with(".cargo/")
            || (p == "Cargo.toml" && (!has_root_pkg || pkgs.len() > 1))
    });
    if workspace_wide_edit {
        return VerifyPlan {
            toolchain: "cargo".to_string(),
            commands: workspace_full_cargo_commands(&pkgs),
            fallback_commands: vec![],
            selection_rationale: format!(
                "workspace manifest/config modified ({}); escalated to full workspace suite",
                changed.join(", ")
            ),
            uncovered_scope: vec![],
        };
    }

    // Map each changed file to its most specific owning Cargo package
    let mut pkg_changes: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    let mut unmapped_files = Vec::new();

    for file in &changed {
        let mut best: Option<(usize, usize)> = None;
        for (idx, pkg) in pkgs.iter().enumerate() {
            if pkg.rel_dir.is_empty() {
                if best.is_none() {
                    best = Some((idx, 0));
                }
            } else if file == &pkg.rel_dir
                || file
                    .strip_prefix(&pkg.rel_dir)
                    .is_some_and(|rest| rest.starts_with('/'))
            {
                let len = pkg.rel_dir.len();
                if best.is_none_or(|(_, b_len)| len > b_len) {
                    best = Some((idx, len));
                }
            }
        }
        if let Some((idx, _)) = best {
            let rel_in_pkg = if pkgs[idx].rel_dir.is_empty() {
                file.clone()
            } else {
                file.strip_prefix(&pkgs[idx].rel_dir)
                    .unwrap_or(file)
                    .trim_start_matches('/')
                    .to_string()
            };
            pkg_changes.entry(idx).or_default().push(rel_in_pkg);
        } else {
            unmapped_files.push(file.clone());
        }
    }

    if pkg_changes.is_empty() {
        return VerifyPlan {
            toolchain: "cargo".to_string(),
            commands: workspace_full_cargo_commands(&pkgs),
            fallback_commands: vec![],
            selection_rationale: format!(
                "changed files ({}) outside isolated package scopes; running full workspace suite",
                unmapped_files.join(", ")
            ),
            uncovered_scope: vec![],
        };
    }

    let mut commands = Vec::new();
    let mut fallback_commands = Vec::new();
    let mut uncovered = Vec::new();
    let mut rationale_parts = Vec::new();

    // Compute FULL transitive reverse-dependency closure via BFS over workspace packages
    // so multi-hop chains (`corelib -> adapter -> client`) are never silently skipped!
    let mut rev_adj: HashMap<&str, Vec<usize>> = HashMap::new();
    for (idx, pkg) in pkgs.iter().enumerate() {
        for dep_name in &pkg.deps {
            rev_adj.entry(dep_name.as_str()).or_default().push(idx);
        }
    }
    let mut reverse_dep_pkgs = BTreeSet::new();
    let mut bfs: VecDeque<usize> = VecDeque::new();
    let mut visited: BTreeSet<usize> = BTreeSet::new();
    for &pkg_idx in pkg_changes.keys() {
        if !pkgs[pkg_idx].name.is_empty() && pkgs[pkg_idx].has_lib && visited.insert(pkg_idx) {
            bfs.push_back(pkg_idx);
        }
    }
    while let Some(cur_idx) = bfs.pop_front() {
        let cur_name = pkgs[cur_idx].name.as_str();
        if let Some(dependents) = rev_adj.get(cur_name) {
            for &dep_idx in dependents {
                if !pkg_changes.contains_key(&dep_idx) {
                    reverse_dep_pkgs.insert(dep_idx);
                }
                if pkgs[dep_idx].has_lib && visited.insert(dep_idx) {
                    bfs.push_back(dep_idx);
                }
            }
        }
    }

    for (&pkg_idx, rel_files) in &pkg_changes {
        let pkg = &pkgs[pkg_idx];
        let pkg_flag = if pkg.name.is_empty() {
            String::new()
        } else {
            format!(" -p {}", pkg.name)
        };
        let pkg_label = if pkg.name.is_empty() {
            "<root>".to_string()
        } else {
            pkg.name.clone()
        };

        let needs_pkg_full = rel_files.iter().any(|p| {
            p == "Cargo.toml"
                || p == "build.rs"
                || p == "src/lib.rs"
                || pkg.lib_src_rel.as_deref() == Some(p.as_str())
                || p.ends_with("/types.rs")
                || p == "src/types.rs"
                || p.ends_with("/models.rs")
                || p == "src/models.rs"
        });

        if needs_pkg_full {
            commands.push(format!("cargo test{pkg_flag} --all-targets --no-fail-fast"));
            if pkg.has_doctests {
                commands.push(format!("cargo test{pkg_flag} --doc"));
            }
            rationale_parts.push(format!("{pkg_label}: full package (--all-targets)"));
            continue;
        }

        let mut lib_filters = BTreeSet::new();
        let mut selected_bins = BTreeSet::new();
        let mut selected_int_tests = BTreeSet::new();
        let mut candidate_symbols = BTreeSet::new();
        let mut module_stems = BTreeSet::new();
        let mut any_reexported = false;
        let mut has_unclassified_file = false;

        for rel in rel_files {
            if let Some(rest) = rel.strip_prefix("tests/") {
                let seg = rest.split('/').next().unwrap_or(rest);
                let stem = Path::new(seg)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or(seg);
                selected_int_tests.insert(stem.to_string());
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
                    has_unclassified_file = true;
                }
                continue;
            }

            let lib_dir_prefix: Option<String> = pkg.lib_src_rel.as_deref().map(|lr| {
                lr.rsplit_once('/')
                    .map(|(d, _)| format!("{d}/"))
                    .unwrap_or_default()
            });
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
                    has_unclassified_file = true;
                } else {
                    let filter = segs.join("::");
                    if let Some(last) = segs.last() {
                        module_stems.insert(last.clone());
                    }
                    lib_filters.insert(filter);
                    if module_reexported_in_entry(&pkg.pkg_dir, pkg.lib_src_rel.as_deref(), &segs) {
                        any_reexported = true;
                    }
                    candidate_symbols
                        .extend(extract_file_symbol_identifiers(&pkg.pkg_dir.join(rel)));
                }
            } else {
                has_unclassified_file = true;
            }
        }

        if has_unclassified_file
            || (lib_filters.is_empty() && selected_bins.is_empty() && selected_int_tests.is_empty())
        {
            commands.push(format!("cargo test{pkg_flag} --all-targets --no-fail-fast"));
            if pkg.has_doctests {
                commands.push(format!("cargo test{pkg_flag} --doc"));
            }
            rationale_parts.push(format!(
                "{pkg_label}: fallback full package (--all-targets)"
            ));
            continue;
        }

        // Select integration tests referencing modified module stems, exported symbols, or crate re-exports!
        for (test_name, test_abs_path) in &pkg.integration_tests {
            if any_reexported {
                selected_int_tests.insert(test_name.clone());
                continue;
            }
            if let Ok(src) = fs::read_to_string(test_abs_path) {
                let hits_stem = module_stems.iter().any(|stem| src.contains(stem));
                let hits_sym = candidate_symbols.iter().any(|sym| src.contains(sym));
                if hits_stem || hits_sym {
                    selected_int_tests.insert(test_name.clone());
                }
            }
        }

        commands.push(format!("cargo check{pkg_flag} --all-targets"));
        if pkg.has_lib {
            for filt in &lib_filters {
                commands.push(format!("cargo test{pkg_flag} --lib {filt}"));
            }
        } else if !lib_filters.is_empty() && !pkg.bins.is_empty() {
            for (b_name, _) in &pkg.bins {
                selected_bins.insert(b_name.clone());
            }
        }
        for bin_name in &selected_bins {
            commands.push(format!("cargo test{pkg_flag} --bin {bin_name}"));
        }
        for test_name in &selected_int_tests {
            commands.push(format!("cargo test{pkg_flag} --test {test_name}"));
        }

        fallback_commands.push(format!("cargo test{pkg_flag} --all-targets --no-fail-fast"));
        if pkg.has_doctests {
            fallback_commands.push(format!("cargo test{pkg_flag} --doc"));
        }

        for (test_name, _) in &pkg.integration_tests {
            if !selected_int_tests.contains(test_name) {
                let prefix = if pkg.rel_dir.is_empty() {
                    String::new()
                } else {
                    format!("{}/", pkg.rel_dir)
                };
                uncovered.push(format!("integration test `{prefix}tests/{test_name}.rs`"));
            }
        }
        uncovered.push(format!(
            "unrelated unit/doc tests in package `{pkg_label}` outside [{}] (run scope=\"full\" for complete coverage)",
            lib_filters.iter().cloned().collect::<Vec<_>>().join(", ")
        ));

        rationale_parts.push(format!(
            "{pkg_label}: lib=[{}], bins=[{}], int_tests=[{}]{}",
            lib_filters.into_iter().collect::<Vec<_>>().join(", "),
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

    // Run all transitive reverse-dependent workspace crates in batched Cargo invocations!
    let rev_dep_list: Vec<&CargoPkgMeta> = reverse_dep_pkgs
        .into_iter()
        .filter(|idx| !pkg_changes.contains_key(idx))
        .map(|idx| &pkgs[idx])
        .filter(|p| !p.name.is_empty())
        .collect();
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
        let names: Vec<&str> = rev_dep_list.iter().map(|p| p.name.as_str()).collect();
        rationale_parts.push(format!(
            "transitive reverse-dependents: [{}]",
            names.join(", ")
        ));
    }

    // Deduplicate preserving execution order
    let mut seen = BTreeSet::new();
    commands.retain(|c| seen.insert(c.clone()));

    VerifyPlan {
        toolchain: "cargo".to_string(),
        commands,
        fallback_commands,
        selection_rationale: format!(
            "selected affected targets from [{}]: {}",
            changed.join(", "),
            rationale_parts.join("; ")
        ),
        uncovered_scope: uncovered,
    }
}

fn detect_git_changed_files(root: &Path) -> Vec<String> {
    let Ok(output) = Command::new("git")
        .args(["status", "--porcelain"])
        .current_dir(root)
        .output()
    else {
        return vec![];
    };
    if !output.status.success() {
        return vec![];
    }
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            if line.len() > 3 {
                Some(line[3..].trim().to_string())
            } else {
                None
            }
        })
        .collect()
}

fn hash_file_streaming(path: &Path) -> Result<String> {
    let mut f = fs::File::open(path)
        .with_context(|| format!("failed to open '{}' for hashing", path.display()))?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn is_critical_verify_path(rel_norm: &str, explicit_expected_paths: &[String]) -> bool {
    if explicit_expected_paths
        .iter()
        .any(|p| p.replace('\\', "/") == rel_norm)
    {
        return true;
    }
    if matches!(
        rel_norm,
        "Cargo.toml" | "Cargo.lock" | "package.json" | "pyproject.toml" | "go.mod" | "Makefile"
    ) {
        return true;
    }
    rel_norm.starts_with("src/")
        || rel_norm.starts_with("crates/")
        || rel_norm.starts_with("tests/")
        || rel_norm.starts_with("benches/")
        || rel_norm.starts_with("examples/")
        || rel_norm.starts_with("lib/")
        || rel_norm.starts_with("pkg/")
        || rel_norm.starts_with("cmd/")
        || rel_norm.starts_with("app/")
}

fn is_permission_denied_err(err: &anyhow::Error) -> bool {
    if err.chain().any(|e| {
        e.downcast_ref::<std::io::Error>()
            .is_some_and(|ioe| ioe.kind() == std::io::ErrorKind::PermissionDenied)
    }) {
        return true;
    }
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("permission denied") || msg.contains("os error 13")
}

fn file_mode_fingerprint(path: &Path) -> Result<u32> {
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("failed to stat '{}' for mode fingerprint", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        Ok(meta.permissions().mode() & 0o7777)
    }
    #[cfg(not(unix))]
    {
        Ok(u32::from(meta.permissions().readonly()))
    }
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
            dir_modes.insert(parent.to_string(), mode);
        }
        cur = parent;
    }
}

fn compute_manifest_snapshot_id(
    file_hashes: &BTreeMap<String, String>,
    file_modes: &BTreeMap<String, u32>,
    dir_modes: &BTreeMap<String, u32>,
    symlink_targets: &BTreeMap<String, String>,
) -> String {
    let mut manifest_hasher = blake3::Hasher::new();
    for (rel, h) in file_hashes {
        manifest_hasher.update(rel.as_bytes());
        manifest_hasher.update(&[0]);
        manifest_hasher.update(h.as_bytes());
        manifest_hasher.update(&[0]);
        let mode = file_modes.get(rel).copied().unwrap_or(0);
        manifest_hasher.update(b"mode:");
        manifest_hasher.update(&mode.to_le_bytes());
        manifest_hasher.update(&[0]);
    }
    for (rel, mode) in dir_modes {
        manifest_hasher.update(b"dir:");
        manifest_hasher.update(rel.as_bytes());
        manifest_hasher.update(&[0]);
        manifest_hasher.update(&mode.to_le_bytes());
        manifest_hasher.update(&[0]);
    }
    for (rel, target) in symlink_targets {
        manifest_hasher.update(b"sym:");
        manifest_hasher.update(rel.as_bytes());
        manifest_hasher.update(&[0]);
        manifest_hasher.update(target.as_bytes());
        manifest_hasher.update(&[0]);
    }
    let full_id = manifest_hasher.finalize().to_hex().to_string();
    format!("snap-{}", &full_id[..16])
}

/// Returns `true` strictly for Olem's own transient atomic-edit and rollback staging files
/// (`.olem-tmp-<32-lowercase-hex>` and `.olem-rb-<32-lowercase-hex>`), never matching
/// directories or project configuration files such as `.olem.toml` or `.olem-tmp.js`.
pub fn is_olem_transient_staging_file(name: &str, is_dir: bool) -> bool {
    if is_dir {
        return false;
    }
    name.strip_prefix(".olem-tmp-")
        .or_else(|| name.strip_prefix(".olem-rb-"))
        .is_some_and(|rest| {
            rest.len() == 32
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        })
}

#[derive(Default)]
struct TrackedStagingPaths {
    abs_paths: Arc<HashSet<PathBuf>>,
    rel_paths: Vec<String>,
}

fn record_tracked_staging_candidate(
    canon_wt: &Path,
    canon_root: &Path,
    rel_bytes: &[u8],
    abs_set: &mut HashSet<PathBuf>,
    rel_paths: &mut Vec<String>,
) {
    let base_bytes = rel_bytes.rsplit(|&b| b == b'/').next().unwrap_or(rel_bytes);
    let possible = (base_bytes.len() == 42 && base_bytes.starts_with(b".olem-tmp-"))
        || (base_bytes.len() == 41 && base_bytes.starts_with(b".olem-rb-"));
    if !possible {
        return;
    }
    let (Ok(rel_str), Ok(base_str)) = (
        std::str::from_utf8(rel_bytes),
        std::str::from_utf8(base_bytes),
    ) else {
        return;
    };
    if !is_olem_transient_staging_file(base_str, false) {
        return;
    }
    let abs = canon_wt.join(rel_str);
    if let Ok(sub_rel) = abs.strip_prefix(canon_root) {
        let norm = sub_rel.to_string_lossy().replace('\\', "/");
        if abs_set.insert(abs) {
            rel_paths.push(norm);
        }
    }
}

/// Batch-loads any Git-tracked files whose basename matches Olem's transient staging naming
/// pattern (`.olem-tmp-<32hex>` / `.olem-rb-<32hex>`), reading `.git/index` in-memory via `gix`
/// (with a single-call `git ls-files -z` fallback if an index extension cannot be parsed) so
/// tracked test fixtures are preserved identically in snapshots and `input_snapshot_id`.
fn collect_git_tracked_staging_paths(canon_root: &Path) -> TrackedStagingPaths {
    let Some(repo) = olem_proto::discover_gix_repo(canon_root) else {
        return TrackedStagingPaths::default();
    };
    let Some(wt_dir) = repo.workdir() else {
        return TrackedStagingPaths::default();
    };
    let canon_wt = fs::canonicalize(wt_dir).unwrap_or_else(|_| wt_dir.to_path_buf());
    if !repo.index_path().exists() {
        return TrackedStagingPaths::default();
    }
    let mut abs_set = HashSet::new();
    let mut rel_paths = Vec::new();
    if let Ok(index) = repo.open_index() {
        for entry in index.entries() {
            if entry.flags.contains(gix::index::entry::Flags::REMOVE) {
                continue;
            }
            let rel_bstr = entry.path(&index);
            record_tracked_staging_candidate(
                &canon_wt,
                canon_root,
                rel_bstr.as_ref(),
                &mut abs_set,
                &mut rel_paths,
            );
        }
        rel_paths.sort();
        return TrackedStagingPaths {
            abs_paths: Arc::new(abs_set),
            rel_paths,
        };
    }
    if let Ok(proc_out) = Command::new("git")
        .args(["ls-files", "-z"])
        .current_dir(&canon_wt)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        && proc_out.status.success()
    {
        for raw in proc_out.stdout.split(|&b| b == 0) {
            if !raw.is_empty() {
                record_tracked_staging_candidate(
                    &canon_wt,
                    canon_root,
                    raw,
                    &mut abs_set,
                    &mut rel_paths,
                );
            }
        }
        rel_paths.sort();
    }
    TrackedStagingPaths {
        abs_paths: Arc::new(abs_set),
        rel_paths,
    }
}

fn build_verify_snapshot_walker(
    canon_root: &Path,
    tracked_staging: Arc<HashSet<PathBuf>>,
) -> WalkBuilder {
    let mut walker = WalkBuilder::new(canon_root);
    walker
        .hidden(false)
        .require_git(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .filter_entry(move |entry| {
            let name = entry.file_name().to_string_lossy();
            if matches!(
                name.as_ref(),
                ".git" | "target" | "node_modules" | ".olem-data" | ".agents" | ".claude"
            ) {
                return false;
            }
            let is_dir = entry.file_type().is_some_and(|ft| ft.is_dir());
            if is_olem_transient_staging_file(name.as_ref(), is_dir)
                && !tracked_staging.contains(entry.path())
            {
                return false;
            }
            true
        });
    walker
}

/// Computes the exact verification `input_snapshot_id` for `source_root` without cloning files
/// into a temporary snapshot directory. Uses identical walk, directory-mode, symlink, and
/// `explicit_expected_paths` rules as `create_frozen_snapshot` so reused verification reports
/// invalidate whenever any test, config, dependency source, or file/directory permission changes.
pub fn compute_input_snapshot_id(
    source_root: &Path,
    explicit_expected_paths: &[String],
) -> Result<String> {
    let canon_root = fs::canonicalize(source_root).unwrap_or_else(|_| source_root.to_path_buf());
    let tracked_staging = collect_git_tracked_staging_paths(&canon_root);
    let walker = build_verify_snapshot_walker(&canon_root, Arc::clone(&tracked_staging.abs_paths));

    let mut file_hashes = BTreeMap::new();
    let mut file_modes = BTreeMap::new();
    let mut dir_modes = BTreeMap::new();
    let mut symlink_targets = BTreeMap::new();

    for entry in walker.build().flatten() {
        let src = entry.path();
        if src == canon_root {
            continue;
        }
        let Ok(rel) = src.strip_prefix(&canon_root) else {
            continue;
        };
        let Some(ft) = entry.file_type() else {
            continue;
        };

        if ft.is_dir() {
            let rel_norm = rel.to_string_lossy().replace('\\', "/");
            match file_mode_fingerprint(src) {
                Ok(mode) => {
                    dir_modes.insert(rel_norm, mode);
                }
                Err(err)
                    if is_permission_denied_err(&err)
                        && !is_critical_verify_path(&rel_norm, explicit_expected_paths) =>
                {
                    continue;
                }
                Err(err) => return Err(err),
            }
        } else if ft.is_symlink() {
            if let Ok(link_target) = fs::read_link(src) {
                let rel_norm = rel.to_string_lossy().replace('\\', "/");
                symlink_targets.insert(rel_norm, link_target.to_string_lossy().to_string());
            }
        } else if ft.is_file() {
            let rel_norm = rel.to_string_lossy().replace('\\', "/");
            match hash_file_streaming(src).and_then(|hash| Ok((hash, file_mode_fingerprint(src)?)))
            {
                Ok((hash, mode)) => {
                    file_modes.insert(rel_norm.clone(), mode);
                    file_hashes.insert(rel_norm, hash);
                }
                Err(err)
                    if is_permission_denied_err(&err)
                        && !is_critical_verify_path(&rel_norm, explicit_expected_paths) =>
                {
                    continue;
                }
                Err(err) => return Err(err),
            }
        }
    }

    for rel_str in explicit_expected_paths
        .iter()
        .chain(tracked_staging.rel_paths.iter())
    {
        let norm = rel_str.replace('\\', "/");
        if file_hashes.contains_key(&norm) {
            continue;
        }
        let cand = canon_root.join(&norm);
        if let Ok(canon_cand) = fs::canonicalize(&cand)
            && canon_cand.starts_with(&canon_root)
            && canon_cand.is_file()
            && !is_sensitive_path(&canon_cand)
        {
            let hash = hash_file_streaming(&canon_cand)?;
            let mode = file_mode_fingerprint(&canon_cand)?;
            record_ancestor_dir_modes(&canon_root, &norm, &mut dir_modes);
            file_modes.insert(norm.clone(), mode);
            file_hashes.insert(norm, hash);
        }
    }

    Ok(compute_manifest_snapshot_id(
        &file_hashes,
        &file_modes,
        &dir_modes,
        &symlink_targets,
    ))
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct ManifestFileEntry {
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
    files: HashMap<String, ManifestFileEntry>,
    restricted_dirs: Vec<String>,
}

fn metadata_mtime_tuple(meta: &fs::Metadata) -> Option<(i64, u32, u64)> {
    let mtime = meta.modified().ok()?;
    let dur = mtime.duration_since(std::time::UNIX_EPOCH).ok()?;
    Some((dur.as_secs() as i64, dur.subsec_nanos(), meta.len()))
}

fn remove_path_any(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_dir() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
            }
            let _ = fs::remove_dir_all(path);
        } else {
            #[cfg(windows)]
            {
                let mut perms = meta.permissions();
                if perms.readonly() {
                    #[allow(clippy::permissions_set_readonly_false)]
                    perms.set_readonly(false);
                    let _ = fs::set_permissions(path, perms);
                }
            }
            let _ = fs::remove_file(path);
        }
    }
}

fn make_tree_writable_for_remove(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    if let Ok(rd) = fs::read_dir(dir) {
        for entry in rd.flatten() {
            if let Ok(ft) = entry.file_type() {
                if ft.is_dir() {
                    make_tree_writable_for_remove(&entry.path());
                } else {
                    #[cfg(windows)]
                    if let Ok(meta) = entry.metadata() {
                        let mut perms = meta.permissions();
                        if perms.readonly() {
                            #[allow(clippy::permissions_set_readonly_false)]
                            perms.set_readonly(false);
                            let _ = fs::set_permissions(entry.path(), perms);
                        }
                    }
                }
            }
        }
    }
}

fn prune_stale_snapshot_entries(
    work_dir: &Path,
    live_files: &BTreeMap<String, String>,
    live_dirs: &BTreeMap<String, u32>,
    live_symlinks: &BTreeMap<String, String>,
) {
    let mut stack = vec![work_dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(rd) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            let Ok(rel) = p.strip_prefix(work_dir) else {
                continue;
            };
            let rel_norm = rel.to_string_lossy().replace('\\', "/");
            let Ok(ft) = entry.file_type() else {
                continue;
            };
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
                        .is_some_and(|(k, _)| k.starts_with(&prefix));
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
    cache_root_override: Option<&Path>,
) -> Option<(PathBuf, PathBuf, olem_proto::LeaderLock)> {
    let snapshots_root = cache_root_override
        .map(Path::to_path_buf)
        .unwrap_or_else(olem_cache_root)
        .join("snapshots");
    fs::create_dir_all(&snapshots_root).ok()?;
    let slot_root = snapshots_root.join(format!(
        "{}-{}",
        &repo.repo_id[..12],
        &repo.worktree_id[..8]
    ));
    fs::create_dir_all(&slot_root).ok()?;

    // Opportunistically sweep dead-worktree snapshot slots (e.g. finished tempdir tests).
    if let Ok(rd) = fs::read_dir(&snapshots_root) {
        for item in rd.flatten() {
            let p = item.path();
            if p == slot_root || !p.is_dir() {
                continue;
            }
            if let Ok(raw) = fs::read_to_string(p.join(".olem-cache-meta.json"))
                && let Ok(m) = serde_json::from_str::<VerifyCacheEntryMeta>(&raw)
                && !m.worktree_root.exists()
                && let Ok(Some(_guard)) = olem_proto::LeaderLock::try_acquire(p.join(".snap.lock"))
            {
                drop(_guard);
                make_tree_writable_for_remove(&p);
                let _ = fs::remove_dir_all(&p);
            }
        }
    }

    let lock = olem_proto::LeaderLock::try_acquire(slot_root.join(".snap.lock"))
        .ok()
        .flatten()?;

    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let meta = VerifyCacheEntryMeta {
        worktree_root: repo.worktree_root.clone(),
        repo_id: repo.repo_id.clone(),
        worktree_id: repo.worktree_id.clone(),
        last_used_epoch_secs: now_secs,
    };
    if let Ok(json_bytes) = serde_json::to_vec(&meta) {
        let _ = fs::write(slot_root.join(".olem-cache-meta.json"), json_bytes);
    }

    let work_dir = slot_root.join("worktree");
    fs::create_dir_all(&work_dir).ok()?;
    Some((slot_root, work_dir, lock))
}

fn verify_snapshot_pool() -> &'static rayon::ThreadPool {
    static POOL: OnceLock<rayon::ThreadPool> = OnceLock::new();
    POOL.get_or_init(|| {
        let threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .min(8);
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .thread_name(|i| format!("olem-verify-snap-{i}"))
            .build()
            .expect("failed to build verification snapshot thread pool")
    })
}

fn sync_one_snapshot_file(
    src: &Path,
    dst: &Path,
    now_secs: i64,
    prev_entry: Option<&ManifestFileEntry>,
) -> Result<(bool, bool, ManifestFileEntry)> {
    let src_meta = fs::symlink_metadata(src)?;
    let mode = file_mode_from_meta(&src_meta);
    let (src_secs, src_nanos, src_len) =
        metadata_mtime_tuple(&src_meta).unwrap_or((0, 0, src_meta.len()));

    // Racy-git safe incremental reuse:
    // 1. If src is >2s old and `(src_secs, src_nanos, len, mode)` + `dst` `(dst_secs, dst_nanos, len)` match manifest -> zero copy & zero hash!
    // 2. If src is <=2s old (racy window) and `dst` matches manifest -> stream-hash `src` and skip copy if hash matches!
    if let Some(prev) = prev_entry
        && prev.len == src_len
        && prev.mode == mode
        && let Ok(dst_meta) = fs::symlink_metadata(dst)
        && dst_meta.file_type().is_file()
        && let Some((dst_secs, dst_nanos, dst_len)) = metadata_mtime_tuple(&dst_meta)
        && dst_secs == prev.dst_mtime_secs
        && dst_nanos == prev.dst_mtime_nanos
        && dst_len == src_len
    {
        if src_secs > 0
            && now_secs.saturating_sub(2) > src_secs
            && prev.src_mtime_secs == src_secs
            && prev.src_mtime_nanos == src_nanos
        {
            return Ok((prev.was_cow, true, prev.clone()));
        }
        let fresh_hash = hash_file_streaming(src)?;
        if fresh_hash == prev.blake3_hash {
            return Ok((
                prev.was_cow,
                true,
                ManifestFileEntry {
                    src_mtime_secs: src_secs,
                    src_mtime_nanos: src_nanos,
                    dst_mtime_secs: dst_secs,
                    dst_mtime_nanos: dst_nanos,
                    len: src_len,
                    mode,
                    blake3_hash: fresh_hash,
                    was_cow: prev.was_cow,
                },
            ));
        }
    }

    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    remove_path_any(dst);
    let is_cow = clone_or_copy_file(src, dst)?;
    let hash = hash_file_streaming(dst)?;
    // Guard Cargo/tsc/go mtime-based incremental caches against backwards-moving timestamps
    // (e.g. `cp -p`, archive unpack, or backup restore): if a previously snapshotted file changed
    // content/len/mode, `dst_mtime` MUST strictly advance past `prev.dst_mtime` so build tools
    // never skip recompiling the modified file.
    if let Some(prev) = prev_entry {
        let meta_now = fs::symlink_metadata(dst)?;
        let (cur_s, cur_n, _) =
            metadata_mtime_tuple(&meta_now).unwrap_or((src_secs, src_nanos, src_len));
        if (cur_s, cur_n) <= (prev.dst_mtime_secs, prev.dst_mtime_nanos) {
            let min_target_secs = prev.dst_mtime_secs.max(now_secs).saturating_add(1);
            if min_target_secs > 0
                && let Ok(f) = fs::OpenOptions::new().write(true).open(dst)
            {
                let target_time =
                    std::time::UNIX_EPOCH + std::time::Duration::from_secs(min_target_secs as u64);
                let _ = f.set_modified(target_time);
                let _ = fs::set_permissions(dst, src_meta.permissions());
            }
        }
    }
    let dst_meta = fs::symlink_metadata(dst)?;
    let (dst_secs, dst_nanos, _) =
        metadata_mtime_tuple(&dst_meta).unwrap_or((src_secs, src_nanos, src_len));
    Ok((
        is_cow,
        false,
        ManifestFileEntry {
            src_mtime_secs: src_secs,
            src_mtime_nanos: src_nanos,
            dst_mtime_secs: dst_secs,
            dst_mtime_nanos: dst_nanos,
            len: src_len,
            mode,
            blake3_hash: hash,
            was_cow: is_cow,
        },
    ))
}

#[cfg_attr(not(test), allow(dead_code))]
fn create_frozen_snapshot(
    source_root: &Path,
    explicit_expected_paths: &[String],
) -> Result<FrozenSnapshot> {
    let canon_root = fs::canonicalize(source_root).unwrap_or_else(|_| source_root.to_path_buf());
    let repo = discover_repo(&canon_root);
    create_frozen_snapshot_for_repo(&canon_root, &repo, explicit_expected_paths, false)
}

/// Creates or incrementally updates a frozen verification snapshot, using persistent per-worktree
/// snapshot slots when `use_persistent_slot` is true and uncontended (falling back cleanly to an
/// ephemeral `TempDir` under parallel contention), native `libc::clonefile` on macOS,
/// `mtime`-preserving `fs::copy` on Linux/Windows, and graceful symlink fallback on Windows.
fn create_frozen_snapshot_for_repo(
    source_root: &Path,
    repo: &olem_proto::RepoIdentity,
    explicit_expected_paths: &[String],
    use_persistent_slot: bool,
) -> Result<FrozenSnapshot> {
    create_frozen_snapshot_for_repo_in_cache(
        source_root,
        repo,
        explicit_expected_paths,
        use_persistent_slot,
        None,
    )
}

fn create_frozen_snapshot_for_repo_in_cache(
    source_root: &Path,
    repo: &olem_proto::RepoIdentity,
    explicit_expected_paths: &[String],
    use_persistent_slot: bool,
    cache_root_override: Option<&Path>,
) -> Result<FrozenSnapshot> {
    let canon_root = fs::canonicalize(source_root).unwrap_or_else(|_| source_root.to_path_buf());
    let mut manifest_save_path: Option<PathBuf> = None;
    let mut prev_manifest = PersistentSnapshotManifest::default();

    let backing = if use_persistent_slot
        && let Some((slot_root, work_dir, lock)) =
            try_acquire_persistent_snapshot_slot(repo, cache_root_override)
    {
        let mpath = slot_root.join(".snap-manifest.json");
        if let Ok(raw) = fs::read_to_string(&mpath)
            && let Ok(parsed) = serde_json::from_str::<PersistentSnapshotManifest>(&raw)
        {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                for rel in &parsed.restricted_dirs {
                    let _ =
                        fs::set_permissions(work_dir.join(rel), fs::Permissions::from_mode(0o700));
                }
            }
            prev_manifest = parsed;
        }
        manifest_save_path = Some(mpath);
        SnapshotBacking::Persistent {
            work_dir,
            _lock: lock,
        }
    } else {
        let snap = tempfile::Builder::new()
            .prefix("olem-verify-snap-")
            .tempdir()
            .context("failed to create temporary verification snapshot dir")?;
        SnapshotBacking::Ephemeral(snap)
    };

    let snap_root = match &backing {
        SnapshotBacking::Ephemeral(t) => t.path().to_path_buf(),
        SnapshotBacking::Persistent { work_dir, .. } => work_dir.clone(),
    };

    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    let tracked_staging = collect_git_tracked_staging_paths(&canon_root);
    let walker = build_verify_snapshot_walker(&canon_root, Arc::clone(&tracked_staging.abs_paths));

    let mut file_hashes = BTreeMap::new();
    let mut file_modes = BTreeMap::new();
    let mut dir_modes = BTreeMap::new();
    let mut symlink_targets = BTreeMap::new();
    let mut next_manifest_files = HashMap::new();
    let mut cow_count = 0usize;
    let mut regular_count = 0usize;

    enum SnapItem {
        File {
            src: PathBuf,
            dst: PathBuf,
            rel_norm: String,
        },
        DirError(anyhow::Error),
    }
    let mut items: Vec<SnapItem> = Vec::new();
    #[cfg(unix)]
    let mut dir_dst_modes: HashMap<String, u32> = HashMap::new();

    for entry in walker.build().flatten() {
        let src = entry.path();
        if src == canon_root {
            continue;
        }
        let Ok(rel) = src.strip_prefix(&canon_root) else {
            continue;
        };
        let dst = snap_root.join(rel);
        let Some(ft) = entry.file_type() else {
            continue;
        };

        if ft.is_dir() {
            let existing = fs::symlink_metadata(&dst).ok();
            let existing_is_dir = existing.as_ref().is_some_and(|m| m.file_type().is_dir());
            if existing.is_some() && !existing_is_dir {
                remove_path_any(&dst);
            }
            if !existing_is_dir {
                fs::create_dir_all(&dst)?;
            }
            let rel_norm = rel.to_string_lossy().replace('\\', "/");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let current_mode = if existing_is_dir {
                    existing.as_ref().map(file_mode_from_meta)
                } else {
                    fs::symlink_metadata(&dst)
                        .ok()
                        .map(|m| file_mode_from_meta(&m))
                };
                match current_mode {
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
            match file_mode_fingerprint(src) {
                Ok(mode) => {
                    dir_modes.insert(rel_norm, mode);
                }
                Err(err)
                    if is_permission_denied_err(&err)
                        && !is_critical_verify_path(&rel_norm, explicit_expected_paths) =>
                {
                    continue;
                }
                Err(err) => items.push(SnapItem::DirError(err)),
            }
        } else if ft.is_symlink() {
            if let Ok(link_target) = fs::read_link(src) {
                if let Some(parent) = dst.parent() {
                    fs::create_dir_all(parent)?;
                }
                remove_path_any(&dst);
                let rel_norm = rel.to_string_lossy().replace('\\', "/");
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
                        && let Ok(canon_target) = fs::canonicalize(src)
                        && canon_target.starts_with(&canon_root)
                        && !is_sensitive_path(&canon_target)
                        && canon_target.is_file()
                    {
                        let _ = clone_or_copy_file(&canon_target, &dst);
                    }
                }
                symlink_targets.insert(rel_norm, link_target.to_string_lossy().to_string());
            }
        } else if ft.is_file() {
            items.push(SnapItem::File {
                src: src.to_path_buf(),
                dst,
                rel_norm: rel.to_string_lossy().replace('\\', "/"),
            });
        }
    }

    let synced: Vec<Option<Result<(bool, bool, ManifestFileEntry)>>> = verify_snapshot_pool()
        .install(|| {
            use rayon::prelude::*;
            items
                .par_iter()
                .map(|item| match item {
                    SnapItem::File { src, dst, rel_norm } => Some(sync_one_snapshot_file(
                        src,
                        dst,
                        now_secs,
                        prev_manifest.files.get(rel_norm),
                    )),
                    SnapItem::DirError(_) => None,
                })
                .collect()
        });
    for (item, result) in items.into_iter().zip(synced) {
        match (item, result) {
            (SnapItem::DirError(err), _) => return Err(err),
            (SnapItem::File { dst, rel_norm, .. }, Some(res)) => match res {
                Ok((is_cow, _reused, entry_meta)) => {
                    if is_cow {
                        cow_count += 1;
                    } else {
                        regular_count += 1;
                    }
                    file_modes.insert(rel_norm.clone(), entry_meta.mode);
                    file_hashes.insert(rel_norm.clone(), entry_meta.blake3_hash.clone());
                    next_manifest_files.insert(rel_norm, entry_meta);
                }
                Err(err)
                    if is_permission_denied_err(&err)
                        && !is_critical_verify_path(&rel_norm, explicit_expected_paths) =>
                {
                    remove_path_any(&dst);
                }
                Err(err) => return Err(err),
            },
            (SnapItem::File { .. }, None) => {}
        }
    }

    // Ensure any explicitly edited config/dotfile (e.g. `.claude/...`, `.agents/...`, or gitignored file)
    // is included in the snapshot hash map so `expected_post_apply_hashes` never false-positives!
    for rel_str in explicit_expected_paths
        .iter()
        .chain(tracked_staging.rel_paths.iter())
    {
        let norm = rel_str.replace('\\', "/");
        if file_hashes.contains_key(&norm) {
            continue;
        }
        let cand = canon_root.join(&norm);
        if let Ok(canon_cand) = fs::canonicalize(&cand)
            && canon_cand.starts_with(&canon_root)
            && canon_cand.is_file()
            && !is_sensitive_path(&canon_cand)
        {
            let dst = snap_root.join(&norm);
            let prev = prev_manifest.files.get(&norm);
            let (is_cow, _reused, entry_meta) =
                sync_one_snapshot_file(&canon_cand, &dst, now_secs, prev)?;
            if is_cow {
                cow_count += 1;
            } else {
                regular_count += 1;
            }
            record_ancestor_dir_modes(&canon_root, &norm, &mut dir_modes);
            file_modes.insert(norm.clone(), entry_meta.mode);
            file_hashes.insert(norm.clone(), entry_meta.blake3_hash.clone());
            next_manifest_files.insert(norm, entry_meta);
        }
    }

    if matches!(backing, SnapshotBacking::Persistent { .. }) {
        prune_stale_snapshot_entries(&snap_root, &file_hashes, &dir_modes, &symlink_targets);
    }

    // Apply original directory permissions AFTER all child files/symlinks are copied,
    // ordered deepest-first so read-only / non-searchable parent directories never block children.
    let mut restricted_dirs: Vec<PathBuf> = Vec::new();
    let mut restricted_rel_dirs: Vec<String> = Vec::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut sorted_dirs: Vec<(&str, u32)> =
            dir_modes.iter().map(|(k, &v)| (k.as_str(), v)).collect();
        sorted_dirs.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(b.0)));
        for &(rel, mode) in &sorted_dirs {
            if (mode & 0o700) != 0o700 {
                restricted_dirs.push(snap_root.join(rel));
                restricted_rel_dirs.push(rel.to_string());
            }
        }
        for &(rel, mode) in sorted_dirs.iter().rev() {
            let dst = snap_root.join(rel);
            if dir_dst_modes.get(rel) == Some(&mode) {
                continue;
            }
            if let Err(err) = fs::set_permissions(&dst, fs::Permissions::from_mode(mode))
                && err.kind() == std::io::ErrorKind::PermissionDenied
                && (mode & 0o7000) != 0
            {
                let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(mode & 0o777));
            }
        }
    }
    #[cfg(not(unix))]
    let _ = (&mut restricted_dirs, &mut restricted_rel_dirs);

    if let Some(mpath) = manifest_save_path {
        let next_manifest = PersistentSnapshotManifest {
            files: next_manifest_files,
            restricted_dirs: restricted_rel_dirs,
        };
        if let Ok(bytes) = serde_json::to_vec(&next_manifest) {
            let _ = fs::write(mpath, bytes);
        }
    }

    let input_snapshot_id =
        compute_manifest_snapshot_id(&file_hashes, &file_modes, &dir_modes, &symlink_targets);

    let cow_backend = if cow_count > 0 && regular_count == 0 {
        "macos-apfs-clonefile".to_string()
    } else if cow_count > 0 {
        "hybrid-clonefile-copy".to_string()
    } else {
        "copy-fallback".to_string()
    };

    Ok(FrozenSnapshot {
        temp_dir: SnapshotTempDir {
            backing,
            restricted_dirs,
        },
        input_snapshot_id,
        file_hashes,
        cow_backend,
    })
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
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct VerifyCacheEntryMeta {
    worktree_root: PathBuf,
    repo_id: String,
    worktree_id: String,
    last_used_epoch_secs: u64,
}

pub fn olem_cache_root() -> PathBuf {
    if let Ok(override_dir) = std::env::var("OLEM_CACHE_DIR")
        && !override_dir.trim().is_empty()
    {
        return PathBuf::from(override_dir);
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            return PathBuf::from(home).join("Library/Caches/olem");
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(xdg) = std::env::var("XDG_CACHE_HOME") {
            if !xdg.trim().is_empty() {
                return PathBuf::from(xdg).join("olem");
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            if !home.trim().is_empty() {
                return PathBuf::from(home).join(".cache/olem");
            }
        }
    }
    #[cfg(windows)]
    {
        if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
            if !local_app.trim().is_empty() {
                return PathBuf::from(local_app).join("olem").join("cache");
            }
        }
    }
    std::env::temp_dir().join("olem-cache")
}

fn dir_size_bytes_bounded(path: &Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(entries) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_dir() {
                stack.push(entry.path());
            } else if ft.is_file()
                && let Ok(m) = entry.metadata()
            {
                total = total.saturating_add(m.len());
            }
        }
    }
    total
}

fn prepare_verify_target_cache_dir(repo: &olem_proto::RepoIdentity) -> Result<PathBuf> {
    let verify_root = olem_cache_root().join("verify");
    fs::create_dir_all(&verify_root)?;
    let entry_dir = verify_root.join(format!(
        "{}-{}",
        &repo.repo_id[..12],
        &repo.worktree_id[..8]
    ));
    fs::create_dir_all(&entry_dir)?;

    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let meta = VerifyCacheEntryMeta {
        worktree_root: repo.worktree_root.clone(),
        repo_id: repo.repo_id.clone(),
        worktree_id: repo.worktree_id.clone(),
        last_used_epoch_secs: now_secs,
    };
    if let Ok(json_bytes) = serde_json::to_vec(&meta) {
        let _ = fs::write(entry_dir.join(".olem-cache-meta.json"), json_bytes);
    }

    // Opportunistically prune dead-worktree cache directories (e.g. finished tempdir tests)
    // without expensive full byte scans when subdir count grows.
    if let Ok(rd) = fs::read_dir(&verify_root) {
        for item in rd.flatten() {
            let p = item.path();
            if p == entry_dir || !p.is_dir() {
                continue;
            }
            let meta_path = p.join(".olem-cache-meta.json");
            if let Ok(raw) = fs::read_to_string(&meta_path)
                && let Ok(m) = serde_json::from_str::<VerifyCacheEntryMeta>(&raw)
                && !m.worktree_root.exists()
            {
                let _ = fs::remove_dir_all(&p);
            }
        }
    }

    Ok(entry_dir)
}

pub fn gc_verify_cache(max_bytes: u64, remove_all: bool) -> Result<VerifyCacheGcReport> {
    let cache_base = olem_cache_root();
    let verify_root = cache_base.join("verify");
    let snapshots_root = cache_base.join("snapshots");
    let mut report = VerifyCacheGcReport {
        cache_root: verify_root.clone(),
        ..Default::default()
    };

    // Sweep legacy `$TMPDIR/olem-verify-cache` left by earlier versions
    let legacy_tmp = std::env::temp_dir().join("olem-verify-cache");
    if legacy_tmp.exists() {
        let legacy_bytes = dir_size_bytes_bounded(&legacy_tmp);
        if fs::remove_dir_all(&legacy_tmp).is_ok() {
            report.legacy_tmp_removed = true;
            report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(legacy_bytes);
        }
    }

    struct Candidate {
        path: PathBuf,
        bytes: u64,
        last_used: u64,
        dead_worktree: bool,
        is_snapshot: bool,
    }

    let mut candidates = Vec::new();
    for (dir_root, is_snapshot) in [(&verify_root, false), (&snapshots_root, true)] {
        if !dir_root.exists() {
            continue;
        }
        let Ok(rd) = fs::read_dir(dir_root) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if !p.is_dir() {
                continue;
            }
            let bytes = dir_size_bytes_bounded(&p);
            let mut last_used = entry
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(std::time::SystemTime::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let mut dead_worktree = false;
            if let Ok(raw) = fs::read_to_string(p.join(".olem-cache-meta.json"))
                && let Ok(meta) = serde_json::from_str::<VerifyCacheEntryMeta>(&raw)
            {
                last_used = meta.last_used_epoch_secs;
                dead_worktree = !meta.worktree_root.exists();
            }
            candidates.push(Candidate {
                path: p,
                bytes,
                last_used,
                dead_worktree,
                is_snapshot,
            });
        }
    }

    if candidates.is_empty() {
        return Ok(report);
    }

    // Evict dead worktrees first, then oldest `last_used` until within `max_bytes`
    candidates.sort_by(|a, b| {
        b.dead_worktree
            .cmp(&a.dead_worktree)
            .then_with(|| a.last_used.cmp(&b.last_used))
    });

    let mut total_bytes: u64 = candidates.iter().map(|c| c.bytes).sum();
    let mut kept = 0usize;
    for cand in candidates {
        let should_remove = remove_all || cand.dead_worktree || total_bytes > max_bytes;
        if should_remove {
            if cand.is_snapshot {
                let Ok(Some(_guard)) =
                    olem_proto::LeaderLock::try_acquire(cand.path.join(".snap.lock"))
                else {
                    kept += 1;
                    continue;
                };
                drop(_guard);
                make_tree_writable_for_remove(&cand.path);
            }
            if fs::remove_dir_all(&cand.path).is_ok() {
                report.removed_dirs += 1;
                report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(cand.bytes);
                total_bytes = total_bytes.saturating_sub(cand.bytes);
            } else {
                kept += 1;
            }
        } else {
            kept += 1;
        }
    }

    report.remaining_dirs = kept;
    report.remaining_bytes = total_bytes;
    Ok(report)
}

pub fn gc_verify_cache_default() -> Result<VerifyCacheGcReport> {
    let cap = std::env::var("OLEM_VERIFY_CACHE_MAX_BYTES")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(DEFAULT_VERIFY_CACHE_MAX_BYTES);
    gc_verify_cache(cap, false)
}

/// Returns `Ok(true)` if cloned via kernel CoW (`clonefile`), `Ok(false)` if copied via `fs::copy`.
/// Preserves source modification timestamp (`mtime`) BEFORE applying permissions on `fs::copy`
/// fallback so Cargo/node incremental fingerprints remain valid on Linux and Windows.
pub fn clone_or_copy_file(src: &Path, dst: &Path) -> Result<bool> {
    if fs::symlink_metadata(dst).is_ok() {
        remove_path_any(dst);
    }
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        if let (Ok(c_src), Ok(c_dst)) = (
            CString::new(src.as_os_str().as_bytes()),
            CString::new(dst.as_os_str().as_bytes()),
        ) {
            // SAFETY: c_src and c_dst are valid NUL-terminated paths; flags=0 is standard clonefile.
            let rc = unsafe { libc::clonefile(c_src.as_ptr(), c_dst.as_ptr(), 0) };
            if rc == 0 {
                return Ok(true);
            }
        }
    }
    fs::copy(src, dst)
        .with_context(|| format!("failed to copy {} -> {}", src.display(), dst.display()))?;
    if let Ok(meta) = fs::symlink_metadata(src) {
        if let Ok(mtime) = meta.modified()
            && let Ok(f) = fs::OpenOptions::new().write(true).open(dst)
        {
            let _ = f.set_modified(mtime);
        }
        let _ = fs::set_permissions(dst, meta.permissions());
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn shell_syntax_precheck_accepts_valid_and_rejects_broken_commands() {
        let ok = check_shell_syntax("cargo test --lib billing && echo done");
        assert!(ok.valid, "expected valid shell command: {ok:?}");

        let bad = check_shell_syntax("if true; then echo 'unterminated");
        assert!(!bad.valid);
        assert!(bad.error.is_some());
    }

    #[tokio::test]
    async fn verifies_cargo_project_in_isolated_snapshot_keeping_artifacts_out_of_source_repo() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("tests")).unwrap();

        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\n[package]\nname = \"sample-verify-crate\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(root.join("src/lib.rs"), "pub mod billing;\npub mod tax;\n").unwrap();
        fs::write(
            root.join("src/billing.rs"),
            r#"pub fn discount(price: i64) -> i64 { price - 10 }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn billing_writes_snapshot_file_and_passes() {
        std::fs::write("snapshot_artifact.txt", "generated-during-test").unwrap();
        assert_eq!(discount(100), 90);
    }
}
"#,
        )
        .unwrap();
        fs::write(
            root.join("src/tax.rs"),
            "pub fn vat(price: i64) -> i64 { price / 10 }\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/other_integration.rs"),
            "#[test]\nfn unrelated_passes() { assert_eq!(1 + 1, 2); }\n",
        )
        .unwrap();

        let affected_req = VerifyRequest {
            worktree_root: None,
            scope: VerifyScope::Affected,
            changed_files: vec!["src/billing.rs".into()],
            commands: vec![],
            expected_post_apply_hashes: BTreeMap::new(),
            ..Default::default()
        };
        let resp = run_verify(root, &affected_req, None).await.unwrap();
        assert!(
            resp.passed,
            "expected verify pass, output:\n{}",
            resp.output
        );
        assert!(resp.input_snapshot_id.starts_with("snap-"));
        assert!(!root.join("snapshot_artifact.txt").exists());
    }

    #[tokio::test]
    async fn detects_tainted_snapshot_and_seatbelt_blocks_absolute_writes_to_orig_repo_and_git() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("repo");
        fs::create_dir_all(root.join("src")).unwrap();
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&root)
            .status()
            .unwrap();
        let canon_root = fs::canonicalize(&root).unwrap();
        let common_dir = fs::canonicalize(canon_root.join(".git")).unwrap();

        let orig_src = "pub fn val() -> i32 { 1 }\n";
        fs::write(canon_root.join("src/lib.rs"), orig_src).unwrap();
        let expected_hash = blake3::hash(orig_src.as_bytes()).to_hex().to_string();

        let mut expected = BTreeMap::new();
        expected.insert("src/lib.rs".to_string(), expected_hash);

        // 1. Inject concurrent external modification right before snapshot freeze!
        let taint_resp = run_verify_with_hook(
            &canon_root,
            &VerifyRequest {
                worktree_root: None,
                scope: VerifyScope::Affected,
                changed_files: vec!["src/lib.rs".into()],
                commands: vec!["echo ok".into()],
                expected_post_apply_hashes: expected,
                ..Default::default()
            },
            None,
            Some(&|r| {
                fs::write(r.join("src/lib.rs"), "pub fn val() -> i32 { 999 }\n").unwrap();
            }),
        )
        .await
        .unwrap();
        assert!(taint_resp.tainted_by_concurrent_edit);
        assert!(!taint_resp.passed);

        // 2. Attempt absolute-path write into original repo & .git common_dir from test process!
        let pwn_repo = canon_root.join("pwned_repo.txt");
        let pwn_git = common_dir.join("pwned_git.txt");
        let rogue_cmd = format!(
            "echo pwn > '{}' || echo pwn > '{}'",
            pwn_repo.display(),
            pwn_git.display()
        );
        #[cfg_attr(not(target_os = "macos"), allow(unused_variables))]
        let sb_resp = run_verify(
            &canon_root,
            &VerifyRequest {
                worktree_root: None,
                scope: VerifyScope::Full,
                changed_files: vec![],
                commands: vec![rogue_cmd],
                expected_post_apply_hashes: BTreeMap::new(),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();

        #[cfg(target_os = "macos")]
        {
            assert!(
                !sb_resp.passed,
                "Seatbelt must block rogue writes to orig repo & .git!"
            );
            assert!(!pwn_repo.exists(), "orig repo must remain untouched!");
            assert!(!pwn_git.exists(), ".git common_dir must remain untouched!");
            assert!(sb_resp.sandbox_backend.contains("seatbelt"));
            assert!(sb_resp.write_fenced);
        }
    }

    #[tokio::test]
    async fn affected_catches_reexported_integration_failure_rejects_zero_tests_and_records_exact_targets()
     {
        // 1. Exact Report Reproduction #2: `src/price.rs` re-exported via `src/lib.rs`,
        //    0 unit tests in `src/price.rs`, failing `tests/checkout.rs` only mentions exported symbol!
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("tests")).unwrap();

        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\n[package]\nname = \"shop_reexport\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            root.join("src/lib.rs"),
            "mod price;\npub use price::compute_checkout_total;\n",
        )
        .unwrap();
        fs::write(
            root.join("src/price.rs"),
            "pub fn compute_checkout_total(cents: i64) -> i64 {\n    cents - 999\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/checkout.rs"),
            r#"use shop_reexport::compute_checkout_total;

#[test]
fn checkout_total_matches_expected() {
    assert_eq!(compute_checkout_total(1000), 1000);
}
"#,
        )
        .unwrap();

        let r_reexport = run_verify(
            root,
            &VerifyRequest {
                worktree_root: None,
                scope: VerifyScope::Affected,
                changed_files: vec!["src/price.rs".into()],
                commands: vec![],
                expected_post_apply_hashes: BTreeMap::new(),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert!(
            !r_reexport.passed,
            "affected MUST select re-exported integration test `tests/checkout.rs` and fail! Output:\n{}",
            r_reexport.output
        );
        assert!(
            r_reexport
                .executed_targets
                .iter()
                .any(|t| t.contains("--test checkout") || t.contains("--all-targets"))
        );

        // 2. Zero-test repository: compiles cleanly, 0 tests anywhere -> MUST NOT report `passed = true`!
        let zero_dir = tempdir().unwrap();
        let zroot = zero_dir.path();
        fs::create_dir_all(zroot.join("src")).unwrap();
        fs::write(
            zroot.join("Cargo.toml"),
            "[workspace]\n[package]\nname = \"zero_tests_pkg\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(zroot.join("src/lib.rs"), "pub mod item;\n").unwrap();
        fs::write(zroot.join("src/item.rs"), "pub fn noop() -> i32 { 1 }\n").unwrap();

        let r_zero = run_verify(
            zroot,
            &VerifyRequest {
                worktree_root: None,
                scope: VerifyScope::Affected,
                changed_files: vec!["src/item.rs".into()],
                commands: vec![],
                expected_post_apply_hashes: BTreeMap::new(),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert!(
            !r_zero.passed,
            "0 executed tests MUST NOT return passed=true!"
        );
        assert!(r_zero.zero_tests_executed);
        assert_eq!(r_zero.executed_test_count, Some(0));

        // 3. First command fails -> unexecuted second command MUST NOT appear in `executed_targets`!
        let r_partial = run_verify(
            zroot,
            &VerifyRequest {
                worktree_root: None,
                scope: VerifyScope::Affected,
                changed_files: vec![],
                commands: vec!["false".into(), "echo should_not_run".into()],
                expected_post_apply_hashes: BTreeMap::new(),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert!(!r_partial.passed);
        assert_eq!(r_partial.executed_targets, vec!["false".to_string()]);
    }

    #[tokio::test]
    async fn transitive_affected_deps_rust_doctests_node_zero_tests_and_snapshot_concurrency_cap() {
        // 1. High #1: 3-tier Cargo workspace `corelib -> adapter -> client` where `client` fails!
        let ws_dir = tempdir().unwrap();
        let ws = ws_dir.path();
        fs::create_dir_all(ws.join("crates/corelib/src")).unwrap();
        fs::create_dir_all(ws.join("crates/adapter/src")).unwrap();
        fs::create_dir_all(ws.join("crates/client/src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"crates/corelib\", \"crates/adapter\", \"crates/client\"]\n",
        )
        .unwrap();
        fs::write(
            ws.join("crates/corelib/Cargo.toml"),
            "[package]\nname = \"corelib\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            ws.join("crates/corelib/src/lib.rs"),
            "pub fn base() -> i32 { 2 }\n#[cfg(test)]\nmod tests { #[test] fn ok() { assert_eq!(super::base(), 2); } }\n",
        )
        .unwrap();
        fs::write(
            ws.join("crates/adapter/Cargo.toml"),
            "[package]\nname = \"adapter\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\ncorelib = { path = \"../corelib\" }\n",
        )
        .unwrap();
        fs::write(
            ws.join("crates/adapter/src/lib.rs"),
            "pub fn wrap() -> i32 { corelib::base() * 10 }\n#[cfg(test)]\nmod tests { #[test] fn ok() { assert_eq!(super::wrap(), 20); } }\n",
        )
        .unwrap();
        fs::write(
            ws.join("crates/client/Cargo.toml"),
            "[package]\nname = \"client\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nadapter = { path = \"../adapter\" }\n",
        )
        .unwrap();
        fs::write(
            ws.join("crates/client/src/lib.rs"),
            "#[cfg(test)]\nmod tests { #[test] fn client_breaks() { assert_eq!(adapter::wrap(), 10); } }\n",
        )
        .unwrap();

        let r_trans = run_verify(
            ws,
            &VerifyRequest {
                worktree_root: None,
                scope: VerifyScope::Affected,
                changed_files: vec!["crates/corelib/src/lib.rs".into()],
                commands: vec![],
                expected_post_apply_hashes: BTreeMap::new(),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert!(
            !r_trans.passed,
            "transitive dependent `client` MUST run and catch regression! targets={:?}",
            r_trans.executed_targets
        );
        assert!(
            r_trans
                .executed_targets
                .iter()
                .any(|c| c.contains("-p client")),
            "expected `-p client` in executed_targets: {:?}",
            r_trans.executed_targets
        );

        // 2. High #2A: Rust `full` MUST execute enabled doctests and fail on broken doctest!
        let doc_dir = tempdir().unwrap();
        let droot = doc_dir.path();
        fs::create_dir_all(droot.join("src")).unwrap();
        fs::write(
            droot.join("Cargo.toml"),
            "[workspace]\n[package]\nname = \"doctest_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            droot.join("src/lib.rs"),
            "/// ```\n/// assert_eq!(doctest_demo::val(), 999);\n/// ```\npub fn val() -> i32 { 1 }\n#[cfg(test)]\nmod tests { #[test] fn unit_passes() { assert_eq!(super::val(), 1); } }\n",
        )
        .unwrap();
        let r_doc = run_verify(
            droot,
            &VerifyRequest {
                worktree_root: None,
                scope: VerifyScope::Full,
                changed_files: vec![],
                commands: vec![],
                expected_post_apply_hashes: BTreeMap::new(),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert!(
            !r_doc.passed,
            "full verify MUST catch failing doctest! output:\n{}",
            r_doc.output
        );
        assert!(r_doc.executed_targets.iter().any(|c| c.contains("--doc")));

        // 3. High #2B: Node test runner parsing (TAP & spec 0-test detection + counts + unknown banner)
        assert_eq!(
            parse_executed_test_count("node", "TAP version 13\n1..0\n# tests 0\n# pass 0\n"),
            Some(0)
        );
        assert_eq!(
            parse_executed_test_count("node", "ℹ tests 0\nℹ pass 0\n"),
            Some(0)
        );
        assert_eq!(
            parse_executed_test_count("node", "ℹ tests 4\nℹ pass 4\n"),
            Some(4)
        );
        assert_eq!(
            parse_executed_test_count("node", "Tests:       2 passed, 2 total\n"),
            Some(2)
        );
        assert_eq!(
            parse_executed_test_count("node", "No test files found\n"),
            Some(0)
        );
        assert_eq!(
            parse_executed_test_count("node", "custom ok script\n"),
            None
        );
        assert_eq!(
            parse_executed_test_count("pytest", "=== 5 passed in 0.12s ==="),
            Some(5)
        );

        if Command::new("node")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            let node_dir = tempdir().unwrap();
            let nroot = node_dir.path();
            fs::write(
                nroot.join("package.json"),
                r#"{"name":"empty-node","scripts":{"test":"node --test"}}"#,
            )
            .unwrap();
            let r_node = run_verify(
                nroot,
                &VerifyRequest {
                    worktree_root: None,
                    scope: VerifyScope::Full,
                    changed_files: vec![],
                    commands: vec![],
                    expected_post_apply_hashes: BTreeMap::new(),
                    ..Default::default()
                },
                None,
            )
            .await
            .unwrap();
            assert!(
                !r_node.passed,
                "node --test with 0 tests must fail verification"
            );
            assert!(r_node.zero_tests_executed);
            assert_eq!(r_node.executed_test_count, Some(0));
        }

        // 4. Medium #2: 8 concurrent verify runs must NEVER have > MAX_CONCURRENT_SNAPSHOTS (4) live snapshots!
        let conc_dir = tempdir().unwrap();
        let croot = conc_dir.path().to_path_buf();
        fs::write(croot.join("dummy.txt"), "hello\n").unwrap();
        let marker_dir = conc_dir.path().join("active-markers");
        fs::create_dir_all(&marker_dir).unwrap();
        let active_now = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let peak_seen = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let stop_poll = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_c = std::sync::Arc::clone(&stop_poll);
        let peak_c = std::sync::Arc::clone(&peak_seen);
        let active_c = std::sync::Arc::clone(&active_now);
        let tmp_base = std::env::temp_dir();
        let poller = tokio::spawn(async move {
            while !stop_c.load(std::sync::atomic::Ordering::Relaxed) {
                if let Ok(rd) = fs::read_dir(&tmp_base) {
                    let count = rd
                        .flatten()
                        .filter(|e| {
                            e.file_name()
                                .to_string_lossy()
                                .starts_with("olem-verify-snap-")
                        })
                        .count();
                    active_c.store(count, std::sync::atomic::Ordering::Relaxed);
                    peak_c.fetch_max(count, std::sync::atomic::Ordering::Relaxed);
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        });

        let sleep_cmd = if cfg!(windows) {
            "powershell -NoProfile -Command \"Start-Sleep -Milliseconds 200\""
        } else {
            "sleep 0.2"
        };
        let mut handles = Vec::new();
        for _ in 0..8 {
            let cr = croot.clone();
            handles.push(tokio::spawn(async move {
                run_verify(
                    &cr,
                    &VerifyRequest {
                        worktree_root: None,
                        scope: VerifyScope::Full,
                        changed_files: vec![],
                        commands: vec![sleep_cmd.into()],
                        expected_post_apply_hashes: BTreeMap::new(),
                        ..Default::default()
                    },
                    None,
                )
                .await
                .unwrap()
            }));
        }
        let mut results = Vec::new();
        for h in handles {
            results.push(h.await.unwrap());
        }
        stop_poll.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = poller.await;
        assert_eq!(results.len(), 8);
        assert!(results.iter().all(|r| r.passed));
        assert!(
            results.iter().all(|r| r.output.contains("tests=unknown")),
            "custom shell command without parsed test count must display tests=unknown, got: {}",
            results[0].output
        );
        assert!(
            results.iter().any(|r| r.queue_wait_ms >= 50),
            "at least 4 of 8 concurrent 200ms verifies should have queued"
        );
        let peak = peak_seen.load(std::sync::atomic::Ordering::Relaxed);
        assert!(
            peak <= MAX_CONCURRENT_SNAPSHOTS,
            "peak live snapshot dirs was {peak}, exceeding semaphore cap {MAX_CONCURRENT_SNAPSHOTS}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn frozen_snapshot_preserves_directory_modes_and_invalidates_on_chmod() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("tests")).unwrap();
        let private_dir = root.join("fixtures/private");
        let readonly_dir = root.join("fixtures/readonly_dir");
        fs::create_dir_all(&private_dir).unwrap();
        fs::create_dir_all(&readonly_dir).unwrap();

        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\n[package]\nname = \"dir_mode_snap_test\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(root.join("src/lib.rs"), "pub fn value() -> u8 { 1 }\n").unwrap();
        fs::write(private_dir.join("state.txt"), "secret\n").unwrap();
        fs::write(readonly_dir.join("data.txt"), "immutable\n").unwrap();
        fs::write(
            root.join("tests/dir_mode.rs"),
            concat!(
                "use std::os::unix::fs::PermissionsExt;\n",
                "#[test]\n",
                "fn checks_fixture_dir_modes() {\n",
                "    let manifest = std::path::Path::new(env!(\"CARGO_MANIFEST_DIR\"));\n",
                "    let priv_mode = std::fs::metadata(manifest.join(\"fixtures/private\")).unwrap().permissions().mode() & 0o777;\n",
                "    let ro_mode = std::fs::metadata(manifest.join(\"fixtures/readonly_dir\")).unwrap().permissions().mode() & 0o777;\n",
                "    assert_eq!(priv_mode, 0o700, \"private dir mode mismatch\");\n",
                "    assert_eq!(ro_mode, 0o500, \"readonly dir mode mismatch\");\n",
                "}\n",
            ),
        )
        .unwrap();

        fs::set_permissions(&private_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&readonly_dir, fs::Permissions::from_mode(0o500)).unwrap();

        // Direct snapshot drop check: even with a 0o500 read-only dir containing a file,
        // `SnapshotTempDir::drop` must restore owner rwx and delete the temp dir cleanly.
        let snap = create_frozen_snapshot(root, &[]).unwrap();
        let snap_path = snap.temp_dir.path().to_path_buf();
        let snap_id_direct = snap.input_snapshot_id.clone();
        assert_eq!(
            fs::metadata(snap_path.join("fixtures/private"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(snap_path.join("fixtures/readonly_dir"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o500
        );
        drop(snap);
        assert!(
            !snap_path.exists(),
            "SnapshotTempDir drop leaked directory with 0500 subdir: {}",
            snap_path.display()
        );

        let computed_0700 = compute_input_snapshot_id(root, &[]).unwrap();
        assert_eq!(computed_0700, snap_id_direct);

        let first = run_verify(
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
            first.passed,
            "expected verify pass at 0700/0500: {}",
            first.output
        );
        assert_eq!(first.input_snapshot_id, computed_0700);
        assert!(!first.plan_id.is_empty());

        // Changing ONLY directory mode (0700 -> 0755) must change input_snapshot_id and fail test.
        fs::set_permissions(&private_dir, fs::Permissions::from_mode(0o755)).unwrap();
        let computed_0755 = compute_input_snapshot_id(root, &[]).unwrap();
        assert_ne!(computed_0700, computed_0755);

        let second = run_verify(
            root,
            &VerifyRequest {
                scope: VerifyScope::Full,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert!(!second.passed, "expected verify fail after chmod 0755");
        assert_eq!(second.input_snapshot_id, computed_0755);
        assert_ne!(first.input_snapshot_id, second.input_snapshot_id);

        // Restore write permission inside test fixture dir so `tempdir` drops cleanly.
        fs::set_permissions(&readonly_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn snapshot_and_fingerprint_exclude_only_olem_transient_staging_files() {
        assert!(is_olem_transient_staging_file(
            ".olem-tmp-0123456789abcdef0123456789abcdef",
            false
        ));
        assert!(is_olem_transient_staging_file(
            ".olem-rb-fedcba9876543210fedcba9876543210",
            false
        ));
        // Directories, uppercase hex, wrong lengths, and user dotfiles must NEVER be excluded.
        assert!(!is_olem_transient_staging_file(
            ".olem-tmp-0123456789abcdef0123456789abcdef",
            true
        ));
        assert!(!is_olem_transient_staging_file(
            ".olem-tmp-0123456789ABCDEF0123456789abcdef",
            false
        ));
        assert!(!is_olem_transient_staging_file(".olem-tmp-short", false));
        assert!(!is_olem_transient_staging_file(".olem-tmp.js", false));
        assert!(!is_olem_transient_staging_file(".olem.toml", false));

        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join(".cargo")).unwrap();
        fs::write(root.join("src/lib.rs"), "pub fn ok() -> i32 { 1 }\n").unwrap();
        fs::write(root.join(".olem.toml"), "[verify]\n").unwrap();
        fs::write(root.join("src/.olem-tmp.js"), "module.exports = 1;\n").unwrap();
        fs::write(root.join(".cargo/config.toml"), "[build]\n").unwrap();

        let base_id = compute_input_snapshot_id(root, &[]).unwrap();

        let tmp_staging = root.join("src/.olem-tmp-0123456789abcdef0123456789abcdef");
        let rb_staging = root.join("src/.olem-rb-fedcba9876543210fedcba9876543210");
        fs::write(&tmp_staging, "in-flight atomic write").unwrap();
        fs::write(&rb_staging, "in-flight rollback write").unwrap();

        let with_staging_id = compute_input_snapshot_id(root, &[]).unwrap();
        assert_eq!(base_id, with_staging_id);

        let snap = create_frozen_snapshot(root, &[]).unwrap();
        let snap_root = snap.temp_dir.path();
        assert_eq!(snap.input_snapshot_id, base_id);
        assert!(snap_root.join(".olem.toml").exists());
        assert!(snap_root.join("src/.olem-tmp.js").exists());
        assert!(snap_root.join(".cargo/config.toml").exists());
        assert!(
            !snap_root
                .join("src/.olem-tmp-0123456789abcdef0123456789abcdef")
                .exists()
        );
        assert!(
            !snap_root
                .join("src/.olem-rb-fedcba9876543210fedcba9876543210")
                .exists()
        );

        // Mutating a real hidden project file still invalidates `input_snapshot_id`.
        fs::write(root.join("src/.olem-tmp.js"), "module.exports = 2;\n").unwrap();
        let after_dotfile_edit = compute_input_snapshot_id(root, &[]).unwrap();
        assert_ne!(base_id, after_dotfile_edit);
    }

    #[test]
    fn git_tracked_olem_tmp_fixture_is_retained_in_snapshot_and_fingerprint() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();
        assert!(
            Command::new("git")
                .args(["init", "-q"])
                .current_dir(root)
                .status()
                .unwrap()
                .success()
        );
        fs::write(root.join(".gitignore"), ".olem-rb-*\n").unwrap();
        let tracked_tmp_rel = "src/.olem-tmp-00000000000000000000000000000000";
        let force_tracked_rb_rel = "src/.olem-rb-11111111111111111111111111111111";
        let untracked_tmp_rel = "src/.olem-tmp-22222222222222222222222222222222";
        fs::write(root.join(tracked_tmp_rel), "tracked fixture v1\n").unwrap();
        fs::write(root.join(force_tracked_rb_rel), "force tracked rb v1\n").unwrap();

        assert!(
            Command::new("git")
                .args(["add", "--", ".gitignore", tracked_tmp_rel])
                .current_dir(root)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("git")
                .args(["add", "-f", "--", force_tracked_rb_rel])
                .current_dir(root)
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
                    "track staging-named fixtures",
                ])
                .current_dir(root)
                .status()
                .unwrap()
                .success()
        );

        // Also place an UNTRACKED transient staging file on disk.
        fs::write(root.join(untracked_tmp_rel), "untracked staging v1\n").unwrap();

        let snap = create_frozen_snapshot(root, &[]).unwrap();
        let snap_root = snap.temp_dir.path();
        let computed_id = compute_input_snapshot_id(root, &[]).unwrap();
        assert_eq!(snap.input_snapshot_id, computed_id);
        assert_eq!(
            fs::read_to_string(snap_root.join(tracked_tmp_rel)).unwrap(),
            "tracked fixture v1\n"
        );
        assert_eq!(
            fs::read_to_string(snap_root.join(force_tracked_rb_rel)).unwrap(),
            "force tracked rb v1\n"
        );
        assert!(!snap_root.join(untracked_tmp_rel).exists());

        // Changing UNTRACKED staging file does NOT change `input_snapshot_id`.
        fs::write(root.join(untracked_tmp_rel), "untracked staging v2\n").unwrap();
        assert_eq!(compute_input_snapshot_id(root, &[]).unwrap(), computed_id);

        // Changing Git-TRACKED `.olem-tmp-*` fixture DOES change `input_snapshot_id`.
        fs::write(root.join(tracked_tmp_rel), "tracked fixture v2\n").unwrap();
        assert_ne!(compute_input_snapshot_id(root, &[]).unwrap(), computed_id);
    }

    #[test]
    fn go_plan_scopes_to_changed_package_dirs_and_defaults_to_all() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join("go.mod"), "module example.com/m\n\ngo 1.21\n").unwrap();
        let default_req = VerifyRequest::default();
        let plan = resolve_verify_plan(root, root, &default_req).unwrap();
        assert_eq!(plan.toolchain, "go");
        assert_eq!(plan.commands, vec!["go test ./...".to_string()]);

        let scoped = VerifyRequest {
            changed_files: vec![
                "main.go".into(),
                "pkg/util/util.go".into(),
                "pkg/util/util_test.go".into(),
                "README.md".into(),
            ],
            ..Default::default()
        };
        let plan = resolve_verify_plan(root, root, &scoped).unwrap();
        assert_eq!(plan.toolchain, "go");
        assert_eq!(
            plan.commands,
            vec![
                "go test .".to_string(),
                format!("go test {}", dap::quote_shell_arg("./pkg/util")),
            ]
        );

        let non_go = VerifyRequest {
            changed_files: vec!["README.md".into()],
            ..Default::default()
        };
        let plan = resolve_verify_plan(root, root, &non_go).unwrap();
        assert_eq!(plan.commands, vec!["go test ./...".to_string()]);
    }

    #[test]
    fn go_test_count_parser_only_reports_zero_for_all_empty_packages() {
        assert_eq!(
            parse_executed_test_count(
                "go",
                "?   \texample.com/m\t[no test files]\n?   \texample.com/m/x\t[no test files]\n"
            ),
            Some(0)
        );
        assert_eq!(
            parse_executed_test_count("go", "ok  \texample.com/m\t0.1s [no tests to run]\n"),
            Some(0)
        );
        assert_eq!(
            parse_executed_test_count(
                "go",
                "?   \texample.com/m\t[no test files]\nok  \texample.com/m/x\t0.2s\n"
            ),
            None
        );
        assert_eq!(
            parse_executed_test_count("go", "FAIL\texample.com/m [build failed]\n"),
            None
        );
        assert_eq!(parse_executed_test_count("go", "no output\n"), None);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn seatbelt_profile_allows_git_config_reads_but_denies_git_credentials() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let spec = build_sandbox_spec(
            root,
            &root.join(".git"),
            &root.join("snap"),
            &root.join("target"),
            "copy",
        );
        let Some(profile) = spec.seatbelt_profile else {
            return;
        };
        let home = std::env::var("HOME").unwrap();
        let home = fs::canonicalize(&home).unwrap_or_else(|_| PathBuf::from(&home));
        let home_s = escape_sbpl_string(&home);
        let allow_cfg = format!("(allow file-read* (literal \"{home_s}/.gitconfig\"))");
        let allow_xdg = format!("(allow file-read* (literal \"{home_s}/.config/git/config\"))");
        let allow_toolcache = format!("(allow file-read* (subpath \"{home_s}/hostedtoolcache\"))");
        assert!(
            profile.contains(&allow_cfg),
            "missing .gitconfig read allow"
        );
        assert!(
            profile.contains(&allow_xdg),
            "missing xdg git config read allow"
        );
        assert!(
            profile.contains(&allow_toolcache),
            "missing hostedtoolcache read allow"
        );
        for denied in [".git-credentials", ".config/git/credentials"] {
            let deny = format!("(deny file-read* (literal \"{home_s}/{denied}\"))");
            let pos = profile
                .rfind(&deny)
                .unwrap_or_else(|| panic!("missing deny for {denied}"));
            assert!(
                !profile[pos..].contains(&format!(
                    "(allow file-read* (literal \"{home_s}/{denied}\"))"
                )),
                "{denied} re-allowed after deny"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn parallel_snapshot_sync_is_deterministic_and_preserves_modes_and_incremental_edits() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap().join("repo");
        for d in 0..40 {
            fs::create_dir_all(root.join(format!("d{d:02}"))).unwrap();
            for f in 0..10 {
                fs::write(
                    root.join(format!("d{d:02}/f{f}.txt")),
                    format!("content {d} {f}\n"),
                )
                .unwrap();
            }
        }
        fs::create_dir_all(root.join("ro")).unwrap();
        fs::write(root.join("ro/inside.txt"), "read only dir file\n").unwrap();
        fs::set_permissions(root.join("ro"), fs::Permissions::from_mode(0o555)).unwrap();
        fs::write(root.join("run.sh"), "#!/bin/sh\necho hi\n").unwrap();
        fs::set_permissions(root.join("run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink("d00/f0.txt", root.join("link")).unwrap();

        let snap_a = create_frozen_snapshot(&root, &[]).unwrap();
        let snap_b = create_frozen_snapshot(&root, &[]).unwrap();
        assert_eq!(snap_a.input_snapshot_id, snap_b.input_snapshot_id);
        let keys_a: Vec<&String> = snap_a.file_hashes.keys().collect();
        let keys_b: Vec<&String> = snap_b.file_hashes.keys().collect();
        assert_eq!(keys_a.len(), 402);
        assert_eq!(keys_a, keys_b);
        let ro_mode = fs::metadata(snap_a.temp_dir.path().join("ro"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(ro_mode, 0o555);
        let exe_mode = fs::metadata(snap_a.temp_dir.path().join("run.sh"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(exe_mode, 0o755);
        assert_eq!(
            fs::read_link(snap_a.temp_dir.path().join("link")).unwrap(),
            Path::new("d00/f0.txt")
        );
        drop(snap_a);
        drop(snap_b);

        let cache_dir = tempdir().unwrap();
        let repo = discover_repo(&root);
        let first = create_frozen_snapshot_for_repo_in_cache(
            &root,
            &repo,
            &[],
            true,
            Some(cache_dir.path()),
        )
        .unwrap();
        let first_id = first.input_snapshot_id.clone();
        let first_keys: Vec<String> = first.file_hashes.keys().cloned().collect();
        drop(first);
        for (d, f) in [(1, 2), (7, 3), (39, 9)] {
            fs::write(
                root.join(format!("d{d:02}/f{f}.txt")),
                format!("EDITED {d} {f} with longer content\n"),
            )
            .unwrap();
        }
        let second = create_frozen_snapshot_for_repo_in_cache(
            &root,
            &repo,
            &[],
            true,
            Some(cache_dir.path()),
        )
        .unwrap();
        assert_ne!(first_id, second.input_snapshot_id);
        let second_keys: Vec<String> = second.file_hashes.keys().cloned().collect();
        assert_eq!(first_keys, second_keys);
        assert_eq!(
            fs::read_to_string(second.temp_dir.path().join("d07/f3.txt")).unwrap(),
            "EDITED 7 3 with longer content\n"
        );
        let serial_ref = create_frozen_snapshot(&root, &[]).unwrap();
        assert_eq!(serial_ref.input_snapshot_id, second.input_snapshot_id);
        let ro_mode = fs::metadata(second.temp_dir.path().join("ro"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(ro_mode, 0o555);
        fs::set_permissions(root.join("ro"), fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[tokio::test]
    async fn backwards_mtime_restore_forces_cargo_rebuild_without_stale_false_pass() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"mtime_guard\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            root.join("src/lib.rs"),
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\n#[cfg(test)]\nmod t { #[test] fn ok() { assert_eq!(super::add(2, 2), 4); } }\n",
        )
        .unwrap();

        let pass_res = run_verify(
            root,
            &VerifyRequest {
                scope: VerifyScope::Full,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert!(pass_res.passed, "initial passing version must pass");

        // Replace `src/lib.rs` with broken logic AND backdate its mtime by 1 hour (simulating `cp -p` / backup restore)
        let lib_path = root.join("src/lib.rs");
        fs::write(
            &lib_path,
            "pub fn add(a: i32, b: i32) -> i32 { a - b }\n#[cfg(test)]\nmod t { #[test] fn ok() { assert_eq!(super::add(2, 2), 4); } }\n",
        )
        .unwrap();
        let past = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
        fs::OpenOptions::new()
            .write(true)
            .open(&lib_path)
            .unwrap()
            .set_modified(past)
            .unwrap();

        let fail_res = run_verify(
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
            !fail_res.passed,
            "backwards-mtime content edit MUST trigger Cargo rebuild and catch test failure! output:\n{}",
            fail_res.output
        );
    }
}
