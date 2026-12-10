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

fn snapshot_semaphore() -> &'static Arc<Semaphore> {
    static SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEM.get_or_init(|| Arc::new(Semaphore::new(MAX_CONCURRENT_SNAPSHOTS)))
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
        .clone()
        .acquire_owned()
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
    let target_cache = prepare_verify_target_cache_dir(&repo)?;
    let canon_target_dir =
        fs::canonicalize(target_cache.path()).unwrap_or_else(|_| target_cache.path().to_path_buf());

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

    // 4. Determine execution plan — keep `frozen` and `_verify_permit` alive inside `spawn_blocking`
    //    so cancelling `run_verify_with_hook` cannot drop `FrozenSnapshot` while `cargo metadata` runs.
    let (frozen, _verify_permit, plan_opt) = {
        let root_for_plan = canon_root.clone();
        let snap_for_plan = snap_path.clone();
        let req_for_plan = request.clone();
        tokio::task::spawn_blocking(move || {
            let plan = resolve_verify_plan_with_net(
                &root_for_plan,
                &snap_for_plan,
                &req_for_plan,
                effective_allow_network,
            );
            (frozen, _verify_permit, plan)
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
                "no supported toolchain manifest (Cargo.toml / package.json / pyproject.toml / go.mod / pom.xml / build.gradle / CMakeLists.txt) found"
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
        // Clear `sized_at_epoch_secs` and advance `generation` BEFORE `_lock` drops so any
        // lock-free GC that ran mid-build cannot freeze an under-counted `approx_bytes` hint.
        if let SnapshotBacking::Persistent { meta_dir, .. } = &self.backing
            && let Some(mut meta) = read_cache_entry_meta(meta_dir)
        {
            meta.last_used_epoch_secs = current_epoch_secs().max(meta.last_used_epoch_secs);
            meta.sized_at_epoch_secs = None;
            meta.generation = meta.generation.wrapping_add(1);
            write_cache_entry_meta(meta_dir, &meta);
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
    resolve_verify_plan_with_net(orig_root, work_root, request, false)
}

fn resolve_verify_plan_with_net(
    orig_root: &Path,
    work_root: &Path,
    request: &VerifyRequest,
    allow_network: bool,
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
        Some(plan_pytest_verify(work_root, request))
    } else if work_root.join("go.mod").exists() {
        Some(plan_go_verify(request))
    } else if work_root.join("pom.xml").exists() {
        Some(plan_maven_verify(work_root, request, allow_network))
    } else if work_root.join("build.gradle").exists() || work_root.join("build.gradle.kts").exists()
    {
        Some(plan_gradle_verify(work_root, request, allow_network))
    } else {
        plan_cpp_verify(work_root)
    }
}

fn plan_pytest_verify(work_root: &Path, request: &VerifyRequest) -> VerifyPlan {
    if request.scope == VerifyScope::Affected && !request.changed_files.is_empty() {
        let mut targets: BTreeSet<String> = BTreeSet::new();
        for f in &request.changed_files {
            let norm = f.replace('\\', "/").trim_start_matches("./").to_string();
            if !norm.ends_with(".py") {
                continue;
            }
            let base = Path::new(&norm)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            if (base.starts_with("test_") || base.ends_with("_test.py"))
                && work_root.join(&norm).is_file()
            {
                targets.insert(norm);
                continue;
            }
            let stem = Path::new(&norm)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            if stem.is_empty() || stem == "__init__" {
                continue;
            }
            let parent = Path::new(&norm)
                .parent()
                .and_then(|p| p.to_str())
                .unwrap_or("");
            let stripped_parent = parent.strip_prefix("src/").unwrap_or(parent);
            let mut candidates = vec![
                format!("tests/test_{stem}.py"),
                format!("tests/{stem}_test.py"),
            ];
            if !parent.is_empty() {
                candidates.push(format!("{parent}/test_{stem}.py"));
                candidates.push(format!("{parent}/{stem}_test.py"));
            }
            if !stripped_parent.is_empty() {
                candidates.push(format!("tests/{stripped_parent}/test_{stem}.py"));
                candidates.push(format!("tests/{stripped_parent}/{stem}_test.py"));
            }
            for cand in candidates {
                if work_root.join(&cand).is_file() {
                    targets.insert(cand);
                }
            }
        }
        if !targets.is_empty() {
            let args: Vec<String> = targets.iter().map(|t| dap::quote_shell_arg(t)).collect();
            return VerifyPlan {
                toolchain: "pytest".to_string(),
                commands: vec![format!("pytest -q {}", args.join(" "))],
                fallback_commands: vec!["pytest -q".to_string()],
                selection_rationale: format!(
                    "detected Python project; running pytest for {} affected test file(s)",
                    targets.len()
                ),
                uncovered_scope: vec![],
            };
        }
    }
    VerifyPlan {
        toolchain: "pytest".to_string(),
        commands: vec!["pytest -q".to_string()],
        fallback_commands: vec![],
        selection_rationale: "detected Python test project; running pytest".to_string(),
        uncovered_scope: vec![],
    }
}

fn find_matching_java_test_stems(work_root: &Path, changed_files: &[String]) -> Vec<String> {
    let mut wanted: BTreeSet<String> = BTreeSet::new();
    for f in changed_files {
        let norm = f.replace('\\', "/");
        if !norm.ends_with(".java") {
            continue;
        }
        let Some(stem) = Path::new(&norm).file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if stem.is_empty() {
            continue;
        }
        if stem.ends_with("Test") || stem.ends_with("Tests") || stem.ends_with("IT") {
            wanted.insert(stem.to_string());
        } else {
            wanted.insert(format!("{stem}Test"));
            wanted.insert(format!("{stem}Tests"));
            if let Some(base) = stem.strip_suffix("Impl")
                && !base.is_empty()
            {
                wanted.insert(format!("{base}Test"));
                wanted.insert(format!("{base}Tests"));
            }
        }
    }
    if wanted.is_empty() {
        return Vec::new();
    }

    let mut found: BTreeSet<String> = BTreeSet::new();
    for entry in WalkBuilder::new(work_root)
        .hidden(true)
        .git_ignore(true)
        .max_depth(Some(12))
        .build()
        .flatten()
    {
        let p = entry.path();
        if !p.is_file() || p.extension().and_then(OsStr::to_str) != Some("java") {
            continue;
        }
        if let Some(stem) = p.file_stem().and_then(OsStr::to_str)
            && wanted.contains(stem)
        {
            found.insert(stem.to_string());
        }
    }
    found.into_iter().collect()
}

fn plan_maven_verify(work_root: &Path, request: &VerifyRequest, allow_network: bool) -> VerifyPlan {
    let runner = if work_root.join("mvnw").is_file() {
        "./mvnw"
    } else {
        "mvn"
    };
    let net_flag = if allow_network { "" } else { " -o" };
    let full_cmd = format!("{runner} -B{net_flag} test");

    if request.scope == VerifyScope::Affected && !request.changed_files.is_empty() {
        let matched = find_matching_java_test_stems(work_root, &request.changed_files);
        if !matched.is_empty() {
            let csv = matched.join(",");
            let targeted = format!(
                "{runner} -B{net_flag} test {} -Dsurefire.failIfNoSpecifiedTests=false",
                dap::quote_shell_arg(&format!("-Dtest={csv}"))
            );
            return VerifyPlan {
                toolchain: "maven".to_string(),
                commands: vec![targeted],
                fallback_commands: vec![full_cmd],
                selection_rationale: format!(
                    "detected Maven project; running targeted Surefire test(s) for {} matched class(es)",
                    matched.len()
                ),
                uncovered_scope: vec![],
            };
        }
    }
    VerifyPlan {
        toolchain: "maven".to_string(),
        commands: vec![full_cmd],
        fallback_commands: vec![],
        selection_rationale: "detected Maven project (pom.xml); running mvn test".to_string(),
        uncovered_scope: vec![],
    }
}

fn plan_gradle_verify(work_root: &Path, request: &VerifyRequest, allow_network: bool) -> VerifyPlan {
    let runner = if work_root.join("gradlew").is_file() {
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
            let targeted = format!("{runner} {base_flags} test {}", filters.join(" "));
            return VerifyPlan {
                toolchain: "gradle".to_string(),
                commands: vec![targeted],
                fallback_commands: vec![full_cmd],
                selection_rationale: format!(
                    "detected Gradle project; running targeted tests for {} matched class(es)",
                    matched.len()
                ),
                uncovered_scope: vec![],
            };
        }
    }
    VerifyPlan {
        toolchain: "gradle".to_string(),
        commands: vec![full_cmd],
        fallback_commands: vec![],
        selection_rationale: "detected Gradle project; running gradle test (--no-daemon)"
            .to_string(),
        uncovered_scope: vec![],
    }
}

fn plan_cpp_verify(work_root: &Path) -> Option<VerifyPlan> {
    if work_root.join("build/CTestTestfile.cmake").is_file() {
        return Some(VerifyPlan {
            toolchain: "ctest".to_string(),
            commands: vec!["ctest --test-dir build --output-on-failure".to_string()],
            fallback_commands: vec![],
            selection_rationale: "detected CMake/CTest build directory; running ctest".to_string(),
            uncovered_scope: vec![],
        });
    }
    if work_root.join("CTestTestfile.cmake").is_file() {
        return Some(VerifyPlan {
            toolchain: "ctest".to_string(),
            commands: vec!["ctest --output-on-failure".to_string()],
            fallback_commands: vec![],
            selection_rationale: "detected CTestTestfile.cmake; running ctest".to_string(),
            uncovered_scope: vec![],
        });
    }
    if work_root.join("CMakeLists.txt").is_file() && work_root.join("build").is_dir() {
        return Some(VerifyPlan {
            toolchain: "ctest".to_string(),
            commands: vec!["cmake --build build && ctest --test-dir build --output-on-failure".to_string()],
            fallback_commands: vec![],
            selection_rationale: "detected CMakeLists.txt with build/; building and running ctest"
                .to_string(),
            uncovered_scope: vec![],
        });
    }
    let makefile = work_root.join("Makefile");
    if makefile.is_file()
        && let Ok(text) = fs::read_to_string(&makefile)
        && (text.starts_with("test:") || text.contains("\ntest:"))
    {
        return Some(VerifyPlan {
            toolchain: "make".to_string(),
            commands: vec!["make test".to_string()],
            fallback_commands: vec![],
            selection_rationale: "detected Makefile `test:` target; running make test".to_string(),
            uncovered_scope: vec![],
        });
    }
    None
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
        hard_deny_files.push(".npmrc");
        hard_deny_files.push(".m2/settings.xml");
        hard_deny_files.push(".gradle/gradle.properties");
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
    if let Ok(cc) = std::env::var("CCACHE_DIR")
        && !cc.trim().is_empty()
    {
        candidates.push(PathBuf::from(cc));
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

fn wrap_unix_shell_pipefail(shell_cmd: &str) -> String {
    format!("(set -o pipefail) 2>/dev/null && set -o pipefail\n{shell_cmd}")
}

fn build_sandboxed_command(spec: &SandboxSpec, shell_cmd: &str) -> tokio::process::Command {
    if spec.seatbelt_profile.is_some() {
        build_sandboxed_argv_command(
            spec,
            OsStr::new("/bin/sh"),
            &["-c".to_string(), wrap_unix_shell_pipefail(shell_cmd)],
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
            &["-c".to_string(), wrap_unix_shell_pipefail(shell_cmd)],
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
    out: &mut Vec<u8>,
) {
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
}

// The proto guard only kills on Drop on Windows. Cancellation must kill Unix groups too.
pub(crate) struct VerifyProcessGuard(pub(crate) olem_proto::ProcessTreeGuard);

impl Drop for VerifyProcessGuard {
    fn drop(&mut self) {
        self.0.kill_tree();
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
    // Queue time is not charged to the command: a queued command is not a timed-out one.
    let _permit = execution_semaphore()
        .acquire()
        .await
        .context("verification execution semaphore closed")?;
    execute_command_unqueued(spec, cmd_str, snap_path, canon_target_dir, timeout_dur).await
}

pub(crate) async fn execute_command_unqueued(
    spec: &SandboxSpec,
    cmd_str: &str,
    snap_path: &Path,
    canon_target_dir: &Path,
    timeout_dur: Duration,
) -> Result<CommandRunResult> {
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
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("failed to spawn verification command: {label}"))?;

    let tree_guard = VerifyProcessGuard(olem_proto::ProcessTreeGuard::attach_tokio_child(
        &child,
        olem_proto::JobQuotaLimits {
            process_memory_bytes: Some(4usize * 1024 * 1024 * 1024),
            active_processes: Some(64),
            isolate_ui: true,
        },
    ));
    let stdout_pipe = child.stdout.take().expect("piped stdout");
    let stderr_pipe = child.stderr.take().expect("piped stderr");
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    // Structured concurrency: dropping this future closes both pipes, with no detached readers.
    let result = tokio::time::timeout_at(deadline, async {
        let (status, (), ()) = tokio::join!(
            child.wait(),
            read_stream_bounded(stdout_pipe, MAX_STREAM_CAPTURE_BYTES, &mut stdout),
            read_stream_bounded(stderr_pipe, MAX_STREAM_CAPTURE_BYTES, &mut stderr),
        );
        status
    })
    .await;
    match result {
        Ok(wait_res) => {
            let status = wait_res
                .with_context(|| format!("failed waiting on verification command: {label}"))?;
            Ok(CommandRunResult {
                passed: status.success(),
                exit_code: status.code().unwrap_or(-1),
                stdout,
                stderr,
                timed_out: false,
            })
        }
        Err(_) => {
            tree_guard.0.kill_tree();
            let _ = child.start_kill();
            // Bounded reaping only; never wait for inherited pipe EOF after the deadline.
            let _ = tokio::time::timeout(Duration::from_millis(250), child.wait()).await;
            Ok(timeout_result(stdout, stderr))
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
        "maven" => parse_maven_test_count(raw_output),
        "gradle" => parse_gradle_test_count(raw_output),
        "ctest" => parse_ctest_test_count(raw_output),
        _ => None,
    }
}

fn parse_maven_test_count(raw_output: &str) -> Option<usize> {
    let mut saw = false;
    let mut total = 0usize;
    for line in raw_output.lines() {
        // Surefire prints: `[INFO] Tests run: 5, Failures: 0, Errors: 0, Skipped: 1`
        // Ignore the per-class line when `Time elapsed:` is on it? Wait: Surefire also emits a final `Results:` block;
        // prefer counting lines under `Results:` if present, else sum all `Tests run:` lines without `Time elapsed:`.
        if line.contains("Tests run:") && !line.contains("Time elapsed:")
            && let Some(idx) = line.find("Tests run:")
        {
            let rest = line[idx + "Tests run:".len()..].trim();
            let num_s = rest.split([',', ' ']).next().unwrap_or("").trim();
            if let Ok(n) = num_s.parse::<usize>() {
                saw = true;
                total += n;
            }
        }
    }
    if !saw {
        for line in raw_output.lines() {
            if let Some(idx) = line.find("Tests run:") {
                let rest = line[idx + "Tests run:".len()..].trim();
                let num_s = rest.split([',', ' ']).next().unwrap_or("").trim();
                if let Ok(n) = num_s.parse::<usize>() {
                    saw = true;
                    total += n;
                }
            }
        }
    }
    saw.then_some(total)
}

fn parse_gradle_test_count(raw_output: &str) -> Option<usize> {
    let mut saw_no_source = false;
    for line in raw_output.lines() {
        let t = line.trim();
        if t.contains(":test NO-SOURCE") || t.contains("No tests found for given includes") {
            saw_no_source = true;
        }
        // e.g. `12 tests completed, 1 failed` or `1 test completed`
        let toks: Vec<&str> = t.split_whitespace().collect();
        for win in toks.windows(3) {
            if (win[1] == "tests" || win[1] == "test")
                && win[2].starts_with("completed")
                && let Ok(n) = win[0].parse::<usize>()
            {
                return Some(n);
            }
        }
    }
    if saw_no_source {
        Some(0)
    } else {
        // Quiet passing Gradle plain console does not always print numeric counts;
        // return None so passing builds are never falsely flagged as `zero_tests_executed`.
        None
    }
}

fn parse_ctest_test_count(raw_output: &str) -> Option<usize> {
    for line in raw_output.lines() {
        let t = line.trim();
        if t.contains("No tests were found") {
            return Some(0);
        }
        if t.contains("% tests passed")
            && let Some(idx) = t.find("out of ")
        {
            let rest = t[idx + "out of ".len()..].trim();
            let num_s = rest.split_whitespace().next().unwrap_or("");
            if let Ok(n) = num_s.parse::<usize>() {
                return Some(n);
            }
        }
    }
    None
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
    has_other_targets: bool,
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

fn build_cargo_metadata_sandbox_and_cmd(
    orig_root: &Path,
    snap_path: &Path,
    scratch_path: &Path,
    request: &VerifyRequest,
) -> Result<(SandboxSpec, PathBuf, PathBuf, String)> {
    let canon_orig = fs::canonicalize(orig_root).unwrap_or_else(|_| orig_root.to_path_buf());
    let canon_snap = fs::canonicalize(snap_path).unwrap_or_else(|_| snap_path.to_path_buf());
    let same_root = canon_orig == canon_snap;
    let (effective_snap, effective_target, cmd_str) = if same_root {
        let meta_snap = scratch_path.join("snap");
        let meta_target = scratch_path.join("target");
        fs::create_dir_all(&meta_snap)?;
        fs::create_dir_all(&meta_target)?;
        let manifest_path = canon_orig.join("Cargo.toml");
        let cmd = format!(
            "cargo metadata --no-deps --format-version 1 --offline --locked --manifest-path {}",
            dap::quote_shell_arg(&manifest_path.to_string_lossy())
        );
        (meta_snap, meta_target, cmd)
    } else {
        (
            snap_path.to_path_buf(),
            scratch_path.to_path_buf(),
            "cargo metadata --no-deps --format-version 1 --offline --locked".to_string(),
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
    if same_root
        && let Some(ref mut profile) = spec.seatbelt_profile
    {
        // Permit read-only manifest access when `orig_root` sits under `$HOME` without
        // EVER re-allowing `file-write*` on `orig_root`.
        let homes = collect_macos_home_variants(request.client_env.get("HOME").map(String::as_str));
        let is_home_root = homes.iter().any(|h| *h == orig_root || *h == canon_orig);
        if !is_home_root {
            let mut ro_allows = String::new();
            for home_p in &homes {
                append_ancestor_metadata_allows(&mut ro_allows, orig_root, home_p);
                if canon_orig != orig_root {
                    append_ancestor_metadata_allows(&mut ro_allows, &canon_orig, home_p);
                }
            }
            let orig_s = escape_sbpl_string(orig_root);
            ro_allows.push_str(&format!("(allow file-read* (subpath \"{orig_s}\")) "));
            if canon_orig != orig_root {
                let orig_cs = escape_sbpl_string(&canon_orig);
                ro_allows.push_str(&format!("(allow file-read* (subpath \"{orig_cs}\")) "));
            }
            profile.push(' ');
            profile.push_str(&ro_allows);
        }
    }
    spec.client_env = request.client_env.clone();
    Ok((spec, effective_snap, effective_target, cmd_str))
}

#[derive(Debug, Clone)]
struct CachedCargoPkgSpec {
    name: String,
    rel_dir: String,
    has_lib: bool,
    lib_src_rel: Option<String>,
    lib_supports_doctest: bool,
    has_other_targets: bool,
    bins: Vec<(String, String)>,
    integration_tests_rel: Vec<(String, String)>,
    deps: BTreeSet<String>,
}

type CargoMetadataCacheMap = HashMap<PathBuf, (blake3::Hash, Vec<CachedCargoPkgSpec>)>;

const MAX_CARGO_METADATA_CACHE_ENTRIES: usize = 32;

fn cargo_metadata_cache() -> &'static std::sync::Mutex<CargoMetadataCacheMap> {
    static CACHE: OnceLock<std::sync::Mutex<CargoMetadataCacheMap>> = OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

fn hash_optional_file_bytes(hasher: &mut blake3::Hasher, label: &str, path: &Path) {
    hasher.update(label.as_bytes());
    hasher.update(b"\0");
    match fs::read(path) {
        Ok(bytes) => {
            hasher.update(&[1]);
            hasher.update(&(bytes.len() as u64).to_le_bytes());
            hasher.update(&bytes);
        }
        Err(_) => {
            hasher.update(&[0]);
        }
    }
}

fn hash_dir_entries_shallow(
    hasher: &mut blake3::Hasher,
    label: &str,
    dir: &Path,
    depth: usize,
) {
    hasher.update(label.as_bytes());
    hasher.update(b"\0");
    let Ok(rd) = fs::read_dir(dir) else {
        hasher.update(&[0]);
        return;
    };
    hasher.update(&[1]);
    let mut entries: Vec<(String, bool, PathBuf)> = Vec::new();
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let is_dir = entry.file_type().is_ok_and(|ft| ft.is_dir());
        entries.push((name, is_dir, entry.path()));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, is_dir, path) in entries {
        if is_dir && depth > 1 {
            hasher.update(b"D:");
            hasher.update(name.as_bytes());
            hasher.update(b"\0");
            hash_dir_entries_shallow(hasher, &name, &path, depth - 1);
        } else if !is_dir && name.ends_with(".rs") {
            hasher.update(b"F:");
            hasher.update(name.as_bytes());
            hasher.update(b"\0");
        } else if is_dir {
            hasher.update(b"d:");
            hasher.update(name.as_bytes());
            hasher.update(b"\0");
        }
    }
}

fn collect_cargo_manifest_rel_dirs(
    _root: &Path,
    dir: &Path,
    rel_prefix: &str,
    depth: usize,
    out: &mut Vec<String>,
) {
    if dir.join("Cargo.toml").is_file() {
        out.push(rel_prefix.to_string());
    }
    if depth == 0 {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut subdirs: Vec<(String, PathBuf)> = Vec::new();
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if matches!(name.as_str(), ".git" | "target" | "node_modules") || name.starts_with(".olem")
        {
            continue;
        }
        if entry.file_type().is_ok_and(|ft| ft.is_dir()) {
            subdirs.push((name, entry.path()));
        }
    }
    subdirs.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, sub_path) in subdirs {
        let next_rel = if rel_prefix.is_empty() {
            name
        } else {
            format!("{rel_prefix}/{name}")
        };
        collect_cargo_manifest_rel_dirs(_root, &sub_path, &next_rel, depth - 1, out);
    }
}

fn compute_cargo_structure_fingerprint(snap_path: &Path) -> Option<blake3::Hash> {
    if !snap_path.join("Cargo.toml").is_file() {
        return None;
    }
    let mut hasher = blake3::Hasher::new();
    hash_optional_file_bytes(&mut hasher, "Cargo.lock", &snap_path.join("Cargo.lock"));
    hash_optional_file_bytes(
        &mut hasher,
        ".cargo/config.toml",
        &snap_path.join(".cargo/config.toml"),
    );
    hash_optional_file_bytes(
        &mut hasher,
        ".cargo/config",
        &snap_path.join(".cargo/config"),
    );

    let mut manifest_dirs = Vec::new();
    collect_cargo_manifest_rel_dirs(snap_path, snap_path, "", 3, &mut manifest_dirs);
    manifest_dirs.sort();
    manifest_dirs.dedup();
    for rel_dir in &manifest_dirs {
        let pkg_dir = if rel_dir.is_empty() {
            snap_path.to_path_buf()
        } else {
            snap_path.join(rel_dir)
        };
        hasher.update(b"PKG:");
        hasher.update(rel_dir.as_bytes());
        hasher.update(b"\0");
        hash_optional_file_bytes(&mut hasher, "Cargo.toml", &pkg_dir.join("Cargo.toml"));
        hasher.update(&[u8::from(pkg_dir.join("build.rs").is_file())]);
        hash_dir_entries_shallow(&mut hasher, "src", &pkg_dir.join("src"), 1);
        hash_dir_entries_shallow(&mut hasher, "src/bin", &pkg_dir.join("src/bin"), 2);
        hash_dir_entries_shallow(&mut hasher, "tests", &pkg_dir.join("tests"), 2);
        hash_dir_entries_shallow(&mut hasher, "examples", &pkg_dir.join("examples"), 2);
        hash_dir_entries_shallow(&mut hasher, "benches", &pkg_dir.join("benches"), 2);
    }
    Some(hasher.finalize())
}

fn materialize_cached_cargo_pkgs(
    canon_snap_prefix: &Path,
    specs: &[CachedCargoPkgSpec],
) -> Vec<CargoPkgMeta> {
    specs
        .iter()
        .map(|s| {
            let pkg_dir = if s.rel_dir.is_empty() {
                canon_snap_prefix.to_path_buf()
            } else {
                canon_snap_prefix.join(&s.rel_dir)
            };
            let has_doctests = s.lib_supports_doctest
                && pkg_has_any_doctest_source(&pkg_dir, s.lib_src_rel.as_deref());
            let integration_tests = s
                .integration_tests_rel
                .iter()
                .map(|(t_name, rel_src)| (t_name.clone(), pkg_dir.join(rel_src)))
                .collect();
            CargoPkgMeta {
                name: s.name.clone(),
                pkg_dir,
                rel_dir: s.rel_dir.clone(),
                has_lib: s.has_lib,
                lib_src_rel: s.lib_src_rel.clone(),
                has_doctests,
                has_other_targets: s.has_other_targets,
                bins: s.bins.clone(),
                integration_tests,
                deps: s.deps.clone(),
            }
        })
        .collect()
}

fn discover_cargo_workspace_packages(
    orig_root: &Path,
    snap_path: &Path,
    request: &VerifyRequest,
) -> Vec<CargoPkgMeta> {
    let canon_orig = fs::canonicalize(orig_root).unwrap_or_else(|_| orig_root.to_path_buf());
    let canon_snap_prefix = fs::canonicalize(snap_path).unwrap_or_else(|_| snap_path.to_path_buf());
    let structure_fp = compute_cargo_structure_fingerprint(&canon_snap_prefix);
    if let Some(fp) = structure_fp
        && let Ok(guard) = cargo_metadata_cache().lock()
        && let Some((cached_fp, specs)) = guard.get(&canon_orig)
        && *cached_fp == fp
    {
        return materialize_cached_cargo_pkgs(&canon_snap_prefix, specs);
    }

    // Also used by the synchronous fingerprint API. An isolated runtime avoids nested
    // block_on, while using the same deadline, process-tree and output limits as tests.
    let meta_out = std::thread::scope(|scope| {
        scope
            .spawn(|| -> Option<CommandRunResult> {
                let scratch = tempfile::tempdir().ok()?;
                let scratch_path = fs::canonicalize(scratch.path()).ok()?;
                let (spec, effective_snap, effective_target, cmd_str) =
                    build_cargo_metadata_sandbox_and_cmd(
                        orig_root,
                        snap_path,
                        &scratch_path,
                        request,
                    )
                    .ok()?;
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .ok()?;
                runtime
                    .block_on(execute_command_unqueued(
                        &spec,
                        &cmd_str,
                        &effective_snap,
                        &effective_target,
                        Duration::from_secs(10),
                    ))
                    .ok()
                    .filter(|o| o.passed)
            })
            .join()
            .ok()
            .flatten()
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
    let mut cached_specs = Vec::new();
    let mut cacheable = structure_fp.is_some();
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
        let rel_dir = match pkg_dir
            .strip_prefix(&canon_snap_prefix)
            .or_else(|_| pkg_dir.strip_prefix(snap_path))
        {
            Ok(r) => r.to_string_lossy().replace('\\', "/"),
            Err(_) => {
                cacheable = false;
                String::new()
            }
        };
        if !rel_dir.is_empty() && rel_dir.split('/').count() > 3 {
            cacheable = false;
        }

        let mut has_lib = false;
        let mut lib_src_rel: Option<String> = None;
        let mut lib_supports_doctest = false;
        let mut has_doctests = false;
        let mut has_other_targets = false;
        let mut bins = Vec::new();
        let mut integration_tests = Vec::new();
        let mut integration_tests_rel = Vec::new();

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
                    if supports_doc && doctest_enabled {
                        lib_supports_doctest = true;
                        if pkg_has_any_doctest_source(&pkg_dir, lib_src_rel.as_deref()) {
                            has_doctests = true;
                        }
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
                    if let Ok(rel_test) = canon_src.strip_prefix(&pkg_dir) {
                        integration_tests_rel.push((
                            t_name.to_string(),
                            rel_test.to_string_lossy().replace('\\', "/"),
                        ));
                    } else {
                        cacheable = false;
                    }
                    integration_tests.push((t_name.to_string(), canon_src));
                }
                if kinds.iter().any(|k| matches!(*k, "example" | "bench")) {
                    has_other_targets = true;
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

        cached_specs.push(CachedCargoPkgSpec {
            name: name.to_string(),
            rel_dir: rel_dir.clone(),
            has_lib,
            lib_src_rel: lib_src_rel.clone(),
            lib_supports_doctest,
            has_other_targets,
            bins: bins.clone(),
            integration_tests_rel,
            deps: deps.clone(),
        });
        result.push(CargoPkgMeta {
            name: name.to_string(),
            pkg_dir,
            rel_dir,
            has_lib,
            lib_src_rel,
            has_doctests,
            has_other_targets,
            bins,
            integration_tests,
            deps,
        });
    }

    if result.is_empty() {
        fallback_single_pkg_meta(snap_path)
    } else {
        if cacheable
            && let Some(fp) = structure_fp
            && let Ok(mut guard) = cargo_metadata_cache().lock()
        {
            if guard.len() >= MAX_CARGO_METADATA_CACHE_ENTRIES && !guard.contains_key(&canon_orig) {
                guard.clear();
            }
            guard.insert(canon_orig, (fp, cached_specs));
        }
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
        has_other_targets: snap_path.join("examples").is_dir() || snap_path.join("benches").is_dir(),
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

fn minimal_cargo_filters(filters: &BTreeSet<String>) -> BTreeSet<String> {
    filters
        .iter()
        .filter(|filter| {
            !filters
                .iter()
                .any(|other| other != *filter && filter.contains(other.as_str()))
        })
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
        arg.to_string()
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
            1 => {
                let f = minimal_lib.iter().next().expect("minimal_lib len == 1");
                commands.push(format!("cargo test{pkg_flag} --lib {}", cargo_plan_arg(f)));
            }
            _ => {
                let filters: Vec<String> = minimal_lib.iter().map(|f| cargo_plan_arg(f)).collect();
                commands.push(format!(
                    "cargo test{pkg_flag} --lib -- {}",
                    filters.join(" ")
                ));
            }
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

fn plan_cargo_verify(orig_root: &Path, snap_path: &Path, req: &VerifyRequest) -> VerifyPlan {
    let pkgs = discover_cargo_workspace_packages(orig_root, snap_path, req);
    if pkgs.iter().all(|p| p.name.is_empty())
        && fs::read_to_string(snap_path.join("Cargo.toml")).is_ok_and(|s| s.contains("[workspace]"))
    {
        return VerifyPlan {
            toolchain: "cargo".into(),
            commands: vec![
                "cargo test --workspace --all-targets --no-fail-fast".into(),
                "cargo test --workspace --doc".into(),
            ],
            fallback_commands: vec![],
            selection_rationale:
                "offline metadata unavailable; conservatively verify workspace including doctests"
                    .into(),
            uncovered_scope: vec![],
        };
    }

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

        lib_filters = minimal_cargo_filters(&lib_filters);
        if !pkg.has_lib && !lib_filters.is_empty() && !pkg.bins.is_empty() {
            for (b_name, _) in &pkg.bins {
                selected_bins.insert(b_name.clone());
            }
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
            commands.push(format!("cargo test{pkg_flag} --all-targets --no-fail-fast"));
            if pkg.has_doctests {
                commands.push(format!("cargo test{pkg_flag} --doc"));
            }
            rationale_parts.push(format!(
                "{pkg_label}: batched full package (fragment threshold)"
            ));
            continue;
        }
        let all_targets_covered = !pkg.has_other_targets
            && (!pkg.has_lib || !selection.lib_filters.is_empty())
            && selection.bins.len() == pkg.bins.len()
            && selection.tests.len() == pkg.integration_tests.len();
        commands.extend(selection.commands(&pkg_flag));
        if !all_targets_covered {
            commands.push(format!("cargo check{pkg_flag} --all-targets"));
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

const NODE_DEPS_MAX_ENTRIES: usize = 200_000;
const NODE_DEPS_MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const NODE_DEPS_SEED_TIMEOUT: Duration = Duration::from_secs(30);
const NODE_DEP_KEY_FILE: &str = ".olem-dep-key";
const NODE_DEP_READY_FILE: &str = ".olem-dep-ready";

const NODE_DEP_MANIFEST_FILES: &[&str] = &[
    "package.json",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lockb",
    "bun.lock",
    ".npmrc",
    ".yarnrc.yml",
];

#[derive(Debug, Clone)]
struct NodeDepsBudget {
    max_entries: usize,
    max_bytes: u64,
    entries_seen: usize,
    bytes_seen: u64,
    deadline: Instant,
}

impl NodeDepsBudget {
    fn default_cap() -> Self {
        Self {
            max_entries: NODE_DEPS_MAX_ENTRIES,
            max_bytes: NODE_DEPS_MAX_BYTES,
            entries_seen: 0,
            bytes_seen: 0,
            deadline: Instant::now() + NODE_DEPS_SEED_TIMEOUT,
        }
    }

    fn record_entry(&mut self, bytes: u64) -> Result<()> {
        anyhow::ensure!(
            Instant::now() < self.deadline,
            "node_modules seeding deadline exceeded"
        );
        self.entries_seen = self.entries_seen.saturating_add(1);
        anyhow::ensure!(
            self.entries_seen <= self.max_entries,
            "node_modules exceeds max entry cap ({})",
            self.max_entries
        );
        self.bytes_seen = self.bytes_seen.saturating_add(bytes);
        anyhow::ensure!(
            self.bytes_seen <= self.max_bytes,
            "node_modules exceeds max byte cap ({})",
            self.max_bytes
        );
        Ok(())
    }
}

fn stamp_node_modules_entry(hasher: &mut blake3::Hasher, label: &str, path: &Path) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    hasher.update(b"nm-entry:");
    hasher.update(label.as_bytes());
    hasher.update(&[0]);
    let ft = meta.file_type();
    if ft.is_symlink() {
        hasher.update(b"l:");
        if let Ok(target) = fs::read_link(path) {
            hasher.update(target.to_string_lossy().as_bytes());
        }
    } else if ft.is_file() {
        hasher.update(b"f:");
        if let Some((secs, nanos, len)) = metadata_mtime_tuple(&meta) {
            hasher.update(&secs.to_le_bytes());
            hasher.update(&nanos.to_le_bytes());
            hasher.update(&len.to_le_bytes());
        }
    } else if ft.is_dir() {
        hasher.update(b"d:");
        let pkg_json = path.join("package.json");
        if pkg_json.is_file()
            && let Ok(h) = hash_file_streaming(&pkg_json)
        {
            hasher.update(b"pkg:");
            hasher.update(h.as_bytes());
        } else {
            if let Some((secs, nanos, _)) = metadata_mtime_tuple(&meta) {
                hasher.update(&secs.to_le_bytes());
                hasher.update(&nanos.to_le_bytes());
            }
            if let Ok(rd) = fs::read_dir(path) {
                let mut children: Vec<(String, PathBuf)> = rd
                    .flatten()
                    .map(|e| (e.file_name().to_string_lossy().to_string(), e.path()))
                    .collect();
                children.sort_by(|a, b| a.0.cmp(&b.0));
                for (child_name, child_path) in children.into_iter().take(16) {
                    if let Ok(cm) = fs::symlink_metadata(&child_path)
                        && cm.file_type().is_file()
                        && let Some((secs, nanos, len)) = metadata_mtime_tuple(&cm)
                    {
                        hasher.update(b"c:");
                        hasher.update(child_name.as_bytes());
                        hasher.update(&secs.to_le_bytes());
                        hasher.update(&nanos.to_le_bytes());
                        hasher.update(&len.to_le_bytes());
                    }
                }
            }
        }
    }
    hasher.update(&[0]);
}

fn compute_node_dep_key(canon_root: &Path) -> Option<String> {
    let pkg_json = canon_root.join("package.json");
    let nm_dir = canon_root.join("node_modules");
    if !pkg_json.is_file() || !nm_dir.is_dir() {
        return None;
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"olem-node-deps-v1\0");
    hasher.update(std::env::consts::OS.as_bytes());
    hasher.update(&[0]);
    hasher.update(std::env::consts::ARCH.as_bytes());
    hasher.update(&[0]);

    for name in NODE_DEP_MANIFEST_FILES {
        hasher.update(b"manifest:");
        hasher.update(name.as_bytes());
        hasher.update(&[0]);
        let p = canon_root.join(name);
        if p.is_file()
            && let Ok(h) = hash_file_streaming(&p)
        {
            hasher.update(b"present:");
            hasher.update(h.as_bytes());
        } else {
            hasher.update(b"absent");
        }
        hasher.update(&[0]);
    }

    let nm_pkg_lock = nm_dir.join(".package-lock.json");
    if nm_pkg_lock.is_file()
        && let Ok(h) = hash_file_streaming(&nm_pkg_lock)
    {
        hasher.update(b"nm-lock:");
        hasher.update(h.as_bytes());
        hasher.update(&[0]);
    } else if let Ok(rd) = fs::read_dir(&nm_dir) {
        let mut top_entries: Vec<(String, PathBuf)> = rd
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().to_string();
                if name == NODE_DEP_KEY_FILE {
                    return None;
                }
                Some((name, e.path()))
            })
            .collect();
        top_entries.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, path) in top_entries {
            if name.starts_with('@') && path.is_dir() {
                if let Ok(scope_rd) = fs::read_dir(&path) {
                    let mut scoped: Vec<(String, PathBuf)> = scope_rd
                        .flatten()
                        .map(|e| {
                            (
                                format!("{}/{}", name, e.file_name().to_string_lossy()),
                                e.path(),
                            )
                        })
                        .collect();
                    scoped.sort_by(|a, b| a.0.cmp(&b.0));
                    for (scoped_label, scoped_path) in scoped {
                        stamp_node_modules_entry(&mut hasher, &scoped_label, &scoped_path);
                    }
                }
            } else {
                stamp_node_modules_entry(&mut hasher, &name, &path);
            }
        }
    }

    let hex = hasher.finalize().to_hex().to_string();
    Some(format!("node-{}", &hex[..24]))
}

fn snapshot_node_modules_matches_key(work_dir: &Path, expected_key: &str) -> bool {
    let nm_dir = work_dir.join("node_modules");
    if !nm_dir.is_dir() {
        return false;
    }
    fs::read_to_string(nm_dir.join(NODE_DEP_KEY_FILE))
        .ok()
        .is_some_and(|s| s.trim() == expected_key)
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

fn is_safe_node_modules_symlink(
    src_link: &Path,
    link_target: &Path,
    src_nm_root: &Path,
    canon_workspace: &Path,
) -> bool {
    if link_target.is_absolute() {
        return false;
    }
    let Some(parent) = src_link.parent() else {
        return false;
    };
    let lexical = lexical_normalize_path(&parent.join(link_target));
    let within_src_nm = lexical.starts_with(src_nm_root) && !is_sensitive_path(&lexical);

    let virtual_within_ws = src_link.strip_prefix(src_nm_root).ok().is_some_and(|rel| {
        let virtual_link = canon_workspace.join("node_modules").join(rel);
        virtual_link.parent().is_some_and(|vp| {
            let vlex = lexical_normalize_path(&vp.join(link_target));
            vlex.starts_with(canon_workspace) && !is_sensitive_path(&vlex)
        })
    });

    if !within_src_nm && !virtual_within_ws {
        return false;
    }
    if let Ok(canon_target) = fs::canonicalize(src_link) {
        let canon_nm = fs::canonicalize(src_nm_root).unwrap_or_else(|_| src_nm_root.to_path_buf());
        if !(canon_target.starts_with(&canon_nm) || canon_target.starts_with(canon_workspace)) {
            return false;
        }
        if is_sensitive_path(&canon_target) {
            return false;
        }
    }
    true
}

fn copy_node_modules_tree(
    src_root: &Path,
    dst_root: &Path,
    canon_workspace: &Path,
    budget: &mut NodeDepsBudget,
) -> Result<()> {
    budget.record_entry(0)?;
    fs::create_dir_all(dst_root)?;
    let mut stack = vec![(src_root.to_path_buf(), dst_root.to_path_buf())];
    while let Some((cur_src, cur_dst)) = stack.pop() {
        let rd = fs::read_dir(&cur_src)
            .with_context(|| format!("failed to read node_modules dir {}", cur_src.display()))?;
        for entry in rd {
            let entry = entry?;
            let name = entry.file_name();
            if name == NODE_DEP_KEY_FILE {
                continue;
            }
            let src_p = entry.path();
            let dst_p = cur_dst.join(&name);
            let ft = entry.file_type()?;
            if ft.is_dir() {
                budget.record_entry(0)?;
                fs::create_dir_all(&dst_p)?;
                stack.push((src_p, dst_p));
            } else if ft.is_symlink() {
                budget.record_entry(0)?;
                if let Ok(link_target) = fs::read_link(&src_p)
                    && is_safe_node_modules_symlink(&src_p, &link_target, src_root, canon_workspace)
                {
                    remove_path_any(&dst_p);
                    #[cfg(unix)]
                    {
                        let _ = std::os::unix::fs::symlink(&link_target, &dst_p);
                    }
                    #[cfg(windows)]
                    {
                        let sym_res = if src_p.is_dir() {
                            std::os::windows::fs::symlink_dir(&link_target, &dst_p)
                        } else {
                            std::os::windows::fs::symlink_file(&link_target, &dst_p)
                        };
                        if sym_res.is_err()
                            && let Ok(canon_target) = fs::canonicalize(&src_p)
                            && canon_target.is_file()
                            && !is_sensitive_path(&canon_target)
                        {
                            let len = fs::metadata(&canon_target).map(|m| m.len()).unwrap_or(0);
                            budget.record_entry(len)?;
                            let _ = clone_or_copy_file(&canon_target, &dst_p);
                        }
                    }
                }
            } else if ft.is_file() {
                let len = entry.metadata().map(|m| m.len()).unwrap_or(0);
                budget.record_entry(len)?;
                clone_or_copy_file(&src_p, &dst_p)?;
            }
        }
    }
    Ok(())
}

fn clone_or_copy_node_modules_from_cache(
    cached_nm: &Path,
    snap_nm: &Path,
    canon_workspace: &Path,
    budget: &mut NodeDepsBudget,
) -> Result<()> {
    if snap_nm.exists() || fs::symlink_metadata(snap_nm).is_ok() {
        make_tree_writable_for_remove(snap_nm);
        let _ = fs::remove_dir_all(snap_nm);
    }
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        if let (Ok(c_src), Ok(c_dst)) = (
            CString::new(cached_nm.as_os_str().as_bytes()),
            CString::new(snap_nm.as_os_str().as_bytes()),
        ) {
            // SAFETY: Valid NUL-terminated paths; APFS directory clonefile creates an isolated CoW copy.
            let rc = unsafe { libc::clonefile(c_src.as_ptr(), c_dst.as_ptr(), 0) };
            if rc == 0 {
                return Ok(());
            }
        }
    }
    copy_node_modules_tree(cached_nm, snap_nm, canon_workspace, budget)
}

fn touch_node_deps_cache_meta(
    entry_dir: &Path,
    repo: &olem_proto::RepoIdentity,
    known_bytes: Option<u64>,
) {
    let now_secs = current_epoch_secs();
    let prev = read_cache_entry_meta(entry_dir);
    let approx_bytes = known_bytes.or_else(|| prev.as_ref().and_then(|m| m.approx_bytes));
    let sized_at_epoch_secs = if known_bytes.is_some()
        || prev
            .as_ref()
            .is_some_and(|m| m.approx_bytes.is_some() && m.sized_at_epoch_secs.is_some())
    {
        Some(now_secs)
    } else {
        None
    };
    let meta = VerifyCacheEntryMeta {
        worktree_root: repo.worktree_root.clone(),
        repo_id: repo.repo_id.clone(),
        worktree_id: repo.worktree_id.clone(),
        last_used_epoch_secs: now_secs,
        approx_bytes,
        sized_at_epoch_secs,
        generation: prev.map_or(1, |m| m.generation.wrapping_add(1)),
    };
    write_cache_entry_meta(entry_dir, &meta);
}

fn seed_snapshot_node_modules(
    canon_root: &Path,
    snap_root: &Path,
    repo: &olem_proto::RepoIdentity,
    cache_base: &Path,
    dep_key: &str,
    budget: NodeDepsBudget,
) -> Result<bool> {
    let node_deps_root = cache_base.join("node_deps");
    let entry_dir = node_deps_root.join(dep_key);
    let cached_nm = entry_dir.join("node_modules");
    let ready_file = entry_dir.join(NODE_DEP_READY_FILE);
    let snap_nm = snap_root.join("node_modules");

    if snapshot_node_modules_matches_key(snap_root, dep_key) {
        if entry_dir.is_dir() {
            touch_node_deps_cache_meta(&entry_dir, repo, None);
        }
        return Ok(true);
    }

    fs::create_dir_all(&node_deps_root)?;

    // Fast path: shared lease on an already-ready cached base.
    if let Ok(Some(_shared_lease)) = try_cache_lease_mode(&entry_dir, false, true)
        && cached_nm.is_dir()
        && fs::read_to_string(&ready_file)
            .ok()
            .as_deref()
            .map(str::trim)
            == Some(dep_key)
    {
        touch_node_deps_cache_meta(&entry_dir, repo, None);
        let mut seed_budget = budget;
        clone_or_copy_node_modules_from_cache(&cached_nm, &snap_nm, canon_root, &mut seed_budget)?;
        fs::write(snap_nm.join(NODE_DEP_KEY_FILE), dep_key.as_bytes())?;
        return Ok(true);
    }

    // Cache miss: populate `<cache_base>/node_deps/<dep_key>/node_modules` under exclusive lease.
    if let Ok(Some(_excl_lease)) = try_cache_lease_mode(&entry_dir, false, false) {
        fs::create_dir_all(&entry_dir)?;
        if !(cached_nm.is_dir()
            && fs::read_to_string(&ready_file)
                .ok()
                .as_deref()
                .map(str::trim)
                == Some(dep_key))
        {
            static STAGE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let seq = STAGE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let staging_nm = entry_dir.join(format!(".staging-{}-{seq}", std::process::id()));
            if staging_nm.exists() {
                make_tree_writable_for_remove(&staging_nm);
                let _ = fs::remove_dir_all(&staging_nm);
            }
            if cached_nm.exists() {
                make_tree_writable_for_remove(&cached_nm);
                let _ = fs::remove_dir_all(&cached_nm);
            }
            let _ = fs::remove_file(&ready_file);

            let mut pop_budget = budget.clone();
            if let Err(err) = copy_node_modules_tree(
                &canon_root.join("node_modules"),
                &staging_nm,
                canon_root,
                &mut pop_budget,
            ) {
                make_tree_writable_for_remove(&staging_nm);
                let _ = fs::remove_dir_all(&staging_nm);
                return Err(err);
            }
            fs::rename(&staging_nm, &cached_nm)?;
            fs::write(&ready_file, dep_key.as_bytes())?;
            touch_node_deps_cache_meta(&entry_dir, repo, Some(pop_budget.bytes_seen));
        } else {
            touch_node_deps_cache_meta(&entry_dir, repo, None);
        }

        let mut seed_budget = budget;
        clone_or_copy_node_modules_from_cache(&cached_nm, &snap_nm, canon_root, &mut seed_budget)?;
        fs::write(snap_nm.join(NODE_DEP_KEY_FILE), dep_key.as_bytes())?;
        return Ok(true);
    }

    // Contended fallback: seed isolated `snap_path/node_modules` directly with the same safety cap.
    if snap_nm.exists() || fs::symlink_metadata(&snap_nm).is_ok() {
        make_tree_writable_for_remove(&snap_nm);
        let _ = fs::remove_dir_all(&snap_nm);
    }
    let mut direct_budget = budget;
    copy_node_modules_tree(
        &canon_root.join("node_modules"),
        &snap_nm,
        canon_root,
        &mut direct_budget,
    )?;
    fs::write(snap_nm.join(NODE_DEP_KEY_FILE), dep_key.as_bytes())?;
    Ok(true)
}

fn prune_stale_snapshot_entries(
    work_dir: &Path,
    live_files: &BTreeMap<String, String>,
    live_dirs: &BTreeMap<String, u32>,
    live_symlinks: &BTreeMap<String, String>,
    preserve_node_dep_key: Option<&str>,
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
                if rel_norm == "node_modules"
                    && preserve_node_dep_key
                        .is_some_and(|key| snapshot_node_modules_matches_key(work_dir, key))
                {
                    continue;
                }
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
) -> Option<(PathBuf, PathBuf, CacheLease)> {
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
    prune_dead_worktree_entries(&snapshots_root, &slot_root, true);
    let lock = try_cache_lease(&slot_root, true).ok().flatten()?;
    fs::create_dir_all(&slot_root).ok()?;

    let now_secs = current_epoch_secs();
    let prev_meta = read_cache_entry_meta(&slot_root);
    let meta = VerifyCacheEntryMeta {
        worktree_root: repo.worktree_root.clone(),
        repo_id: repo.repo_id.clone(),
        worktree_id: repo.worktree_id.clone(),
        last_used_epoch_secs: now_secs,
        approx_bytes: prev_meta.as_ref().and_then(|m| m.approx_bytes),
        sized_at_epoch_secs: None,
        generation: prev_meta.map_or(1, |m| m.generation.wrapping_add(1)),
    };
    write_cache_entry_meta(&slot_root, &meta);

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
            meta_dir: slot_root,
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

    let desired_node_dep_key = compute_node_dep_key(&canon_root);

    if matches!(backing, SnapshotBacking::Persistent { .. }) {
        prune_stale_snapshot_entries(
            &snap_root,
            &file_hashes,
            &dir_modes,
            &symlink_targets,
            desired_node_dep_key.as_deref(),
        );
    }

    // Seed isolated `node_modules` dependency layer (reused from `<cache_root>/node_deps/<dep_key>`
    // or preserved in place on matching `.olem-dep-key`) without mounting host `node_modules`.
    if let Some(ref dep_key) = desired_node_dep_key {
        let cache_base = cache_root_override
            .map(Path::to_path_buf)
            .unwrap_or_else(olem_cache_root);
        if seed_snapshot_node_modules(
            &canon_root,
            &snap_root,
            repo,
            &cache_base,
            dep_key,
            NodeDepsBudget::default_cap(),
        )
        .is_err()
        {
            let snap_nm = snap_root.join("node_modules");
            if snap_nm.exists() || fs::symlink_metadata(&snap_nm).is_ok() {
                make_tree_writable_for_remove(&snap_nm);
                let _ = fs::remove_dir_all(&snap_nm);
            }
        }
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
        if cfg!(target_os = "macos") {
            "macos-apfs-clonefile".to_string()
        } else if cfg!(target_os = "linux") {
            "linux-ficlone".to_string()
        } else {
            "cow-clone".to_string()
        }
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    approx_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sized_at_epoch_secs: Option<u64>,
    #[serde(default)]
    generation: u64,
}

fn current_epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn read_cache_entry_meta(entry_dir: &Path) -> Option<VerifyCacheEntryMeta> {
    let raw = fs::read_to_string(entry_dir.join(".olem-cache-meta.json")).ok()?;
    serde_json::from_str::<VerifyCacheEntryMeta>(&raw).ok()
}

fn write_cache_entry_meta(entry_dir: &Path, meta: &VerifyCacheEntryMeta) {
    static META_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let Ok(json_bytes) = serde_json::to_vec(meta) else {
        return;
    };
    let final_path = entry_dir.join(".olem-cache-meta.json");
    let seq = META_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp_path = entry_dir.join(format!(
        ".olem-cache-meta.tmp-{}-{seq}",
        std::process::id()
    ));
    if fs::write(&tmp_path, &json_bytes).is_ok() {
        if fs::rename(&tmp_path, &final_path).is_err() {
            let _ = fs::remove_file(&tmp_path);
            let _ = fs::write(&final_path, &json_bytes);
        }
    } else {
        let _ = fs::write(&final_path, &json_bytes);
    }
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

struct CacheScanBudget {
    entries: usize,
    deadline: Instant,
    incomplete: bool,
}
impl CacheScanBudget {
    // Sizes feed the eviction cap, so the bound only guards against pathological trees.
    fn for_gc() -> Self {
        Self {
            entries: 5_000_000,
            deadline: Instant::now() + Duration::from_secs(60),
            incomplete: false,
        }
    }

    fn take(&mut self) -> bool {
        if self.entries == 0 || Instant::now() >= self.deadline {
            self.incomplete = true;
            return false;
        }
        self.entries -= 1;
        true
    }
}

fn dir_size_bytes_bounded(path: &Path, budget: &mut CacheScanBudget) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(cur) = stack.pop() {
        if !budget.take() {
            break;
        }
        let Ok(entries) = fs::read_dir(&cur) else {
            budget.incomplete = true;
            continue;
        };
        for entry in entries.flatten() {
            if !budget.take() {
                return total;
            }
            let Ok(ft) = entry.file_type() else {
                budget.incomplete = true;
                continue;
            };
            if ft.is_dir() {
                stack.push(entry.path());
            } else if ft.is_file() {
                match entry.metadata() {
                    Ok(m) => total = total.saturating_add(m.len()),
                    Err(_) => budget.incomplete = true,
                }
            }
        }
    }
    total
}

fn dir_size_bytes_bounded_checked(path: &Path, budget: &mut CacheScanBudget) -> (u64, bool) {
    let prev_incomplete = budget.incomplete;
    budget.incomplete = false;
    let total = dir_size_bytes_bounded(path, budget);
    let this_incomplete = budget.incomplete;
    budget.incomplete = prev_incomplete || this_incomplete;
    (total, this_incomplete)
}

struct CacheLease {
    _stable: fs::File,
    _legacy_snapshot: Option<olem_proto::LeaderLock>,
}

impl CacheLease {
    fn release_inner_locks(&mut self) {
        self._legacy_snapshot = None;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EvictOutcome {
    Removed,
    RenamedPendingSweep,
    Failed,
}

fn remove_cache_entry_with_trash(path: &Path, lease: &mut CacheLease) -> EvictOutcome {
    static TRASH_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    // Drop any in-tree lock handles (e.g. `<entry>/.snap.lock`) BEFORE chmod/rename/removal
    // while keeping `_stable` (in sibling `.leases/<name>`) exclusively locked so Windows
    // never hits `ERROR_DIR_NOT_EMPTY` on `<entry>/.snap.lock`.
    lease.release_inner_locks();

    if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
        let trash_dir = parent.join(".trash");
        if fs::create_dir_all(&trash_dir).is_ok() {
            let seq = TRASH_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let trashed = trash_dir.join(format!(
                "{}-{}-{nanos}-{seq}",
                name.to_string_lossy(),
                std::process::id()
            ));
            if fs::rename(path, &trashed).is_ok() {
                make_tree_writable_for_remove(&trashed);
                if fs::remove_dir_all(&trashed).is_ok() {
                    return EvictOutcome::Removed;
                }
                return EvictOutcome::RenamedPendingSweep;
            }
        }
    }

    make_tree_writable_for_remove(path);
    if fs::remove_dir_all(path).is_ok() {
        EvictOutcome::Removed
    } else {
        EvictOutcome::Failed
    }
}

fn sweep_trash_dir(
    dir_root: &Path,
    scan_budget: &mut CacheScanBudget,
    report: &mut VerifyCacheGcReport,
) {
    let trash_dir = dir_root.join(".trash");
    let Ok(rd) = fs::read_dir(&trash_dir) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        let is_dir = entry.file_type().is_ok_and(|ft| ft.is_dir());
        let bytes = if is_dir {
            dir_size_bytes_bounded(&p, scan_budget)
        } else {
            entry.metadata().map(|m| m.len()).unwrap_or(0)
        };
        let removed = if is_dir {
            make_tree_writable_for_remove(&p);
            fs::remove_dir_all(&p).is_ok()
        } else {
            fs::remove_file(&p).is_ok()
        };
        if removed {
            report.removed_dirs += 1;
            report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(bytes);
        }
    }
}

fn try_cache_lease(entry: &Path, snapshot: bool) -> Result<Option<CacheLease>> {
    try_cache_lease_inner(entry, snapshot, false, true)
}

fn try_cache_lease_for_eviction(entry: &Path, snapshot: bool) -> Result<Option<CacheLease>> {
    try_cache_lease_inner(entry, snapshot, false, false)
}

// Shared leases coexist (concurrent builds reuse one target dir); eviction needs an exclusive one.
fn try_cache_lease_mode(entry: &Path, snapshot: bool, shared: bool) -> Result<Option<CacheLease>> {
    try_cache_lease_inner(entry, snapshot, shared, true)
}

fn try_cache_lease_inner(
    entry: &Path,
    snapshot: bool,
    shared: bool,
    create_if_missing: bool,
) -> Result<Option<CacheLease>> {
    let parent = entry.parent().context("cache entry has no parent")?;
    let name = entry.file_name().context("cache entry has no name")?;
    // The lock inode must survive eviction; never unlink these sibling lock files.
    let lease_dir = parent.join(".leases");
    fs::create_dir_all(&lease_dir)?;
    let stable = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lease_dir.join(name))?;
    let locked = if shared {
        stable.try_lock_shared()
    } else {
        stable.try_lock()
    };
    match locked {
        Ok(()) => {}
        Err(fs::TryLockError::WouldBlock) => return Ok(None),
        Err(fs::TryLockError::Error(e)) => return Err(e.into()),
    }
    // Under the `stable` lock during eviction (`!create_if_missing`), skip acquiring `.snap.lock`
    // if `entry` was already removed concurrently so `LeaderLock::try_acquire` (`create_dir_all`)
    // never recreates a phantom empty snapshot directory.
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
    let Ok(rd) = fs::read_dir(root) else {
        return;
    };
    for item in rd.flatten() {
        let fname = item.file_name();
        if fname == ".leases" || fname == ".trash" {
            continue;
        }
        let p = item.path();
        if p == keep || !p.is_dir() {
            continue;
        }
        if let Some(m) = read_cache_entry_meta(&p)
            && !m.worktree_root.exists()
            && let Ok(Some(mut lease)) = try_cache_lease_for_eviction(&p, snapshot)
        {
            if !p.exists()
                || read_cache_entry_meta(&p).is_some_and(|fresh| fresh.worktree_root.exists())
            {
                continue;
            }
            let _ = remove_cache_entry_with_trash(&p, &mut lease);
        }
    }
}

fn prepare_verify_target_cache_dir(repo: &olem_proto::RepoIdentity) -> Result<SnapshotTempDir> {
    prepare_verify_target_cache_dir_in(&olem_cache_root(), repo)
}

fn prepare_verify_target_cache_dir_in(
    cache_base: &Path,
    repo: &olem_proto::RepoIdentity,
) -> Result<SnapshotTempDir> {
    let verify_root = cache_base.join("verify");
    fs::create_dir_all(&verify_root)?;
    let entry_dir = verify_root.join(format!(
        "{}-{}",
        &repo.repo_id[..12],
        &repo.worktree_id[..8]
    ));
    // Only an in-progress eviction holds this exclusively; then build in a private target.
    let Some(lease) = try_cache_lease_mode(&entry_dir, false, true)? else {
        return Ok(SnapshotTempDir {
            backing: SnapshotBacking::Ephemeral(
                tempfile::Builder::new()
                    .prefix("olem-private-target-")
                    .tempdir()?,
            ),
            restricted_dirs: Vec::new(),
        });
    };
    fs::create_dir_all(&entry_dir)?;

    let now_secs = current_epoch_secs();
    let prev_meta = read_cache_entry_meta(&entry_dir);
    let meta = VerifyCacheEntryMeta {
        worktree_root: repo.worktree_root.clone(),
        repo_id: repo.repo_id.clone(),
        worktree_id: repo.worktree_id.clone(),
        last_used_epoch_secs: now_secs,
        approx_bytes: prev_meta.as_ref().and_then(|m| m.approx_bytes),
        sized_at_epoch_secs: None,
        generation: prev_meta.map_or(1, |m| m.generation.wrapping_add(1)),
    };
    write_cache_entry_meta(&entry_dir, &meta);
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
    // Sweep legacy `$TMPDIR/olem-verify-cache` left by earlier versions
    let legacy_tmp = std::env::temp_dir().join("olem-verify-cache");
    if legacy_tmp.exists() {
        let legacy_bytes = dir_size_bytes_bounded(&legacy_tmp, &mut CacheScanBudget::for_gc());
        if fs::remove_dir_all(&legacy_tmp).is_ok() {
            report.legacy_tmp_removed = true;
            report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(legacy_bytes);
        }
    }
    Ok(report)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CandidateEvictAction {
    Removed,
    RenamedPendingSweep,
    AlreadyGone,
    SkippedLeased,
    SkippedRefreshed,
    Failed,
}

fn try_evict_cache_candidate(
    path: &Path,
    is_snapshot: bool,
    scanned_last_used: u64,
    scanned_dead_worktree: bool,
    remove_all: bool,
    over_cap: bool,
) -> CandidateEvictAction {
    // Acquire exclusive lease ONLY when evicting a selected candidate (never recreating missing dirs).
    let Ok(Some(mut lease)) = try_cache_lease_for_eviction(path, is_snapshot) else {
        return CandidateEvictAction::SkippedLeased;
    };
    if !path.exists() {
        return CandidateEvictAction::AlreadyGone;
    }
    // Re-check `last_used_epoch_secs` under exclusive lock so recently refreshed
    // idle caches are not evicted on stale lock-free scan metadata.
    if let Some(fresh_meta) = read_cache_entry_meta(path) {
        let fresh_dead = !fresh_meta.worktree_root.exists();
        if !remove_all
            && (fresh_meta.last_used_epoch_secs > scanned_last_used
                || (scanned_dead_worktree && !fresh_dead && !over_cap))
        {
            return CandidateEvictAction::SkippedRefreshed;
        }
    }
    match remove_cache_entry_with_trash(path, &mut lease) {
        EvictOutcome::Removed => CandidateEvictAction::Removed,
        EvictOutcome::RenamedPendingSweep => CandidateEvictAction::RenamedPendingSweep,
        EvictOutcome::Failed => CandidateEvictAction::Failed,
    }
}

fn gc_verify_cache_in(
    cache_base: &Path,
    max_bytes: u64,
    remove_all: bool,
) -> Result<VerifyCacheGcReport> {
    gc_verify_cache_in_with_budget(cache_base, max_bytes, remove_all, CacheScanBudget::for_gc())
}

fn gc_verify_cache_in_with_budget(
    cache_base: &Path,
    max_bytes: u64,
    remove_all: bool,
    mut scan_budget: CacheScanBudget,
) -> Result<VerifyCacheGcReport> {
    let verify_root = cache_base.join("verify");
    let snapshots_root = cache_base.join("snapshots");
    let node_deps_root = cache_base.join("node_deps");
    let mut report = VerifyCacheGcReport {
        cache_root: verify_root.clone(),
        ..Default::default()
    };

    struct Candidate {
        path: PathBuf,
        is_snapshot: bool,
        bytes: u64,
        last_used: u64,
        dead_worktree: bool,
        meta: Option<VerifyCacheEntryMeta>,
        persist_size_hint: Option<u64>,
    }

    let mut candidates = Vec::new();
    for (dir_root, is_snapshot) in [
        (&verify_root, false),
        (&snapshots_root, true),
        (&node_deps_root, false),
    ] {
        if !dir_root.exists() {
            continue;
        }
        sweep_trash_dir(dir_root, &mut scan_budget, &mut report);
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
            let mut last_used = entry
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(std::time::SystemTime::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let mut dead_worktree = false;
            let meta = read_cache_entry_meta(&p);
            if let Some(ref m) = meta {
                last_used = m.last_used_epoch_secs;
                dead_worktree = !m.worktree_root.exists();
            }

            // Lock-free size resolution: reuse persisted size hint when untouched since last scan.
            let (bytes, persist_size_hint) = if let Some(ref m) = meta
                && let (Some(cached_bytes), Some(sized_at)) = (m.approx_bytes, m.sized_at_epoch_secs)
                && sized_at >= m.last_used_epoch_secs
            {
                (cached_bytes, None)
            } else {
                let (scanned_bytes, entry_incomplete) =
                    dir_size_bytes_bounded_checked(&p, &mut scan_budget);
                if entry_incomplete {
                    let prev_known = meta.as_ref().and_then(|m| m.approx_bytes).unwrap_or(0);
                    (scanned_bytes.max(prev_known), None)
                } else {
                    (scanned_bytes, Some(scanned_bytes))
                }
            };

            candidates.push(Candidate {
                path: p,
                is_snapshot,
                bytes,
                last_used,
                dead_worktree,
                meta,
                persist_size_hint,
            });
        }
    }

    report.size_scan_incomplete = scan_budget.incomplete;
    if candidates.is_empty() {
        return Ok(report);
    }

    // Evict dead worktrees first, then oldest `last_used` until within `max_bytes`
    candidates.sort_by(|a, b| {
        b.dead_worktree
            .cmp(&a.dead_worktree)
            .then_with(|| a.last_used.cmp(&b.last_used))
    });

    let now_secs = current_epoch_secs();
    let mut total_bytes: u64 = candidates.iter().map(|c| c.bytes).sum();
    let mut kept = 0usize;
    for cand in candidates {
        let should_remove = remove_all || cand.dead_worktree || total_bytes > max_bytes;
        if should_remove {
            match try_evict_cache_candidate(
                &cand.path,
                cand.is_snapshot,
                cand.last_used,
                cand.dead_worktree,
                remove_all,
                total_bytes > max_bytes,
            ) {
                CandidateEvictAction::Removed => {
                    report.removed_dirs += 1;
                    report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(cand.bytes);
                    total_bytes = total_bytes.saturating_sub(cand.bytes);
                }
                CandidateEvictAction::RenamedPendingSweep | CandidateEvictAction::AlreadyGone => {
                    total_bytes = total_bytes.saturating_sub(cand.bytes);
                }
                CandidateEvictAction::SkippedLeased => {
                    kept += 1;
                    report.size_scan_incomplete = true;
                }
                CandidateEvictAction::SkippedRefreshed | CandidateEvictAction::Failed => {
                    kept += 1;
                }
            }
        } else {
            if let (Some(scanned_bytes), Some(mut orig_meta)) =
                (cand.persist_size_hint, cand.meta)
                && let Some(cur_meta) = read_cache_entry_meta(&cand.path)
                && cur_meta.last_used_epoch_secs == orig_meta.last_used_epoch_secs
                && cur_meta.generation == orig_meta.generation
            {
                orig_meta.approx_bytes = Some(scanned_bytes);
                orig_meta.sized_at_epoch_secs =
                    Some(now_secs.max(orig_meta.last_used_epoch_secs));
                write_cache_entry_meta(&cand.path, &orig_meta);
            }
            kept += 1;
        }
    }

    report.remaining_dirs += kept;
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

/// Returns `Ok(true)` if cloned via kernel CoW (`clonefile` on macOS / `FICLONE` on Linux),
/// `Ok(false)` if copied via `fs::copy`.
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
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        if let (Ok(input), Ok(output)) = (fs::File::open(src), fs::File::create(dst)) {
            // SAFETY: Valid open file descriptors for Linux FICLONE ioctl.
            let rc = unsafe { libc::ioctl(output.as_raw_fd(), libc::FICLONE, input.as_raw_fd()) };
            if rc == 0 {
                if let Ok(meta) = input.metadata() {
                    if let Ok(mtime) = meta.modified() {
                        let _ = output.set_modified(mtime);
                    }
                    let _ = fs::set_permissions(dst, meta.permissions());
                }
                return Ok(true);
            }
            drop(output);
            let _ = fs::remove_file(dst);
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

    #[cfg(unix)]
    fn runner_test_spec() -> SandboxSpec {
        SandboxSpec {
            seatbelt_profile: None,
            linux_writable_dirs: vec![],
            linux_target_dir: PathBuf::new(),
            linux_landlock_abi: 0,
            linux_isolate_net: false,
            write_fenced: false,
            network_isolated: false,
            label: "test".into(),
            client_env: BTreeMap::new(),
        }
    }

    #[cfg(unix)]
    async fn test_run(root: &Path, command: &str, timeout: Duration) -> CommandRunResult {
        let spec = runner_test_spec();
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
                    .is_some_and(|(_, rest)| rest.trim_start().starts_with('Z'))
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
    async fn command_deadline_covers_inherited_pipe_eof() {
        let dir = tempdir().unwrap();
        let started = Instant::now();
        let out = test_run(
            dir.path(),
            "sleep 30 & printf '%s' \"$!\" > pid; printf leader-finished; exit 0",
            Duration::from_millis(300),
        )
        .await;
        assert!(out.timed_out);
        assert_eq!(out.exit_code, 124);
        assert!(started.elapsed() < Duration::from_secs(3));
        assert!(String::from_utf8_lossy(&out.stdout).contains("leader-finished"));
        assert_process_stopped(
            fs::read_to_string(dir.path().join("pid"))
                .unwrap()
                .parse()
                .unwrap(),
        )
        .await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn command_cancellation_kills_descendants() {
        let dir = tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let task = tokio::spawn(async move {
            test_run(
                &root,
                "sleep 30 & printf '%s' \"$!\" > pid; wait",
                Duration::from_secs(30),
            )
            .await
        });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        let pid = loop {
            if let Ok(text) = fs::read_to_string(dir.path().join("pid"))
                && let Ok(pid) = text.parse::<i32>()
            {
                break pid;
            }
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        task.abort();
        assert!(matches!(task.await, Err(e) if e.is_cancelled()));
        assert_process_stopped(pid).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn successful_command_drains_final_output() {
        let dir = tempdir().unwrap();
        let out = test_run(dir.path(), "i=0; while [ \"$i\" -lt 5000 ]; do printf '012345678901234567890123456789\\n'; i=$((i+1)); done; printf FINAL-OUT; printf FINAL-ERR >&2", Duration::from_secs(10)).await;
        assert!(out.passed);
        assert!(out.stdout.ends_with(b"FINAL-OUT"));
        assert!(out.stderr.ends_with(b"FINAL-ERR"));
        assert_eq!(out.stdout.len(), 5000 * 31 + 9);
    }

    #[test]
    fn cargo_selection_subsumes_filters_and_batches_only_selected_targets() {
        let selection = CargoTargetSelection {
            lib_filters: ["billing", "billing::tests", "other"]
                .map(str::to_string)
                .into(),
            bins: ["worker", "server"].map(str::to_string).into(),
            tests: ["checkout"].map(str::to_string).into(),
        };
        let commands = selection.commands(" -p store");
        assert_eq!(commands.len(), 2);
        assert_eq!(commands[0], "cargo test -p store --lib -- billing other");
        assert!(!commands.iter().any(|c| c.contains("billing::tests")));
        assert_eq!(
            commands[1],
            "cargo test -p store --bin server --bin worker --test checkout"
        );

        let single = CargoTargetSelection {
            lib_filters: ["billing", "billing::tests"].map(str::to_string).into(),
            bins: BTreeSet::new(),
            tests: BTreeSet::new(),
        };
        assert_eq!(
            single.commands(" -p store"),
            vec!["cargo test -p store --lib billing".to_string()]
        );
    }

    #[test]
    fn cache_size_scan_stops_at_entry_budget() {
        let dir = tempdir().unwrap();
        for i in 0..20 {
            fs::write(dir.path().join(i.to_string()), [1u8; 100]).unwrap();
        }
        let mut budget = CacheScanBudget {
            entries: 4,
            deadline: Instant::now() + Duration::from_secs(1),
            incomplete: false,
        };
        let bytes = dir_size_bytes_bounded(dir.path(), &mut budget);
        assert!(budget.incomplete);
        assert!(bytes <= 300);
    }

    #[test]
    fn cache_lease_child() {
        let Some(root) = std::env::var_os("OLEM_VERIFY_LEASE_TEST_ROOT") else {
            return;
        };
        let root = PathBuf::from(root);
        let _target = try_cache_lease(&root.join("verify/entry"), false)
            .unwrap()
            .unwrap();
        let _snapshot = try_cache_lease(&root.join("snapshots/entry"), true)
            .unwrap()
            .unwrap();
        use std::io::Write;
        println!("lease-held");
        std::io::stdout().flush().unwrap();
        let _ = std::io::stdin().read(&mut [0u8; 1]);
    }

    #[test]
    fn gc_preserves_cross_process_target_and_snapshot_leases() {
        let dir = tempdir().unwrap();
        for rel in ["verify/entry", "snapshots/entry"] {
            fs::create_dir_all(dir.path().join(rel)).unwrap();
            fs::write(dir.path().join(rel).join("artifact"), "private").unwrap();
        }
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tests::cache_lease_child", "--nocapture"])
            .env("OLEM_VERIFY_LEASE_TEST_ROOT", dir.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::BufRead;
        let mut stdout = std::io::BufReader::new(child.stdout.take().unwrap());
        loop {
            let mut line = String::new();
            assert!(
                stdout.read_line(&mut line).unwrap() > 0,
                "lease child exited before acquiring leases"
            );
            if line.contains("lease-held") {
                break;
            }
        }
        let report = gc_verify_cache_in(dir.path(), 0, true).unwrap();
        assert_eq!(report.removed_dirs, 0);
        assert_eq!(report.remaining_dirs, 2);
        for rel in ["verify/entry/artifact", "snapshots/entry/artifact"] {
            assert!(dir.path().join(rel).exists());
        }
        drop(child.stdin.take());
        assert!(child.wait().unwrap().success());
        let report = gc_verify_cache_in(dir.path(), 0, true).unwrap();
        assert_eq!(report.removed_dirs, 2);
        assert!(dir.path().join("verify/.leases/entry").exists());
        assert!(dir.path().join("snapshots/.leases/entry").exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn queued_command_is_not_charged_for_queue_time() {
        let dir = tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let held = execution_semaphore()
            .clone()
            .acquire_many_owned(2)
            .await
            .unwrap();
        let task = tokio::spawn(async move {
            let spec = runner_test_spec();
            execute_command_with_limits(&spec, "printf ran", &root, &root, Duration::from_secs(1))
                .await
                .unwrap()
        });
        tokio::time::sleep(Duration::from_millis(1300)).await;
        assert!(!task.is_finished());
        drop(held);
        let out = task.await.unwrap();
        assert!(out.passed && !out.timed_out);
        assert_eq!(out.stdout, b"ran");
    }

    #[test]
    fn concurrent_verifies_share_leased_target_and_dead_worktree_targets_are_pruned() {
        let cache = tempdir().unwrap();
        let work = tempdir().unwrap();
        let repo = discover_repo(work.path());
        let first = prepare_verify_target_cache_dir_in(cache.path(), &repo).unwrap();
        let second = prepare_verify_target_cache_dir_in(cache.path(), &repo).unwrap();
        assert!(first.path().starts_with(cache.path().join("verify")));
        assert_eq!(first.path(), second.path());
        let stale = first.path().to_path_buf();
        fs::write(stale.join("artifact"), "warm").unwrap();

        drop(first);
        let report = gc_verify_cache_in(cache.path(), 0, true).unwrap();
        assert_eq!(report.removed_dirs, 0);
        assert!(stale.join("artifact").exists());

        drop(second);
        drop(work);
        let other = tempdir().unwrap();
        let live =
            prepare_verify_target_cache_dir_in(cache.path(), &discover_repo(other.path())).unwrap();
        assert!(!stale.exists());
        assert!(live.path().is_dir());
    }

    #[test]
    fn eviction_in_progress_diverts_verify_to_private_target() {
        let cache = tempdir().unwrap();
        let work = tempdir().unwrap();
        let repo = discover_repo(work.path());
        let entry = prepare_verify_target_cache_dir_in(cache.path(), &repo)
            .unwrap()
            .path()
            .to_path_buf();
        let evicting = try_cache_lease(&entry, false).unwrap().unwrap();
        let diverted = prepare_verify_target_cache_dir_in(cache.path(), &repo).unwrap();
        assert_ne!(diverted.path(), entry);
        drop(evicting);
        let shared = prepare_verify_target_cache_dir_in(cache.path(), &repo).unwrap();
        assert_eq!(shared.path(), entry);
    }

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

    #[test]
    fn gc_lock_free_scan_persists_size_hint_preserves_nonzero_and_sweeps_trash() {
        let cache = tempdir().unwrap();
        let work = tempdir().unwrap();
        let work_root = fs::canonicalize(work.path()).unwrap();
        let repo = discover_repo(&work_root);
        let entry = cache.path().join("verify/entry-a");
        fs::create_dir_all(&entry).unwrap();
        fs::write(entry.join("payload.bin"), vec![7u8; 2048]).unwrap();
        write_cache_entry_meta(
            &entry,
            &VerifyCacheEntryMeta {
                worktree_root: work_root.clone(),
                repo_id: repo.repo_id.clone(),
                worktree_id: repo.worktree_id.clone(),
                last_used_epoch_secs: 1_000,
                approx_bytes: None,
                sized_at_epoch_secs: None,
                generation: 0,
            },
        );

        // Hold a shared lease (simulating an active build) while GC runs under cap:
        // lock-free scan must succeed without trying to acquire an exclusive lock.
        let shared = try_cache_lease_mode(&entry, false, true).unwrap().unwrap();
        let report1 = gc_verify_cache_in(cache.path(), u64::MAX, false).unwrap();
        assert_eq!(report1.removed_dirs, 0);
        assert_eq!(report1.remaining_dirs, 1);
        assert!(!report1.size_scan_incomplete);
        assert!(report1.remaining_bytes >= 2048);
        let meta1 = read_cache_entry_meta(&entry).unwrap();
        let cached_bytes = meta1.approx_bytes.expect("size hint must be persisted");
        assert!(cached_bytes >= 2048);
        assert!(
            meta1
                .sized_at_epoch_secs
                .is_some_and(|t| t >= meta1.last_used_epoch_secs)
        );
        drop(shared);

        // Subsequent GC on untouched idle entry skips tree walk completely even with 0 entry budget.
        let report2 = gc_verify_cache_in_with_budget(
            cache.path(),
            u64::MAX,
            false,
            CacheScanBudget {
                entries: 0,
                deadline: Instant::now() + Duration::from_secs(10),
                incomplete: false,
            },
        )
        .unwrap();
        assert!(!report2.size_scan_incomplete);
        assert_eq!(report2.remaining_bytes, cached_bytes);

        // Bump `last_used_epoch_secs` past `sized_at_epoch_secs` and trigger `scan_budget.incomplete`:
        // known non-zero `approx_bytes` must NOT be overwritten with 0!
        let mut stale_meta = meta1.clone();
        stale_meta.last_used_epoch_secs = stale_meta.sized_at_epoch_secs.unwrap() + 100;
        write_cache_entry_meta(&entry, &stale_meta);
        let report3 = gc_verify_cache_in_with_budget(
            cache.path(),
            u64::MAX,
            false,
            CacheScanBudget {
                entries: 0,
                deadline: Instant::now() + Duration::from_secs(10),
                incomplete: false,
            },
        )
        .unwrap();
        assert!(report3.size_scan_incomplete);
        assert_eq!(report3.remaining_bytes, cached_bytes);
        let meta3 = read_cache_entry_meta(&entry).unwrap();
        assert_eq!(
            meta3.approx_bytes,
            Some(cached_bytes),
            "incomplete scan must never clobber a known non-zero size hint with 0"
        );

        // Leftover `.trash/*` entries across verify/snapshots/node_deps must be swept by GC.
        let trash_verify = cache.path().join("verify/.trash/old-v-1");
        let trash_snap = cache.path().join("snapshots/.trash/old-s-2");
        let trash_node = cache.path().join("node_deps/.trash/old-n-3");
        for d in [&trash_verify, &trash_snap, &trash_node] {
            fs::create_dir_all(d).unwrap();
            fs::write(d.join("junk"), vec![1u8; 512]).unwrap();
        }
        let report4 = gc_verify_cache_in(cache.path(), u64::MAX, false).unwrap();
        assert_eq!(report4.removed_dirs, 3);
        assert!(report4.reclaimed_bytes >= 1536);
        assert!(!trash_verify.exists());
        assert!(!trash_snap.exists());
        assert!(!trash_node.exists());
    }

    #[test]
    fn cache_lease_release_inner_locks_drops_snap_lock_while_holding_stable_lease() {
        let cache = tempdir().unwrap();
        let snap_entry = cache.path().join("snapshots/slot-1");
        fs::create_dir_all(&snap_entry).unwrap();
        fs::write(snap_entry.join("data.txt"), "hello").unwrap();

        let mut lease = try_cache_lease(&snap_entry, true).unwrap().unwrap();
        assert!(lease._legacy_snapshot.is_some());
        assert!(
            try_cache_lease(&snap_entry, false).unwrap().is_none(),
            "stable sibling lease must be exclusively locked"
        );

        let outcome = remove_cache_entry_with_trash(&snap_entry, &mut lease);
        assert_eq!(outcome, EvictOutcome::Removed);
        assert!(
            lease._legacy_snapshot.is_none(),
            "inner `.snap.lock` must be released before rename/removal"
        );
        assert!(
            try_cache_lease(&snap_entry, false).unwrap().is_none(),
            "stable sibling lease must remain held after inner lock release"
        );
        assert!(!snap_entry.exists());
        assert!(cache.path().join("snapshots/.leases/slot-1").exists());
        drop(lease);
        assert!(
            try_cache_lease(&snap_entry, false).unwrap().is_some(),
            "stable sibling lease must become available after drop"
        );
    }

    #[test]
    fn compute_verify_plan_id_write_fences_orig_root_when_orig_equals_work() {
        let dir = tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\n[package]\nname = \"plan_fence_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(root.join("src/lib.rs"), "pub fn ok() -> i32 { 1 }\n").unwrap();

        let scratch = tempdir().unwrap();
        let scratch_path = fs::canonicalize(scratch.path()).unwrap();
        let req = VerifyRequest {
            scope: VerifyScope::Full,
            ..Default::default()
        };
        let (spec, eff_snap, _eff_target, cmd_str) =
            build_cargo_metadata_sandbox_and_cmd(&root, &root, &scratch_path, &req).unwrap();
        assert_ne!(
            eff_snap, root,
            "effective snap_path must use a temporary scratch dir when orig_root == work_root"
        );
        assert!(
            cmd_str.contains("--manifest-path"),
            "metadata command must pass --manifest-path when orig_root == work_root: {cmd_str}"
        );
        #[cfg(target_os = "macos")]
        if let Some(ref profile) = spec.seatbelt_profile {
            let root_s = escape_sbpl_string(&root);
            let allow_write = format!("(allow file-write* (subpath \"{root_s}\"))");
            assert!(
                !profile.contains(&allow_write),
                "Seatbelt profile must NEVER re-allow file-write* on orig_root: {profile}"
            );
        }
        #[cfg(target_os = "linux")]
        assert!(
            !spec.linux_writable_dirs.iter().any(|p| p == &root),
            "Landlock writable dirs must NEVER include orig_root"
        );

        let plan_id = compute_verify_plan_id(&root, &root, &req);
        assert!(
            plan_id.as_deref().is_some_and(|id| id.starts_with("plan-")),
            "compute_verify_plan_id must still compute plan id with write fence active"
        );
    }

    #[test]
    fn node_modules_isolated_layer_reuses_cache_preserves_matching_key_and_enforces_cap() {
        let ws = tempdir().unwrap();
        let root = fs::canonicalize(ws.path()).unwrap();
        let cache = tempdir().unwrap();
        fs::create_dir_all(root.join("node_modules/tiny-math")).unwrap();
        fs::create_dir_all(root.join("node_modules/.bin")).unwrap();
        fs::write(
            root.join("package.json"),
            r#"{"name":"node-layer-test","version":"1.0.0","dependencies":{"tiny-math":"1.0.0"}}"#,
        )
        .unwrap();
        fs::write(
            root.join("package-lock.json"),
            r#"{"name":"node-layer-test","lockfileVersion":3}"#,
        )
        .unwrap();
        fs::write(
            root.join("node_modules/.package-lock.json"),
            r#"{"name":"node-layer-test","lockfileVersion":3,"packages":{"node_modules/tiny-math":{"version":"1.0.0"}}}"#,
        )
        .unwrap();
        fs::write(
            root.join("node_modules/tiny-math/package.json"),
            r#"{"name":"tiny-math","version":"1.0.0","main":"index.js"}"#,
        )
        .unwrap();
        fs::write(
            root.join("node_modules/tiny-math/index.js"),
            "module.exports.double = (n) => n * 2;\n",
        )
        .unwrap();
        fs::write(
            root.join("index.test.cjs"),
            "const { double } = require('tiny-math'); if (double(21) !== 42) process.exit(1);\n",
        )
        .unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("../tiny-math/index.js", root.join("node_modules/.bin/tiny"))
            .unwrap();

        let dep_key_v1 = compute_node_dep_key(&root).expect("must compute dep_key for Node repo");
        let repo = discover_repo(&root);

        // First persistent snapshot populates `<cache>/node_deps/<dep_key>/node_modules` and seeds snapshot.
        let snap1 = create_frozen_snapshot_for_repo_in_cache(
            &root,
            &repo,
            &[],
            true,
            Some(cache.path()),
        )
        .unwrap();
        let snap1_nm = snap1.temp_dir.path().join("node_modules");
        assert!(snap1_nm.join("tiny-math/index.js").is_file());
        assert_eq!(
            fs::read_to_string(snap1_nm.join(NODE_DEP_KEY_FILE))
                .unwrap()
                .trim(),
            dep_key_v1
        );
        // `input_snapshot_id` must still match `compute_input_snapshot_id` (node_modules excluded from hash).
        assert_eq!(
            snap1.input_snapshot_id,
            compute_input_snapshot_id(&root, &[]).unwrap()
        );
        // Cached base exists under `<cache>/node_deps/<dep_key>/node_modules` with meta + lease.
        let cached_entry = cache.path().join("node_deps").join(&dep_key_v1);
        assert!(cached_entry.join("node_modules/tiny-math/index.js").is_file());
        assert!(read_cache_entry_meta(&cached_entry).is_some());
        assert!(
            cache
                .path()
                .join("node_deps/.leases")
                .join(&dep_key_v1)
                .exists()
        );
        // Mutating snapshot's `node_modules` must NEVER affect host `node_modules` or cached base.
        fs::write(snap1_nm.join("tiny-math/sentinel.txt"), "isolated-write").unwrap();
        assert!(!root.join("node_modules/tiny-math/sentinel.txt").exists());
        assert!(
            !cached_entry
                .join("node_modules/tiny-math/sentinel.txt")
                .exists()
        );
        drop(snap1);

        // Second persistent snapshot with same dep_key preserves `snap_path/node_modules` via `prune_stale_snapshot_entries`.
        let snap2 = create_frozen_snapshot_for_repo_in_cache(
            &root,
            &repo,
            &[],
            true,
            Some(cache.path()),
        )
        .unwrap();
        assert!(
            snap2
                .temp_dir
                .path()
                .join("node_modules/tiny-math/sentinel.txt")
                .exists(),
            "matching .olem-dep-key must preserve snap_path/node_modules across incremental sync"
        );
        drop(snap2);

        // Changing lockfile invalidates dep_key -> prunes old `node_modules` and re-seeds cleanly.
        fs::write(
            root.join("node_modules/.package-lock.json"),
            r#"{"name":"node-layer-test","lockfileVersion":3,"packages":{"node_modules/tiny-math":{"version":"2.0.0"}}}"#,
        )
        .unwrap();
        let dep_key_v2 = compute_node_dep_key(&root).unwrap();
        assert_ne!(dep_key_v1, dep_key_v2);
        let snap3 = create_frozen_snapshot_for_repo_in_cache(
            &root,
            &repo,
            &[],
            true,
            Some(cache.path()),
        )
        .unwrap();
        let snap3_nm = snap3.temp_dir.path().join("node_modules");
        assert_eq!(
            fs::read_to_string(snap3_nm.join(NODE_DEP_KEY_FILE))
                .unwrap()
                .trim(),
            dep_key_v2
        );
        assert!(
            !snap3_nm.join("tiny-math/sentinel.txt").exists(),
            "stale node_modules must be pruned and re-seeded when dep_key changes"
        );
        drop(snap3);

        // Safe entry cap rejects oversized `node_modules` trees cleanly.
        let cap_dst = tempdir().unwrap();
        let tight_budget = NodeDepsBudget {
            max_entries: 2,
            max_bytes: 1024 * 1024,
            entries_seen: 0,
            bytes_seen: 0,
            deadline: Instant::now() + Duration::from_secs(5),
        };
        assert!(
            seed_snapshot_node_modules(
                &root,
                cap_dst.path(),
                &repo,
                cache.path(),
                "node-cap-test-key",
                tight_budget
            )
            .is_err(),
            "seeding must fail cleanly when node_modules exceeds entry cap"
        );

        // `gc_verify_cache_in` includes and reclaims `node_deps/*`.
        let gc = gc_verify_cache_in(cache.path(), 0, true).unwrap();
        assert!(gc.removed_dirs >= 2, "expected node_deps + snapshots removed: {gc:?}");
        assert!(!cached_entry.exists());
    }

    #[test]
    fn gc_eviction_rechecks_last_used_epoch_secs_under_lock_before_removing() {
        let cache = tempdir().unwrap();
        let work = tempdir().unwrap();
        let work_root = fs::canonicalize(work.path()).unwrap();
        let repo = discover_repo(&work_root);
        let entry = cache.path().join("verify/refreshed-entry");
        fs::create_dir_all(&entry).unwrap();
        fs::write(entry.join("artifact"), "data").unwrap();
        // Simulate metadata updated to a newer timestamp (2000) after lock-free scan observed 1000.
        write_cache_entry_meta(
            &entry,
            &VerifyCacheEntryMeta {
                worktree_root: work_root,
                repo_id: repo.repo_id,
                worktree_id: repo.worktree_id,
                last_used_epoch_secs: 2_000,
                approx_bytes: Some(4),
                sized_at_epoch_secs: Some(1_000),
                generation: 0,
            },
        );
        let action = try_evict_cache_candidate(&entry, false, 1_000, false, false, true);
        assert_eq!(action, CandidateEvictAction::SkippedRefreshed);
        assert!(entry.join("artifact").exists());

        // When timestamp has not advanced, eviction proceeds via rename-aside + remove.
        let action2 = try_evict_cache_candidate(&entry, false, 2_000, false, false, true);
        assert_eq!(action2, CandidateEvictAction::Removed);
        assert!(!entry.exists());

        // Evicting an already-deleted snapshot entry must return `AlreadyGone` without
        // recreating the missing directory or `.snap.lock`.
        let snaps_root = cache.path().join("snapshots");
        fs::create_dir_all(&snaps_root).unwrap();
        let missing_snap = snaps_root.join("already-evicted-slot");
        let action3 = try_evict_cache_candidate(&missing_snap, true, 1_000, false, true, true);
        assert_eq!(action3, CandidateEvictAction::AlreadyGone);
        assert!(
            !missing_snap.exists(),
            "evicting missing snapshot must NEVER recreate the snapshot dir"
        );
        assert!(!missing_snap.join(".snap.lock").exists());
    }

    #[test]
    fn mid_build_gc_size_hint_is_invalidated_on_snapshot_temp_dir_drop() {
        let cache = tempdir().unwrap();
        let work = tempdir().unwrap();
        let work_root = fs::canonicalize(work.path()).unwrap();
        fs::write(work_root.join("file.txt"), "hello\n").unwrap();
        let repo = discover_repo(&work_root);

        // 1. Verify target cache dir: mid-build GC caches small size; build writes 64 KiB;
        //    drop invalidates `sized_at_epoch_secs`; post-drop GC rescans full size.
        let target_guard = prepare_verify_target_cache_dir_in(cache.path(), &repo).unwrap();
        let target_dir = target_guard.path().to_path_buf();
        fs::write(target_dir.join("early.o"), vec![1u8; 1024]).unwrap();

        let mid_report = gc_verify_cache_in(cache.path(), u64::MAX, false).unwrap();
        assert_eq!(mid_report.removed_dirs, 0);
        let mid_meta = read_cache_entry_meta(&target_dir).unwrap();
        let mid_bytes = mid_meta.approx_bytes.unwrap();
        assert!((1024..65_536).contains(&mid_bytes));
        assert!(mid_meta.sized_at_epoch_secs.is_some());

        fs::write(target_dir.join("large_artifact.rlib"), vec![2u8; 65_536]).unwrap();
        drop(target_guard);

        let post_drop_meta = read_cache_entry_meta(&target_dir).unwrap();
        assert_eq!(
            post_drop_meta.sized_at_epoch_secs, None,
            "SnapshotTempDir::drop must clear sized_at_epoch_secs"
        );
        assert_eq!(
            post_drop_meta.approx_bytes,
            Some(mid_bytes),
            "SnapshotTempDir::drop must preserve known non-zero approx_bytes"
        );

        let post_report = gc_verify_cache_in(cache.path(), u64::MAX, false).unwrap();
        assert!(
            post_report.remaining_bytes >= 65_536 + 1024,
            "post-drop GC must rescan and observe full post-build size, got {}",
            post_report.remaining_bytes
        );
        let final_meta = read_cache_entry_meta(&target_dir).unwrap();
        assert!(final_meta.approx_bytes.unwrap() >= 65_536 + 1024);
        assert!(final_meta.sized_at_epoch_secs.is_some());

        // 2. Persistent snapshot slot: verify `SnapshotTempDir::drop` also clears `sized_at_epoch_secs`
        //    on `<slot_root>/.olem-cache-meta.json` (parent of `worktree/`).
        let snap = create_frozen_snapshot_for_repo_in_cache(
            &work_root,
            &repo,
            &[],
            true,
            Some(cache.path()),
        )
        .unwrap();
        let slot_root = snap.temp_dir.path().parent().unwrap().to_path_buf();
        let _ = gc_verify_cache_in(cache.path(), u64::MAX, false).unwrap();
        assert!(read_cache_entry_meta(&slot_root).unwrap().sized_at_epoch_secs.is_some());
        fs::write(snap.temp_dir.path().join("test_output.bin"), vec![3u8; 32_768]).unwrap();
        drop(snap);
        assert_eq!(
            read_cache_entry_meta(&slot_root).unwrap().sized_at_epoch_secs,
            None
        );
        let after_snap = gc_verify_cache_in(cache.path(), u64::MAX, false).unwrap();
        assert!(
            read_cache_entry_meta(&slot_root)
                .unwrap()
                .approx_bytes
                .unwrap()
                >= 32_768,
            "post-drop GC must rescan snapshot slot: {after_snap:?}"
        );
    }

    #[tokio::test]
    async fn node_verify_executes_against_isolated_node_modules_without_network_or_host_writes() {
        if !Command::new("node")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return;
        }
        let ws = tempdir().unwrap();
        let root = fs::canonicalize(ws.path()).unwrap();
        fs::create_dir_all(root.join("node_modules/tiny-calc")).unwrap();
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
            "module.exports.triple = (n) => n * 3;\n",
        )
        .unwrap();
        fs::write(
            root.join("calc.test.cjs"),
            r#"const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { triple } = require("tiny-calc");
test("uses isolated node_modules copy", () => {
    assert.equal(triple(14), 42);
    fs.writeFileSync(path.join(__dirname, "node_modules", "tiny-calc", "ephemeral.txt"), "ok");
});
"#,
        )
        .unwrap();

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
        assert!(resp.passed, "node verify must pass with isolated node_modules: {}", resp.output);
        assert_eq!(resp.executed_test_count, Some(1));
        assert!(
            !root.join("node_modules/tiny-calc/ephemeral.txt").exists(),
            "writes to snap_path/node_modules must NEVER leak into host node_modules"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn piped_failing_command_propagates_nonzero_exit_in_verify() {
        let ws = tempdir().unwrap();
        let root = fs::canonicalize(ws.path()).unwrap();
        let resp = run_verify(
            &root,
            &VerifyRequest {
                scope: VerifyScope::Full,
                commands: vec!["sh -c 'echo fail_marker; exit 101' 2>&1 | tail -n 5".into()],
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert!(
            !resp.passed,
            "piped failing command must NEVER report verify PASSED: {}",
            resp.output
        );
        assert_eq!(resp.exit_code, 101, "expected upstream exit code 101");
    }

    #[tokio::test]
    async fn affected_skips_redundant_cargo_check_when_all_targets_covered_and_checks_unselected_targets() {
        // Case A: lib-only package (no bins/integration tests/examples/benches) -> skips redundant `cargo check --all-targets`.
        let ws_a = tempdir().unwrap();
        let root_a = fs::canonicalize(ws_a.path()).unwrap();
        fs::create_dir_all(root_a.join("src")).unwrap();
        fs::write(
            root_a.join("Cargo.toml"),
            "[workspace]\n[package]\nname = \"lib_only_fast\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(root_a.join("src/lib.rs"), "pub mod calc;\n").unwrap();
        fs::write(
            root_a.join("src/calc.rs"),
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\n#[cfg(test)]\nmod tests { #[test] fn ok() { assert_eq!(super::add(1, 2), 3); } }\n",
        )
        .unwrap();

        let resp_a = run_verify(
            &root_a,
            &VerifyRequest {
                scope: VerifyScope::Affected,
                changed_files: vec!["src/calc.rs".into()],
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert!(resp_a.passed, "lib-only verify must pass: {}", resp_a.output);
        assert_eq!(
            resp_a.executed_targets.len(),
            1,
            "expected single cargo test without redundant cargo check: {:?}",
            resp_a.executed_targets
        );
        assert!(
            resp_a.executed_targets[0].contains("cargo test")
                && !resp_a
                    .executed_targets
                    .iter()
                    .any(|cmd| cmd.starts_with("cargo check")),
            "redundant cargo check should be skipped when all targets are covered: {:?}",
            resp_a.executed_targets
        );

        // Case B: unselected binary `src/main.rs` breaks after signature change while `calc` unit test passes -> trailing `cargo check --all-targets` MUST catch it!
        fs::write(
            root_a.join("src/main.rs"),
            "fn main() { let _ = lib_only_fast::calc::add(1); }\n",
        )
        .unwrap();
        let resp_b = run_verify(
            &root_a,
            &VerifyRequest {
                scope: VerifyScope::Affected,
                changed_files: vec!["src/calc.rs".into()],
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert!(
            !resp_b.passed,
            "unselected broken binary must be caught by trailing cargo check: {}",
            resp_b.output
        );
        assert_eq!(
            resp_b.executed_targets.len(),
            2,
            "expected cargo test followed by cargo check --all-targets: {:?}",
            resp_b.executed_targets
        );
        assert!(
            resp_b.executed_targets[0].contains("cargo test"),
            "affected test should execute first for fast-fail: {:?}",
            resp_b.executed_targets
        );
        assert!(
            resp_b.executed_targets[1].contains("cargo check")
                && resp_b.executed_targets[1].contains("--all-targets"),
            "trailing cargo check --all-targets must cover unselected bin: {:?}",
            resp_b.executed_targets
        );
    }

    #[test]
    fn cargo_metadata_structure_cache_hits_on_source_edit_and_invalidates_on_new_target_or_manifest()
    {
        let ws = tempdir().unwrap();
        let root = fs::canonicalize(ws.path()).unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\n[package]\nname = \"meta_cache_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(root.join("src/lib.rs"), "pub fn v() -> i32 { 1 }\n").unwrap();

        let req = VerifyRequest {
            scope: VerifyScope::Full,
            ..Default::default()
        };
        let fp1 = compute_cargo_structure_fingerprint(&root).unwrap();
        let pkgs1 = discover_cargo_workspace_packages(&root, &root, &req);
        assert_eq!(pkgs1.len(), 1);
        assert!(!pkgs1[0].has_doctests);
        assert!(pkgs1[0].integration_tests.is_empty());

        // Source-only edit adding a doctest keeps structural fingerprint identical, yet
        // materialize_cached_cargo_pkgs dynamically detects the new doctest!
        fs::write(
            root.join("src/lib.rs"),
            "/// ```\n/// assert_eq!(meta_cache_demo::v(), 2);\n/// ```\npub fn v() -> i32 { 2 }\n",
        )
        .unwrap();
        let fp2 = compute_cargo_structure_fingerprint(&root).unwrap();
        assert_eq!(fp1, fp2, "source body edit must hit structural metadata cache");
        let pkgs2 = discover_cargo_workspace_packages(&root, &root, &req);
        assert_eq!(pkgs2.len(), 1);
        assert!(
            pkgs2[0].has_doctests,
            "cached metadata materialization must dynamically re-detect added doctests"
        );

        // Adding a new integration test file invalidates structural fingerprint and discovers it.
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(
            root.join("tests/new_int.rs"),
            "#[test] fn it() { assert_eq!(meta_cache_demo::v(), 2); }\n",
        )
        .unwrap();
        let fp3 = compute_cargo_structure_fingerprint(&root).unwrap();
        assert_ne!(
            fp2, fp3,
            "adding tests/new_int.rs must invalidate cargo structure cache"
        );
        let pkgs3 = discover_cargo_workspace_packages(&root, &root, &req);
        assert!(
            pkgs3[0]
                .integration_tests
                .iter()
                .any(|(name, _)| name == "new_int"),
            "new integration test must be discovered after cache invalidation: {:?}",
            pkgs3[0].integration_tests
        );
    }

    #[test]
    fn plans_maven_gradle_pytest_and_ctest_and_parses_counts() {
        // 1. Maven targeted affected test & offline flag
        let mdir = tempdir().unwrap();
        let mroot = mdir.path();
        fs::write(mroot.join("pom.xml"), "<project></project>\n").unwrap();
        fs::create_dir_all(mroot.join("src/test/java/com/acme")).unwrap();
        fs::write(
            mroot.join("src/test/java/com/acme/OrderServiceTest.java"),
            "package com.acme; class OrderServiceTest {}\n",
        )
        .unwrap();
        let mreq = VerifyRequest {
            scope: VerifyScope::Affected,
            changed_files: vec!["src/main/java/com/acme/OrderServiceImpl.java".into()],
            ..Default::default()
        };
        let mplan = resolve_verify_plan_with_net(mroot, mroot, &mreq, false).unwrap();
        assert_eq!(mplan.toolchain, "maven");
        assert!(mplan.commands[0].contains("mvn -B -o test"), "{:?}", mplan.commands);
        assert!(mplan.commands[0].contains("OrderServiceTest"), "{:?}", mplan.commands);
        assert!(check_shell_syntax(&mplan.commands[0]).valid, "{:?}", mplan.commands);

        // 2. Gradle targeted affected test with `--no-daemon --offline`
        let gdir = tempdir().unwrap();
        let groot = gdir.path();
        fs::write(groot.join("build.gradle.kts"), "plugins {}\n").unwrap();
        fs::write(groot.join("gradlew"), "#!/bin/sh\n").unwrap();
        fs::create_dir_all(groot.join("src/test/java/com/acme")).unwrap();
        fs::write(
            groot.join("src/test/java/com/acme/BillingTest.java"),
            "package com.acme; class BillingTest {}\n",
        )
        .unwrap();
        let greq = VerifyRequest {
            scope: VerifyScope::Affected,
            changed_files: vec!["src/main/java/com/acme/Billing.java".into()],
            ..Default::default()
        };
        let gplan = resolve_verify_plan_with_net(groot, groot, &greq, false).unwrap();
        assert_eq!(gplan.toolchain, "gradle");
        assert!(gplan.commands[0].starts_with("./gradlew --no-daemon --console=plain --offline"), "{:?}", gplan.commands);
        assert!(gplan.commands[0].contains("--tests '*BillingTest'"), "{:?}", gplan.commands);
        assert!(check_shell_syntax(&gplan.commands[0]).valid, "{:?}", gplan.commands);

        // 3. Python affected pytest targeting
        let pdir = tempdir().unwrap();
        let proot = pdir.path();
        fs::write(proot.join("pyproject.toml"), "[project]\nname='demo'\n").unwrap();
        fs::create_dir_all(proot.join("tests")).unwrap();
        fs::write(proot.join("tests/test_billing.py"), "def test_ok(): assert True\n").unwrap();
        let preq = VerifyRequest {
            scope: VerifyScope::Affected,
            changed_files: vec!["src/billing.py".into()],
            ..Default::default()
        };
        let pplan = resolve_verify_plan_with_net(proot, proot, &preq, false).unwrap();
        assert_eq!(pplan.toolchain, "pytest");
        assert!(pplan.commands[0].contains("tests/test_billing.py"), "{:?}", pplan.commands);
        assert!(check_shell_syntax(&pplan.commands[0]).valid, "{:?}", pplan.commands);

        // 4. CTest detection
        let cdir = tempdir().unwrap();
        let croot = cdir.path();
        fs::create_dir_all(croot.join("build")).unwrap();
        fs::write(croot.join("build/CTestTestfile.cmake"), "# ctest\n").unwrap();
        let cplan = resolve_verify_plan(croot, croot, &VerifyRequest::default()).unwrap();
        assert_eq!(cplan.toolchain, "ctest");
        assert_eq!(cplan.commands, vec!["ctest --test-dir build --output-on-failure"]);
        assert!(check_shell_syntax(&cplan.commands[0]).valid);

        // 5. Test count parsers
        assert_eq!(
            parse_executed_test_count(
                "maven",
                "[INFO] Results:\n[INFO] Tests run: 7, Failures: 0, Errors: 0, Skipped: 0\n"
            ),
            Some(7)
        );
        assert_eq!(
            parse_executed_test_count("gradle", "5 tests completed, 1 failed\n"),
            Some(5)
        );
        assert_eq!(
            parse_executed_test_count("gradle", "> Task :test\nBUILD SUCCESSFUL in 1s\n"),
            None
        );
        assert_eq!(
            parse_executed_test_count("gradle", "> Task :test NO-SOURCE\n"),
            Some(0)
        );
        assert_eq!(
            parse_executed_test_count("ctest", "100% tests passed, 0 tests failed out of 4\n"),
            Some(4)
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_seatbelt_allows_maven_gradle_caches_while_blocking_credentials() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let fake_home = root.join("fake_home");
        fs::create_dir_all(&fake_home).unwrap();
        let snap = root.join("snap");
        let target = root.join("target");
        fs::create_dir_all(&snap).unwrap();
        fs::create_dir_all(&target).unwrap();

        let spec = build_sandbox_spec_with_network(
            root,
            root,
            &snap,
            &target,
            "apfs",
            false,
            Some(fake_home.to_str().unwrap()),
        );
        let profile = spec
            .seatbelt_profile
            .expect("macOS seatbelt profile expected");
        assert!(
            profile.contains("/.m2/repository\")"),
            "expected .m2/repository allowlist in Seatbelt profile: {profile}"
        );
        assert!(
            profile.contains("/.gradle/caches\")"),
            "expected .gradle/caches allowlist in Seatbelt profile: {profile}"
        );
        assert!(
            profile.contains("/Library/Caches/go-build\")"),
            "expected macOS go-build cache allowlist in Seatbelt profile: {profile}"
        );
        assert!(
            profile.contains("(deny file-read* (literal \"")
                && profile.contains("/.m2/settings.xml\"))"),
            "expected .m2/settings.xml hard deny in Seatbelt profile: {profile}"
        );
        assert!(
            profile.contains("/.m2/settings-security.xml\"))"),
            "expected .m2/settings-security.xml hard deny in Seatbelt profile: {profile}"
        );
        assert!(
            profile.contains("/.gradle/gradle.properties\"))"),
            "expected .gradle/gradle.properties hard deny in Seatbelt profile: {profile}"
        );
    }
}
