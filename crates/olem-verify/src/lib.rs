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
use olem_proto::TempDirGuard;
use tokio::io::AsyncReadExt;
use tokio::sync::Semaphore;
use tree_sitter::Node;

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
        std::env::var("OLEM_VERIFY_TIMEOUT_SECS").ok().and_then(|s| s.parse().ok()).filter(|&n| n >= 1)
            .unwrap_or(DEFAULT_VERIFY_TIMEOUT_SECS),
    )
}

/// Optional deterministic hook invoked during snapshot freeze (before hashing/ownership check)
/// so tests can deterministically inject concurrent edits during the copy window.
pub type FreezeWindowHook<'a> = Option<&'a (dyn Fn(&Path) + Send + Sync)>;

/// Validates shell command syntax via `tree-sitter-bash` before execution.
pub fn check_shell_syntax(cmd: &str) -> ShellCheckResult {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return ShellCheckResult { command: cmd.into(), valid: false, error: Some("empty shell command".into()) };
    }
    let Some(tree) = parse_tree(GrammarId::Bash, trimmed) else {
        return ShellCheckResult { command: cmd.into(), valid: false, error: Some("failed to initialize bash parser".into()) };
    };
    let mut err_msg = None;
    find_bash_syntax_error(tree.root_node(), &mut err_msg);
    ShellCheckResult { command: cmd.into(), valid: err_msg.is_none(), error: err_msg }
}

fn find_bash_syntax_error(node: Node<'_>, out: &mut Option<String>) {
    if out.is_some() { return; }
    let pos = node.start_position();
    if node.is_missing() {
        *out = Some(format!("shell syntax error: MISSING({}) at L{}:C{}", node.kind(), pos.row + 1, pos.column + 1));
        return;
    }
    if node.is_error() {
        *out = Some(format!("shell syntax error: unexpected syntax at L{}:C{}", pos.row + 1, pos.column + 1));
        return;
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) { find_bash_syntax_error(child, out); }
}

/// Runs verification in a frozen CoW snapshot with OS write-blocking on the source repo and Git common dir.
pub async fn run_verify(root: &Path, request: &VerifyRequest, store: Option<&StoreHandle>) -> Result<VerifyResponse> {
    run_verify_with_hook(root, request, store, None).await
}

#[allow(clippy::too_many_arguments)]
fn aborted_verify_response(
    scope: VerifyScope, exit_code: i32, toolchain: &str, rationale: String, uncovered: &str,
    shell_checks: Vec<ShellCheckResult>, output: String, input_snapshot_id: String, sandbox_backend: String,
    tainted: bool, workspace_cloned: bool, write_fenced: bool, network_isolated: bool, snapshot_isolated: bool,
    queue_wait_ms: u64, started: Instant,
) -> VerifyResponse {
    let raw_bytes = output.len();
    VerifyResponse {
        passed: false, exit_code, scope, toolchain: toolchain.into(), executed_targets: vec![],
        executed_test_count: None, zero_tests_executed: false, selection_rationale: rationale,
        uncovered_scope: vec![uncovered.into()], shell_checks, raw_bytes, folded_bytes: raw_bytes,
        output, spill_id: None, input_snapshot_id, plan_id: String::new(), sandbox_backend,
        tainted_by_concurrent_edit: tainted, workspace_cloned, write_fenced, network_isolated,
        snapshot_isolated, queue_wait_ms, duration_ms: started.elapsed().as_millis() as u64,
        diagnostic_snapshot: None, mutation_report: None, persistence_warning: None,
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_command_sequence(
    cmds: &[String], spec: &SandboxSpec, snap_path: &Path, canon_target_dir: &Path, timeout_dur: Duration,
    combined_raw: &mut String, actual_executed_targets: &mut Vec<String>,
    mut checks: Option<&mut Vec<ShellCheckResult>>,
) -> Result<(bool, i32)> {
    for cmd_str in cmds {
        if let Some(ref mut sc) = checks { sc.push(check_shell_syntax(cmd_str)); }
        actual_executed_targets.push(cmd_str.clone());
        let run_out = execute_command_with_limits(spec, cmd_str, snap_path, canon_target_dir, timeout_dur).await?;
        append_cleaned_command_output(combined_raw, cmd_str, &run_out, canon_target_dir, snap_path);
        if !run_out.passed { return Ok((false, run_out.exit_code)); }
    }
    Ok((true, 0))
}

pub async fn run_verify_with_hook(
    root: &Path,
    request: &VerifyRequest,
    store: Option<&StoreHandle>,
    freeze_hook: FreezeWindowHook<'_>,
) -> Result<VerifyResponse> {
    let started = Instant::now();
    let canon_root = olem_proto::normalize_canon_path(root);
    let repo = discover_repo(&canon_root);

    let mut shell_checks = Vec::new();
    for cmd in &request.commands {
        let check = check_shell_syntax(cmd);
        let ok = check.valid;
        shell_checks.push(check);
        if !ok {
            let err_summary = shell_checks.iter().filter_map(|c| c.error.as_deref()).collect::<Vec<_>>().join("; ");
            return Ok(aborted_verify_response(
                request.scope, 2, "shell-precheck",
                "aborted before execution due to shell syntax error".into(),
                "all tests skipped due to invalid shell command",
                shell_checks, err_summary, String::new(), "none".into(),
                false, false, false, false, false, 0, started,
            ));
        }
    }

    let expected_keys: Vec<String> = request.expected_post_apply_hashes.keys().cloned().collect();
    let watch_seq_before = freeze_hook
        .is_none()
        .then(|| olem_graph::ensure_verify_watch_seq(&canon_root))
        .flatten();
    let (pre_stamps, pre_node_dep_key) = if watch_seq_before.is_some() {
        let r = canon_root.clone();
        let dep = tokio::task::spawn_blocking(move || compute_node_dep_key(&r))
            .await
            .context("pre-freeze node_dep worker panicked")?;
        (None, dep)
    } else {
        let (r, k) = (canon_root.clone(), expected_keys.clone());
        let (st, dep) = tokio::task::spawn_blocking(move || {
            (collect_worktree_stamps(&r, &k), compute_node_dep_key(&r))
        })
        .await
        .context("pre-freeze stamp worker panicked")?;
        (Some(st), dep)
    };
    if let Some(hook) = freeze_hook { hook(&canon_root); }

    let queue_started = Instant::now();
    let _verify_permit = snapshot_semaphore().clone().acquire_owned().await
        .map_err(|_| anyhow::anyhow!("snapshot semaphore closed"))?;
    let queue_wait_ms = queue_started.elapsed().as_millis() as u64;

    let (frozen, post_stamps, post_node_dep_key) = {
        let (r, rp, k) = (canon_root.clone(), repo.clone(), expected_keys.clone());
        tokio::task::spawn_blocking(move || -> Result<_> {
            let snap = create_frozen_snapshot_for_repo(&r, &rp, &k, true)?;
            let post_dep = compute_node_dep_key(&r);
            let fast_clean = watch_seq_before
                .and_then(|seq| olem_graph::verify_watch_window_clean(&r, seq))
                .unwrap_or(false);
            let post = if fast_clean {
                VERIFY_FSWATCH_FASTPATH_HITS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                None
            } else {
                Some(collect_worktree_stamps(&r, &k))
            };
            Ok((snap, post, post_dep))
        }).await.context("snapshot worker task panicked")??
    };
    let snap_path = olem_proto::normalize_canon_path(frozen.temp_dir.path());

    let mut taint_msg: Option<(String, &'static str)> = None;
    for (rel_path, expected_hash) in &request.expected_post_apply_hashes {
        let actual = frozen.file_hashes.get(&rel_path.replace('\\', "/"));
        if actual != Some(expected_hash) {
            taint_msg = Some((
                format!(
                    "[Verify Aborted: tainted_by_concurrent_edit] Concurrent external edit modified '{}' before verification snapshot '{}' froze (expected={}, actual={:?}). Committed edits remain on disk; re-run olem_verify to verify current workspace.",
                    rel_path, frozen.input_snapshot_id,
                    &expected_hash[..16.min(expected_hash.len())],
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
    if taint_msg.is_none() && pre_node_dep_key != post_node_dep_key {
        taint_msg = Some((
            format!(
                "[Verify Aborted: tainted_by_concurrent_edit] Concurrent external edit modified 'node_modules' dependencies during verification snapshot '{}' freeze window. Re-run olem_verify to verify current workspace.",
                frozen.input_snapshot_id
            ),
            "aborted because node_modules dependencies mutated during snapshot freeze window",
        ));
    }
    if let Some((msg, rationale)) = taint_msg {
        return Ok(aborted_verify_response(
            request.scope, 75, "snapshot-guard", rationale.into(),
            "entire verification skipped due to concurrent edit",
            shell_checks, msg, frozen.input_snapshot_id, frozen.cow_backend,
            true, true, false, false, false, queue_wait_ms, started,
        ));
    }

    let target_cache = prepare_verify_target_cache_dir(&repo)?;
    let canon_target_dir = fs::canonicalize(target_cache.path()).unwrap_or_else(|_| target_cache.path().to_path_buf());
    let effective_allow_network = request.allow_network || resolve_user_verify_allow_network();
    let mut sandbox_spec = build_sandbox_spec_with_network(
        &canon_root, &repo.common_dir, &snap_path, &canon_target_dir, &frozen.cow_backend,
        effective_allow_network, request.client_env.get("HOME").map(String::as_str),
    );
    sandbox_spec.client_env = request.client_env.clone();

    let (frozen, _verify_permit, plan_opt) = {
        let (r, s, req) = (canon_root.clone(), snap_path.clone(), request.clone());
        tokio::task::spawn_blocking(move || {
            let plan = resolve_verify_plan_with_net(&r, &s, &req, effective_allow_network);
            (frozen, _verify_permit, plan)
        }).await.context("verify planner panicked")?
    };
    let Some(mut plan) = plan_opt else {
        return Ok(aborted_verify_response(
            request.scope, 1, "unknown",
            "no supported toolchain manifest (Cargo.toml / package.json / pyproject.toml / go.mod / pom.xml / build.gradle / CMakeLists.txt) found".into(),
            "entire repository", shell_checks,
            "Unable to detect verification toolchain; provide explicit `commands`.".into(),
            frozen.input_snapshot_id, sandbox_spec.label,
            false, true, sandbox_spec.write_fenced, sandbox_spec.network_isolated, true, queue_wait_ms, started,
        ));
    };
    let plan_id = hash_verify_plan_id(request.scope, &plan);
    if request.commands.is_empty() {
        shell_checks.extend(plan.commands.iter().map(|c| check_shell_syntax(c)));
    }

    let timeout_dur = verify_command_timeout();
    let mut combined_raw = String::new();
    let mut actual_executed_targets = Vec::new();
    let baseline_exec_started = Instant::now();
    let (mut all_passed, mut final_exit) = run_command_sequence(
        &plan.commands, &sandbox_spec, &snap_path, &canon_target_dir, timeout_dur,
        &mut combined_raw, &mut actual_executed_targets, None,
    ).await?;

    let mut executed_test_count = request.commands.is_empty()
        .then(|| parse_executed_test_count(&plan.toolchain, &combined_raw)).flatten();

    if all_passed && request.commands.is_empty() && executed_test_count == Some(0) && !plan.fallback_commands.is_empty() {
        combined_raw.push_str("\n[olem_verify] Targeted affected filter executed 0 tests; escalating to package/workspace test targets...\n");
        (all_passed, final_exit) = run_command_sequence(
            &plan.fallback_commands, &sandbox_spec, &snap_path, &canon_target_dir, timeout_dur,
            &mut combined_raw, &mut actual_executed_targets, Some(&mut shell_checks),
        ).await?;
        plan.selection_rationale = format!("{} -> escalated to package/workspace targets after 0 isolated tests matched", plan.selection_rationale);
        plan.uncovered_scope.clear();
        executed_test_count = parse_executed_test_count(&plan.toolchain, &combined_raw);
    }

    let mut zero_tests_executed = false;
    if all_passed && request.commands.is_empty() && executed_test_count == Some(0) {
        all_passed = false;
        zero_tests_executed = true;
        final_exit = 68;
        combined_raw.push_str("\n[olem_verify] 0 test cases were executed; refusing to report behavioral verification PASS.\n");
    }
    let baseline_exec_ms = baseline_exec_started.elapsed().as_millis() as u64;

    let diagnostic_snapshot = if !all_passed && !zero_tests_executed {
        Some(dap::capture_failure_diagnostic(
            &sandbox_spec, &snap_path, &canon_target_dir, &plan.toolchain, &combined_raw, &actual_executed_targets,
        ).await)
    } else {
        None
    };

    let mutation_report = if all_passed
        && let Some((trigger, core_filters)) = mutation::resolve_mutation_trigger(&canon_root, request)
    {
        mutation::run_mutation_testing(
            &canon_root, &repo.common_dir, &snap_path, &canon_target_dir, &frozen.cow_backend,
            &plan.toolchain, &actual_executed_targets, &request.changed_files, &core_filters,
            trigger, baseline_exec_ms, &sandbox_spec.client_env,
        ).await.ok()
    } else {
        None
    };

    drop(frozen.temp_dir);
    drop(_verify_permit);

    let processed = process_output(store, "olem_verify", &combined_raw, Some("error FAILED panicked assertion timeout")).await?;
    let banner = if all_passed {
        let coverage_note = if plan.uncovered_scope.is_empty() {
            "Workspace changes verified; no need to re-run tests."
        } else {
            "Targeted affected tests passed (review `uncovered_scope` if public cross-module APIs changed)."
        };
        let tests_label = executed_test_count.map_or_else(|| "unknown".into(), |n| n.to_string());
        let mut_line = mutation_report.as_ref().map(mutation::format_mutation_summary_line).unwrap_or_default();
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
        let diag_line = diagnostic_snapshot.as_ref().map(dap::format_snapshot_summary_line).unwrap_or_default();
        format!("[Verified FAIL | scope={:?} | snapshot={} | exit={}]\n{diag_line}", request.scope, frozen.input_snapshot_id, final_exit)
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
    input_snapshot_id: String,
    file_hashes: BTreeMap<String, String>,
    file_stamps: HashMap<String, FileStamp>,
    cow_backend: String,
}

fn resolve_verify_plan(orig_root: &Path, work_root: &Path, request: &VerifyRequest) -> Option<VerifyPlan> {
    resolve_verify_plan_with_net(orig_root, work_root, request, false)
}

fn resolve_verify_plan_with_net(
    orig_root: &Path,
    work_root: &Path,
    request: &VerifyRequest,
    allow_network: bool,
) -> Option<VerifyPlan> {
    if !request.commands.is_empty() {
        Some(VerifyPlan::simple("custom-shell", request.commands.clone(), "explicit commands supplied by caller"))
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
    } else if work_root.join("build.gradle").exists() || work_root.join("build.gradle.kts").exists() {
        Some(plan_gradle_verify(work_root, request, allow_network))
    } else {
        plan_cpp_verify(work_root)
    }
}

fn plan_pytest_verify(work_root: &Path, request: &VerifyRequest) -> VerifyPlan {
    if request.scope == VerifyScope::Affected && !request.changed_files.is_empty() {
        let mut targets = BTreeSet::new();
        for f in &request.changed_files {
            let norm = f.replace('\\', "/").trim_start_matches("./").to_string();
            if !norm.ends_with(".py") { continue; }
            let p = Path::new(&norm);
            let base = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if (base.starts_with("test_") || base.ends_with("_test.py")) && work_root.join(&norm).is_file() {
                targets.insert(norm);
                continue;
            }
            let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("");
            if stem.is_empty() || stem == "__init__" { continue; }
            let parent = p.parent().and_then(|d| d.to_str()).unwrap_or("");
            let stripped = parent.strip_prefix("src/").unwrap_or(parent);
            for dir in ["tests", parent, &format!("tests/{stripped}")] {
                if dir.is_empty() || dir == "tests/" { continue; }
                for cand in [format!("{dir}/test_{stem}.py"), format!("{dir}/{stem}_test.py")] {
                    if work_root.join(&cand).is_file() { targets.insert(cand); }
                }
            }
        }
        if !targets.is_empty() {
            let args: Vec<String> = targets.iter().map(|t| dap::quote_shell_arg(t)).collect();
            return VerifyPlan::with_fallback(
                "pytest", vec![format!("pytest -q {}", args.join(" "))], vec!["pytest -q".into()],
                format!("detected Python project; running pytest for {} affected test file(s)", targets.len()),
            );
        }
    }
    VerifyPlan::simple("pytest", vec!["pytest -q".into()], "detected Python test project; running pytest")
}

fn find_matching_java_test_stems(work_root: &Path, changed_files: &[String]) -> Vec<String> {
    let mut wanted = BTreeSet::new();
    for f in changed_files {
        let norm = f.replace('\\', "/");
        if !norm.ends_with(".java") { continue; }
        let Some(stem) = Path::new(&norm).file_stem().and_then(|s| s.to_str()).filter(|s| !s.is_empty()) else { continue };
        if stem.ends_with("Test") || stem.ends_with("Tests") || stem.ends_with("IT") {
            wanted.insert(stem.to_string());
        } else {
            for base in std::iter::once(stem).chain(stem.strip_suffix("Impl").filter(|b| !b.is_empty())) {
                wanted.insert(format!("{base}Test"));
                wanted.insert(format!("{base}Tests"));
            }
        }
    }
    if wanted.is_empty() { return Vec::new(); }
    let mut found = BTreeSet::new();
    for entry in WalkBuilder::new(work_root).hidden(true).git_ignore(true).max_depth(Some(12)).build().flatten() {
        let p = entry.path();
        if p.is_file() && p.extension().and_then(OsStr::to_str) == Some("java")
            && let Some(stem) = p.file_stem().and_then(OsStr::to_str)
            && wanted.contains(stem)
        {
            found.insert(stem.to_string());
        }
    }
    found.into_iter().collect()
}

fn plan_maven_verify(work_root: &Path, request: &VerifyRequest, allow_network: bool) -> VerifyPlan {
    let runner = if work_root.join("mvnw").is_file() { "./mvnw" } else { "mvn" };
    let net_flag = if allow_network { "" } else { " -o" };
    let full_cmd = format!("{runner} -B{net_flag} test");
    if request.scope == VerifyScope::Affected && !request.changed_files.is_empty() {
        let matched = find_matching_java_test_stems(work_root, &request.changed_files);
        if !matched.is_empty() {
            let targeted = format!(
                "{runner} -B{net_flag} test {} -Dsurefire.failIfNoSpecifiedTests=false",
                dap::quote_shell_arg(&format!("-Dtest={}", matched.join(",")))
            );
            return VerifyPlan::with_fallback(
                "maven", vec![targeted], vec![full_cmd],
                format!("detected Maven project; running targeted Surefire test(s) for {} matched class(es)", matched.len()),
            );
        }
    }
    VerifyPlan::simple("maven", vec![full_cmd], "detected Maven project (pom.xml); running mvn test")
}

fn plan_gradle_verify(work_root: &Path, request: &VerifyRequest, allow_network: bool) -> VerifyPlan {
    let runner = if work_root.join("gradlew").is_file() { "./gradlew" } else { "gradle" };
    let root_hash = blake3::hash(work_root.to_string_lossy().as_bytes()).to_hex().to_string();
    let proj_cache = std::env::temp_dir().join(format!("olem-gradle-proj-{}", &root_hash[..12]));
    let net_flag = if allow_network { "" } else { " --offline" };
    let base_flags = format!("--no-daemon --console=plain{net_flag} --project-cache-dir {}", dap::quote_shell_arg(&proj_cache.to_string_lossy()));
    let full_cmd = format!("{runner} {base_flags} test");
    if request.scope == VerifyScope::Affected && !request.changed_files.is_empty() {
        let matched = find_matching_java_test_stems(work_root, &request.changed_files);
        if !matched.is_empty() {
            let filters: Vec<String> = matched.iter().map(|m| format!("--tests {}", dap::quote_shell_arg(&format!("*{m}")))).collect();
            return VerifyPlan::with_fallback(
                "gradle", vec![format!("{runner} {base_flags} test {}", filters.join(" "))], vec![full_cmd],
                format!("detected Gradle project; running targeted tests for {} matched class(es)", matched.len()),
            );
        }
    }
    VerifyPlan::simple("gradle", vec![full_cmd], "detected Gradle project; running gradle test (--no-daemon)")
}

fn plan_cpp_verify(work_root: &Path) -> Option<VerifyPlan> {
    if work_root.join("build/CTestTestfile.cmake").is_file() {
        return Some(VerifyPlan::simple("ctest", vec!["ctest --test-dir build --output-on-failure".into()], "detected CMake/CTest build directory; running ctest"));
    }
    if work_root.join("CTestTestfile.cmake").is_file() {
        return Some(VerifyPlan::simple("ctest", vec!["ctest --output-on-failure".into()], "detected CTestTestfile.cmake; running ctest"));
    }
    if work_root.join("CMakeLists.txt").is_file() && work_root.join("build").is_dir() {
        return Some(VerifyPlan::simple("ctest", vec!["cmake --build build && ctest --test-dir build --output-on-failure".into()], "detected CMakeLists.txt with build/; building and running ctest"));
    }
    if fs::read_to_string(work_root.join("Makefile")).is_ok_and(|t| t.starts_with("test:") || t.contains("\ntest:")) {
        return Some(VerifyPlan::simple("make", vec!["make test".into()], "detected Makefile `test:` target; running make test"));
    }
    None
}

fn plan_go_verify(request: &VerifyRequest) -> VerifyPlan {
    let dirs: BTreeSet<String> = request.changed_files.iter()
        .map(|f| f.replace('\\', "/"))
        .filter(|n| n.ends_with(".go"))
        .map(|n| Path::new(&n).parent().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default())
        .collect();
    if dirs.is_empty() {
        return VerifyPlan::simple("go", vec!["go test ./...".into()], "detected Go module; running go test ./...");
    }
    let commands: Vec<String> = dirs.iter().map(|d| {
        if d.is_empty() || d == "." { "go test .".into() }
        else { format!("go test {}", dap::quote_shell_arg(&format!("./{d}"))) }
    }).collect();
    let n = commands.len();
    VerifyPlan::simple("go", commands, format!("detected Go module; running go test for {n} changed package dir(s)"))
}

fn parse_go_test_count(raw_output: &str) -> Option<usize> {
    let (mut pkg_lines, mut all_empty) = (0usize, true);
    for t in raw_output.lines().map(str::trim_start) {
        if !["ok", "?", "FAIL"].iter().any(|p| t.strip_prefix(p).is_some_and(|r| r.starts_with(char::is_whitespace))) {
            continue;
        }
        pkg_lines += 1;
        if !(t.contains("[no test files]") || t.contains("[no tests to run]")) { all_empty = false; }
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
    let mut candidates = Vec::new();
    for (var, sub) in [("XDG_CONFIG_HOME", "olem/config.toml"), ("HOME", ".config/olem/config.toml")] {
        if let Ok(v) = std::env::var(var) && !v.trim().is_empty() { candidates.push(PathBuf::from(v).join(sub)); }
    }
    #[cfg(windows)]
    if let Ok(a) = std::env::var("APPDATA") && !a.trim().is_empty() { candidates.push(PathBuf::from(a).join("olem/config.toml")); }
    for cfg_path in candidates {
        let Ok(raw) = fs::read_to_string(&cfg_path) else { continue };
        let mut in_verify = false;
        for line in raw.lines() {
            let t = line.split('#').next().unwrap_or("").trim();
            if t.starts_with('[') && t.ends_with(']') { in_verify = t[1..t.len() - 1].trim() == "verify"; continue; }
            if in_verify && let Some((k, v)) = t.split_once('=') && k.trim() == "allow_network" {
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
    for (tag, list) in [(b"cmd:".as_slice(), &plan.commands), (b"fb:".as_slice(), &plan.fallback_commands)] {
        for item in list { h.update(tag); h.update(item.as_bytes()); h.update(&[0]); }
    }
    format!("plan-{}", &h.finalize().to_hex()[..16])
}

pub fn compute_verify_plan_id(orig_root: &Path, work_root: &Path, request: &VerifyRequest) -> Option<String> {
    let canon_orig = fs::canonicalize(orig_root).unwrap_or_else(|_| orig_root.to_path_buf());
    let canon_work = fs::canonicalize(work_root).unwrap_or_else(|_| work_root.to_path_buf());
    Some(hash_verify_plan_id(request.scope, &resolve_verify_plan(&canon_orig, &canon_work, request)?))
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
    p.to_string_lossy().replace('\\', "\\\\").replace('"', "\\\"")
}

#[cfg(target_os = "macos")]
fn path_raw_and_canon(p: &Path) -> Vec<PathBuf> {
    let canon = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    if canon == p { vec![p.to_path_buf()] } else { vec![p.to_path_buf(), canon] }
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
    if let Ok(h) = std::env::var("HOME") && !h.trim().is_empty() { raw_homes.push(PathBuf::from(h)); }
    if let Some(eh) = extra_home && !eh.trim().is_empty() { raw_homes.push(PathBuf::from(eh)); }
    // Query OS account `pw_dir` so spoofing or stripping `HOME` cannot bypass `$HOME` fences.
    unsafe {
        let pw = libc::getpwuid(libc::getuid());
        if !pw.is_null() && !(*pw).pw_dir.is_null()
            && let Ok(s) = std::ffi::CStr::from_ptr((*pw).pw_dir).to_str()
            && !s.trim().is_empty()
        {
            raw_homes.push(PathBuf::from(s));
        }
    }
    let mut out = Vec::new();
    let mut push_u = |p: PathBuf| { if p != Path::new("/") && !out.contains(&p) { out.push(p); } };
    for hp in raw_homes {
        for cand in path_raw_and_canon(&hp) {
            if let Ok(rel) = cand.strip_prefix("/") {
                let firm = Path::new("/System/Volumes/Data").join(rel);
                if firm.exists() { push_u(firm); }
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
            if !anc.starts_with(home) { break; }
            clauses.push_str(&format!("(allow file-read-metadata (literal \"{}\")) ", escape_sbpl_string(anc)));
            if anc == home { break; }
            cur = anc.parent();
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
const HOME_TOOL_READ_DIRS: &[&str] = &[
    ".rustup", ".cargo/bin", ".cargo/registry", ".cargo/git", ".cargo/.package-cache",
    ".cargo/.package-cache-mutate", ".nvm", ".fnm", ".volta", ".bun", ".pyenv", ".rbenv",
    ".sdkman", ".asdf", ".mise", ".local/bin", ".local/lib", ".local/share/uv",
    ".local/share/mise", "go/pkg", "hostedtoolcache", "Library/Developer",
    "Library/Java/JavaVirtualMachines", "Library/Caches/go-build", ".m2/repository",
    ".m2/wrapper", ".gradle/caches", ".gradle/wrapper", ".gradle/jdks", ".gradle/native",
    ".jdks", ".ccache", ".cache/ccache", ".npm/_cacache", ".cache/pip", ".cache/uv",
    ".cache/go-build", ".cache/ms-playwright",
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
        ".cargo/env", ".cargo/config", ".cargo/config.toml", ".gitconfig", ".gitconfig.local",
        ".gitignore", ".gitignore_global", ".config/git/config", ".config/git/ignore",
        ".config/git/attributes",
    ];
    const SAFE_WRITE_DIRS: &[&str] = &[
        ".cargo/.package-cache", ".cargo/.package-cache-mutate", ".cache/go-build",
        "Library/Caches/go-build", ".gradle/caches", ".gradle/native", ".ccache", ".cache/ccache",
    ];
    let mut hard_deny_files = vec![
        ".cargo/credentials", ".cargo/credentials.toml", ".git-credentials",
        ".config/git/credentials", ".netrc", ".pypirc", ".gem/credentials",
        ".composer/auth.json", ".vault-token", ".m2/settings-security.xml",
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
                clauses.push_str(&format!("(allow file-read* (literal \"{}\")) ", escape_sbpl_string(exe)));
            }
        }
        for rel in HOME_TOOL_READ_DIRS {
            let p = home_p.join(rel);
            append_ancestor_metadata_allows(clauses, &p, home_p);
            clauses.push_str(&format!("(allow file-read* (subpath \"{}\")) ", escape_sbpl_string(&p)));
            if let Ok(cp) = fs::canonicalize(&p) && cp != p {
                clauses.push_str(&format!("(allow file-read* (subpath \"{}\")) ", escape_sbpl_string(&cp)));
            }
        }
        if let Ok(tc) = std::env::var("RUNNER_TOOL_CACHE") && !tc.trim().is_empty() {
            let tc_p = PathBuf::from(tc);
            for cand in [tc_p.clone(), fs::canonicalize(&tc_p).unwrap_or(tc_p)] {
                if cand != Path::new("/") && cand != *home_p && cand.starts_with(home_p) {
                    append_ancestor_metadata_allows(clauses, &cand, home_p);
                    clauses.push_str(&format!("(allow file-read* (subpath \"{}\")) ", escape_sbpl_string(&cand)));
                }
            }
        }
        for rel in SAFE_READ_LITERALS {
            let p = home_p.join(rel);
            append_ancestor_metadata_allows(clauses, &p, home_p);
            clauses.push_str(&format!("(allow file-read* (literal \"{}\")) ", escape_sbpl_string(&p)));
        }
        for rel in SAFE_WRITE_DIRS {
            let p = home_p.join(rel);
            clauses.push_str(&format!("(allow file-write* (subpath \"{}\")) ", escape_sbpl_string(&p)));
            if let Ok(cp) = fs::canonicalize(&p) && cp != p {
                clauses.push_str(&format!("(allow file-write* (subpath \"{}\")) ", escape_sbpl_string(&cp)));
            }
        }
        for rel in &hard_deny_files {
            let ps = escape_sbpl_string(&home_p.join(rel));
            clauses.push_str(&format!("(deny file-read* (literal \"{ps}\")) (deny file-write* (literal \"{ps}\")) "));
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
        PathBuf::from("/tmp"), PathBuf::from("/private/tmp"),
        PathBuf::from("/var/folders"), PathBuf::from("/private/var/folders"),
        std::env::temp_dir(),
    ];
    for env_key in ["GOCACHE", "NPM_CONFIG_CACHE", "XDG_CACHE_HOME", "PYTHONPYCACHEPREFIX", "CCACHE_DIR"] {
        if let Ok(val) = std::env::var(env_key) && !val.trim().is_empty() {
            candidates.push(PathBuf::from(val));
        }
    }
    if let Ok(ch) = std::env::var("CARGO_HOME") && !ch.trim().is_empty() {
        let ch_p = PathBuf::from(ch);
        candidates.extend([ch_p.join(".package-cache"), ch_p.join(".package-cache-mutate")]);
    }
    let orig_canon = fs::canonicalize(orig_root).unwrap_or_else(|_| orig_root.to_path_buf());
    let common_canon = fs::canonicalize(common_dir).unwrap_or_else(|_| common_dir.to_path_buf());
    let mut seen = HashSet::new();
    for cand in candidates {
        for p in [cand.clone(), fs::canonicalize(&cand).unwrap_or(cand)] {
            if p == Path::new("/")
                || homes.iter().any(|h| p == *h || h.starts_with(&p))
                || [orig_root, &orig_canon, common_dir, &common_canon].iter().any(|r| p == *r || p.starts_with(r))
            {
                continue;
            }
            if seen.insert(p.clone()) {
                clauses.push_str(&format!("(allow file-write* (subpath \"{}\")) ", escape_sbpl_string(&p)));
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn collect_linux_toolchain_writable_dirs(orig_root: &Path, common_dir: &Path) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(ch) = std::env::var("CARGO_HOME") && !ch.trim().is_empty() {
        let ch_p = PathBuf::from(ch);
        for sub in ["registry", "git", ".package-cache", ".package-cache-mutate"] { candidates.push(ch_p.join(sub)); }
    }
    for env_key in ["GOCACHE", "NPM_CONFIG_CACHE", "CCACHE_DIR"] {
        if let Ok(v) = std::env::var(env_key) && !v.trim().is_empty() { candidates.push(PathBuf::from(v)); }
    }
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME") && !xdg.trim().is_empty() {
        let x = PathBuf::from(xdg);
        candidates.extend([x.join("olem"), x.join("go-build")]);
    }
    if let Ok(home) = std::env::var("HOME") && !home.trim().is_empty() {
        let hp = PathBuf::from(home);
        for sub in [
            ".cargo/registry", ".cargo/git", ".cargo/.package-cache", ".cargo/.package-cache-mutate",
            ".gradle/caches", ".gradle/native", ".ccache", ".cache/olem", ".cache/go-build",
            ".cache/ccache", ".cache/pip", ".cache/uv", ".npm/_cacache",
        ] {
            candidates.push(hp.join(sub));
        }
    }
    let mut dirs = Vec::new();
    for cand in candidates.into_iter().filter(|c| c.exists()) {
        let canon = fs::canonicalize(&cand).unwrap_or(cand);
        if canon.starts_with(orig_root) || orig_root.starts_with(&canon)
            || canon.starts_with(common_dir) || common_dir.starts_with(&canon)
        {
            continue;
        }
        if !dirs.contains(&canon) { dirs.push(canon); }
    }
    dirs
}

pub(crate) fn build_sandbox_spec(
    orig_root: &Path, common_dir: &Path, snap_path: &Path, target_dir: &Path, cow_backend: &str,
) -> SandboxSpec {
    build_sandbox_spec_with_network(orig_root, common_dir, snap_path, target_dir, cow_backend, false, None)
}

pub(crate) fn build_sandbox_spec_with_network(
    orig_root: &Path, common_dir: &Path, snap_path: &Path, target_dir: &Path,
    cow_backend: &str, allow_network: bool, extra_home: Option<&str>,
) -> SandboxSpec {
    #[cfg(target_os = "macos")]
    if Path::new("/usr/bin/sandbox-exec").exists() {
        let mut allow_write = String::from(
            "(allow file-write* (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/dtracehelper\") (literal \"/dev/tty\") (subpath \"/dev/fd\")) ",
        );
        append_macos_toolchain_write_allows(&mut allow_write, orig_root, common_dir, extra_home);

        let mut deny = String::new();
        append_macos_home_allowlist_rules(&mut deny, allow_network, extra_home, snap_path, target_dir);
        for root in discover_all_repo_worktree_roots(orig_root, common_dir).into_iter().chain(std::iter::once(common_dir.to_path_buf())) {
            for v in path_raw_and_canon(&root) {
                deny.push_str(&format!("(deny file-write* (subpath \"{}\")) ", escape_sbpl_string(&v)));
            }
        }

        let mut net = String::new();
        if !allow_network {
            net.push_str("(deny network*) (allow network-bind (local ip \"localhost:*\")) (allow network-inbound (local ip \"localhost:*\")) (allow network-outbound (remote ip \"localhost:*\")) ");
            for sock_root in std::iter::once(snap_path.to_path_buf()).chain(path_raw_and_canon(&std::env::temp_dir())) {
                let s = escape_sbpl_string(&sock_root);
                net.push_str(&format!("(allow network* (local unix-socket (subpath \"{s}\")) (remote unix-socket (subpath \"{s}\"))) "));
            }
        }

        // 4-layer write allowlist: deny all writes -> allow temp/toolchain caches -> re-deny repo/git/$HOME -> re-allow snapshot & target_dir.
        let mut final_allows = String::new();
        for dir in [snap_path, target_dir] {
            for v in path_raw_and_canon(dir) {
                let s = escape_sbpl_string(&v);
                final_allows.push_str(&format!("(allow file-read* (subpath \"{s}\")) (allow file-write* (subpath \"{s}\")) "));
            }
        }
        let snap_nm_links_host = fs::symlink_metadata(snap_path.join("node_modules"))
            .is_ok_and(|m| m.file_type().is_symlink());
        let host_nm = orig_root.join("node_modules");
        if snap_nm_links_host && host_nm.exists() {
            let homes = collect_macos_home_variants(extra_home);
            for nm_p in path_raw_and_canon(&host_nm) {
                for hp in &homes { append_ancestor_metadata_allows(&mut final_allows, &nm_p, hp); }
                final_allows.push_str(&format!("(allow file-read* (subpath \"{}\")) ", escape_sbpl_string(&nm_p)));
            }
        }
        return SandboxSpec {
            seatbelt_profile: Some(format!("(version 1) (allow default) (deny file-write*) {allow_write}{deny}{net}{final_allows}")),
            linux_writable_dirs: vec![], linux_extra_read_dirs: vec![], linux_target_dir: PathBuf::new(),
            linux_landlock_abi: 0, write_fenced: true, network_isolated: !allow_network,
            label: format!("{cow_backend}+seatbelt"), client_env: BTreeMap::new(),
        };
    }

    #[cfg(target_os = "linux")]
    {
        let abi = linux_landlock_abi_version();
        if abi >= 1 {
            let mut writable = vec![snap_path.to_path_buf(), std::env::temp_dir(), PathBuf::from("/dev")];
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
                seatbelt_profile: None, linux_writable_dirs: writable, linux_extra_read_dirs: extra_read,
                linux_target_dir: target_dir.to_path_buf(), linux_landlock_abi: abi, write_fenced: true,
                network_isolated: false, label: format!("{cow_backend}+landlock"), client_env: BTreeMap::new(),
            };
        }
    }

    let _ = (orig_root, common_dir, snap_path, target_dir, allow_network, extra_home);
    SandboxSpec {
        seatbelt_profile: None, linux_writable_dirs: vec![], linux_extra_read_dirs: vec![],
        linux_target_dir: PathBuf::new(), linux_landlock_abi: 0, write_fenced: false, network_isolated: false,
        label: if cfg!(windows) { format!("{cow_backend}+win32-job") } else { format!("{cow_backend}+unrestricted-cwd") },
        client_env: BTreeMap::new(),
    }
}

#[cfg(target_os = "linux")]
fn linux_landlock_abi_version() -> i32 {
    unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, std::ptr::null::<libc::c_void>(), 0usize, 1u32) as i32 }
}

#[cfg(target_os = "linux")]
fn apply_linux_landlock_write_fence(writable_dirs: &[PathBuf], target_dir: &Path, extra_read_exec: &[PathBuf], abi: i32) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    #[repr(C)]
    struct AttrV1 { handled_access_fs: u64 }
    #[repr(C)]
    #[derive(Copy, Clone)]
    struct PathBeneath { allowed_access: u64, parent_fd: i32 }
    const READ_EXEC: u64 = (1 << 0) | (1 << 2) | (1 << 3);
    const WRITE_ALL: u64 = (1 << 1) | (0x1ff << 4);
    const FILE_MASK: u64 = (1 << 0) | (1 << 1) | (1 << 2);
    let writable_access = READ_EXEC | WRITE_ALL;
    let target_access = writable_access | if abi >= 2 { 1 << 13 } else { 0 };
    unsafe {
        let attr = AttrV1 { handled_access_fs: target_access };
        let fd_rs = libc::syscall(libc::SYS_landlock_create_ruleset, &attr as *const AttrV1, std::mem::size_of::<AttrV1>(), 0u32) as i32;
        if fd_rs < 0 { return Err(std::io::Error::last_os_error()); }
        let add_rule = |path: &Path, access: u64| {
            let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else { return };
            let fd = libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC);
            if fd < 0 { return; }
            let mut eff = access;
            let mut st: libc::stat = std::mem::zeroed();
            if libc::fstat(fd, &mut st) == 0 && (st.st_mode & libc::S_IFMT) != libc::S_IFDIR { eff &= FILE_MASK; }
            if eff != 0 {
                let pb = PathBeneath { allowed_access: eff, parent_fd: fd };
                let _ = libc::syscall(libc::SYS_landlock_add_rule, fd_rs, 1u32, &pb as *const PathBeneath, 0u32);
            }
            let _ = libc::close(fd);
        };
        if let Some(home) = std::env::var("HOME").ok().filter(|s| !s.trim().is_empty()) && Path::new("/usr").exists() {
            for sys_dir in ["/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libexec", "/etc", "/opt", "/proc", "/sys", "/dev", "/run", "/var", "/tmp", "/nix"] {
                let p = Path::new(sys_dir);
                if p.exists() { add_rule(p, READ_EXEC); }
            }
            let home_p = PathBuf::from(&home);
            for rel in HOME_TOOL_READ_DIRS.iter().copied().chain([".cargo/env", ".cargo/config", ".cargo/config.toml"]) {
                let p = home_p.join(rel);
                if p.exists() { add_rule(&p, READ_EXEC); }
            }
            for env_key in ["RUNNER_TOOL_CACHE", "CARGO_HOME", "RUSTUP_HOME"] {
                if let Ok(tc) = std::env::var(env_key) && !tc.trim().is_empty() {
                    let tc_p = PathBuf::from(tc);
                    if tc_p.exists() && tc_p != Path::new("/") && tc_p != home_p && !home_p.starts_with(&tc_p) {
                        add_rule(&tc_p, READ_EXEC);
                    }
                }
            }
        } else {
            add_rule(Path::new("/"), READ_EXEC);
        }
        for extra in extra_read_exec { if extra.exists() { add_rule(extra, READ_EXEC); } }
        for dir in writable_dirs { add_rule(dir, writable_access); }
        add_rule(target_dir, target_access);
        let _ = libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        let rc = libc::syscall(libc::SYS_landlock_restrict_self, fd_rs, 0u32);
        let _ = libc::close(fd_rs);
        if rc < 0 { return Err(std::io::Error::last_os_error()); }
    }
    Ok(())
}

fn wrap_unix_shell_pipefail(shell_cmd: &str) -> String {
    format!("(set -o pipefail) 2>/dev/null && set -o pipefail\n{shell_cmd}")
}

fn build_sandboxed_command(spec: &SandboxSpec, shell_cmd: &str) -> tokio::process::Command {
    if spec.seatbelt_profile.is_some() {
        build_sandboxed_argv_command(spec, OsStr::new("/bin/sh"), &["-c".into(), wrap_unix_shell_pipefail(shell_cmd)])
    } else if cfg!(windows) {
        build_sandboxed_argv_command(spec, OsStr::new("cmd.exe"), &["/d".into(), "/s".into(), "/c".into(), shell_cmd.into()])
    } else {
        build_sandboxed_argv_command(spec, OsStr::new("sh"), &["-c".into(), wrap_unix_shell_pipefail(shell_cmd)])
    }
}

#[cfg_attr(not(unix), allow(unused_mut))]
pub(crate) fn build_sandboxed_argv_command(spec: &SandboxSpec, program: &OsStr, args: &[String]) -> tokio::process::Command {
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
                            extra.push_str(&format!(" (allow file-read* (literal \"{}\"))", escape_sbpl_string(&cand)));
                        }
                    }
                }
            }
            if extra.is_empty() { profile.clone() } else { format!("{profile} {extra}") }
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
    #[cfg(target_os = "linux")]
    if spec.linux_landlock_abi >= 1 {
        let (writable, target, abi) = (spec.linux_writable_dirs.clone(), spec.linux_target_dir.clone(), spec.linux_landlock_abi);
        let mut extra_read_exec = spec.linux_extra_read_dirs.clone();
        let prog_path = Path::new(program);
        if prog_path.is_file() {
            extra_read_exec.push(prog_path.to_path_buf());
            if let Ok(canon) = fs::canonicalize(prog_path) && canon != prog_path { extra_read_exec.push(canon); }
        }
        unsafe { cmd.pre_exec(move || apply_linux_landlock_write_fence(&writable, &target, &extra_read_exec, abi)); }
    }
    cmd
}

pub(crate) fn apply_spec_env(cmd: &mut tokio::process::Command, spec: &SandboxSpec, canon_target_dir: &Path) {
    cmd.env_remove("MallocLargeCache");
    if !spec.client_env.contains_key("GOCACHE") && std::env::var_os("GOCACHE").is_none() {
        cmd.env("GOCACHE", canon_target_dir.join("go-build"));
    }
    for (k, v) in &spec.client_env { cmd.env(k, v); }
    if spec.network_isolated { cmd.env_remove("SSH_AUTH_SOCK"); }
}

async fn read_stream_bounded<R: tokio::io::AsyncRead + Unpin>(mut reader: R, max_bytes: usize, out: &mut Vec<u8>) {
    let (mut buf, mut omitted) = ([0u8; 8192], 0usize);
    while let Ok(n) = reader.read(&mut buf).await {
        if n == 0 { break; }
        let take = n.min(max_bytes.saturating_sub(out.len()));
        if take > 0 { out.extend_from_slice(&buf[..take]); }
        omitted += n - take;
    }
    if omitted > 0 { out.extend_from_slice(format!("\n...[truncated {omitted} excessive output bytes]...\n").as_bytes()); }
}

// Kills the entire process tree and synchronously reaps the child before releasing cache leases.
pub(crate) struct VerifyProcessGuard {
    pub(crate) inner: olem_proto::ProcessTreeGuard,
    pid: Option<u32>,
    reaped: bool,
}

impl VerifyProcessGuard {
    pub(crate) fn new(child: &tokio::process::Child, limits: olem_proto::JobQuotaLimits) -> Self {
        Self { pid: child.id(), inner: olem_proto::ProcessTreeGuard::attach_tokio_child(child, limits), reaped: false }
    }
    pub(crate) fn disarm(&mut self) { self.reaped = true; }
}

impl Drop for VerifyProcessGuard {
    fn drop(&mut self) {
        if self.reaped { return; }
        self.inner.kill_tree();
        #[cfg(unix)]
        if let Some(pid) = self.pid {
            let (mut status, deadline) = (0 as libc::c_int, Instant::now() + Duration::from_millis(200));
            while unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) } == 0 && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    }
}

pub(crate) fn execution_semaphore() -> &'static Arc<Semaphore> {
    static SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEM.get_or_init(|| Arc::new(Semaphore::new(2)))
}

pub(crate) async fn execute_command_with_limits(
    spec: &SandboxSpec, cmd_str: &str, snap_path: &Path, canon_target_dir: &Path, timeout_dur: Duration,
) -> Result<CommandRunResult> {
    let _permit = execution_semaphore().acquire().await.context("verification execution semaphore closed")?;
    execute_command_unqueued(spec, cmd_str, snap_path, canon_target_dir, timeout_dur).await
}

pub(crate) async fn execute_command_unqueued(
    spec: &SandboxSpec, cmd_str: &str, snap_path: &Path, canon_target_dir: &Path, timeout_dur: Duration,
) -> Result<CommandRunResult> {
    execute_process_without_queue(
        spec, build_sandboxed_command(spec, cmd_str), cmd_str, snap_path, canon_target_dir,
        tokio::time::Instant::now() + timeout_dur,
    ).await
}

async fn execute_process_without_queue(
    spec: &SandboxSpec, mut proc_cmd: tokio::process::Command, label: &str,
    snap_path: &Path, canon_target_dir: &Path, deadline: tokio::time::Instant,
) -> Result<CommandRunResult> {
    let timeout_result = |stdout, mut stderr: Vec<u8>| {
        stderr.extend_from_slice(format!("\n[olem_verify timeout] Command deadline exceeded: {label}\n").as_bytes());
        CommandRunResult { passed: false, exit_code: 124, stdout, stderr, timed_out: true }
    };
    if tokio::time::Instant::now() >= deadline { return Ok(timeout_result(Vec::new(), Vec::new())); }
    apply_spec_env(&mut proc_cmd, spec, canon_target_dir);
    let mut child = proc_cmd
        .current_dir(snap_path)
        .env("CARGO_TARGET_DIR", canon_target_dir).env("CARGO_TERM_COLOR", "never").env("NO_COLOR", "1").env("CI", "true")
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped())
        .spawn().with_context(|| format!("failed to spawn verification command: {label}"))?;
    let mut tree_guard = VerifyProcessGuard::new(&child, olem_proto::JobQuotaLimits {
        process_memory_bytes: Some(4usize * 1024 * 1024 * 1024), active_processes: Some(64), isolate_ui: true,
    });
    let (stdout_pipe, stderr_pipe) = (child.stdout.take().expect("piped stdout"), child.stderr.take().expect("piped stderr"));
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let result = tokio::time::timeout_at(deadline, async {
        let (status, (), ()) = tokio::join!(
            child.wait(),
            read_stream_bounded(stdout_pipe, MAX_STREAM_CAPTURE_BYTES, &mut stdout),
            read_stream_bounded(stderr_pipe, MAX_STREAM_CAPTURE_BYTES, &mut stderr),
        );
        status
    }).await;
    match result {
        Ok(wait_res) => {
            tree_guard.disarm();
            let status = wait_res.with_context(|| format!("failed waiting on verification command: {label}"))?;
            Ok(CommandRunResult { passed: status.success(), exit_code: status.code().unwrap_or(-1), stdout, stderr, timed_out: false })
        }
        Err(_) => {
            tree_guard.inner.kill_tree();
            let _ = child.start_kill();
            if tokio::time::timeout(Duration::from_millis(250), child.wait()).await.is_ok() { tree_guard.disarm(); }
            Ok(timeout_result(stdout, stderr))
        }
    }
}

fn append_cleaned_command_output(combined_raw: &mut String, cmd_str: &str, run_out: &CommandRunResult, canon_target_dir: &Path, snap_path: &Path) {
    let _ = run_out.timed_out;
    combined_raw.push_str(&format!("$ {cmd_str}\n"));
    let (tp, sp) = (canon_target_dir.to_string_lossy(), snap_path.to_string_lossy());
    for stream in [&run_out.stderr, &run_out.stdout] {
        if !stream.is_empty() {
            combined_raw.push_str(&String::from_utf8_lossy(stream).replace(tp.as_ref(), "<olem-verify-cache>").replace(sp.as_ref(), "<verified-workspace-snapshot>"));
            if !combined_raw.ends_with('\n') { combined_raw.push('\n'); }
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
    let (mut node_total, mut saw_node, mut saw_tap_empty) = (0usize, false, false);
    let (mut mocha_passing, mut mocha_failing) = (None, 0usize);
    for raw_line in raw_output.lines() {
        let cleaned = strip_ansi_escapes(raw_line);
        let t = cleaned.trim();
        for prefix in ["# tests ", "ℹ tests ", "i tests "] {
            if let Some(n) = t.strip_prefix(prefix)
                .and_then(|r| r.split_whitespace().next())
                .and_then(|s| s.parse::<usize>().ok())
            {
                saw_node = true;
                node_total += n;
            }
        }
        if t == "1..0" { saw_tap_empty = true; }
        if t.contains("No tests found") || t.contains("No test files found") { return Some(0); }
        if let Some(rest) = t.strip_prefix("Tests:").or_else(|| t.strip_prefix("Tests  ")) {
            let toks: Vec<&str> = rest.split(|c: char| c.is_whitespace() || c == ',').filter(|s| !s.is_empty()).collect();
            if let Some(n) = toks.windows(2).find_map(|w| (w[1] == "total").then(|| w[0].parse::<usize>().ok()).flatten()) {
                return Some(n);
            }
            let (mut pf, mut saw_pf) = (0usize, false);
            for w in toks.windows(2) {
                if matches!(w[1], "passed" | "failed") && let Ok(n) = w[0].parse::<usize>() {
                    pf += n;
                    saw_pf = true;
                }
            }
            if saw_pf { return Some(pf); }
            if let Some(s) = rest.rfind('(')
                && let Some(e) = rest[s + 1..].find(')')
                && let Ok(n) = rest[s + 1..s + 1 + e].trim().parse::<usize>()
            {
                return Some(n);
            }
        }
        let m_toks: Vec<&str> = t.split_whitespace().collect();
        if m_toks.len() >= 2 && let Ok(n) = m_toks[0].parse::<usize>() {
            if m_toks[1] == "passing" { mocha_passing = Some(n); }
            else if m_toks[1] == "failing" { mocha_failing = n; }
        }
    }
    if saw_node { Some(node_total) }
    else if saw_tap_empty { Some(0) }
    else { mocha_passing.map(|p| p + mocha_failing) }
}

fn parse_pytest_test_count(raw_output: &str) -> Option<usize> {
    for raw_line in raw_output.lines().rev() {
        let cleaned = strip_ansi_escapes(raw_line);
        let t = cleaned.trim();
        if t.contains("no tests ran") || t.contains("collected 0 items") { return Some(0); }
        let toks: Vec<&str> = t.split(|c: char| c.is_whitespace() || c == ',' || c == '=').filter(|s| !s.is_empty()).collect();
        let (mut total, mut saw) = (0usize, false);
        for w in toks.windows(2) {
            if matches!(w[1], "passed" | "failed" | "error" | "errors" | "xfailed" | "xpassed")
                && let Ok(n) = w[0].parse::<usize>()
            {
                total += n;
                saw = true;
            }
        }
        if saw { return Some(total); }
    }
    None
}

fn parse_executed_test_count(toolchain: &str, raw_output: &str) -> Option<usize> {
    match toolchain {
        "cargo" => {
            let (mut saw, mut total) = (false, 0usize);
            for rest in raw_output.lines().filter_map(|l| l.trim().strip_prefix("test result:")) {
                saw = true;
                for part in rest.split(';') {
                    let toks: Vec<&str> = part.split_whitespace().collect();
                    for w in toks.windows(2) {
                        if matches!(w[1], "passed" | "failed") {
                            total += w[0].parse::<usize>().unwrap_or(0);
                        }
                    }
                }
            }
            saw.then_some(total)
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
    let sum_lines = |skip_elapsed: bool| -> Option<usize> {
        let (mut saw, mut total) = (false, 0usize);
        for line in raw_output.lines() {
            if skip_elapsed && line.contains("Time elapsed:") { continue; }
            if let Some(idx) = line.find("Tests run:")
                && let Ok(n) = line[idx + 10..].trim().split([',', ' ']).next().unwrap_or("").trim().parse::<usize>()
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
        if t.contains("No tests were found") { return Some(0); }
        if t.contains("% tests passed")
            && let Some(idx) = t.find("out of ")
            && let Ok(n) = t[idx + 7..].split_whitespace().next().unwrap_or("").parse::<usize>()
        {
            return Some(n);
        }
    }
    None
}

fn plan_node_verify(snap_path: &Path, req: &VerifyRequest) -> VerifyPlan {
    let has_test_script = fs::read_to_string(snap_path.join("package.json")).ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .and_then(|v| v.get("scripts")?.get("test")?.as_str().map(str::to_string))
        .is_some_and(|s| !s.trim().is_empty() && !s.contains("no test specified"));
    let (cmd, rationale) = if has_test_script {
        ("npm test", "detected package.json scripts.test; running npm test with CI=true")
    } else {
        ("node --test", "detected package.json without custom scripts.test; running built-in `node --test`")
    };
    let mut plan = VerifyPlan::simple("node", vec![cmd.into()], rationale);
    if req.scope == VerifyScope::Affected {
        plan.uncovered_scope.push(format!("node toolchain ran full `{cmd}` (no isolated test mapping)"));
    }
    plan
}

struct VerifyPlan {
    toolchain: String,
    commands: Vec<String>,
    fallback_commands: Vec<String>,
    selection_rationale: String,
    uncovered_scope: Vec<String>,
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
            selection_rationale: rationale.into(),
            uncovered_scope: vec![],
        }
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

fn pkg_has_any_doctest_source(pkg_dir: &Path, lib_src_rel: Option<&str>) -> bool {
    fn dir_has_doctest(dir: &Path, budget: &mut usize) -> bool {
        if *budget == 0 { return true; }
        let Ok(rd) = fs::read_dir(dir) else { return false };
        for entry in rd.flatten() {
            if *budget == 0 { return true; }
            let name = entry.file_name();
            let name_s = name.to_string_lossy();
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_dir() {
                if !matches!(name_s.as_ref(), "target" | "tests" | "benches" | "examples" | ".git" | "node_modules")
                    && dir_has_doctest(&entry.path(), budget)
                {
                    return true;
                }
            } else if ft.is_file() && name_s.ends_with(".rs") {
                *budget = budget.saturating_sub(1);
                let Ok(bytes) = fs::read(entry.path()) else { return true };
                let Ok(text) = std::str::from_utf8(&bytes) else { return true };
                if text.contains("#[doc") || (text.contains("```") && ["///", "//!", "/**", "/*!"].iter().any(|p| text.contains(p))) {
                    return true;
                }
            }
        }
        false
    }
    let scan_root = lib_src_rel
        .and_then(|rel| Path::new(rel).parent()).filter(|p| !p.as_os_str().is_empty()).map(|p| pkg_dir.join(p))
        .unwrap_or_else(|| { let src = pkg_dir.join("src"); if src.is_dir() { src } else { pkg_dir.to_path_buf() } });
    let mut file_budget = 256usize;
    dir_has_doctest(&scan_root, &mut file_budget)
}

fn build_cargo_metadata_sandbox_and_cmd(
    orig_root: &Path, snap_path: &Path, scratch_path: &Path, request: &VerifyRequest,
) -> Result<(SandboxSpec, PathBuf, PathBuf, String)> {
    let canon_orig = fs::canonicalize(orig_root).unwrap_or_else(|_| orig_root.to_path_buf());
    let canon_snap = fs::canonicalize(snap_path).unwrap_or_else(|_| snap_path.to_path_buf());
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
        (snap_path.to_path_buf(), scratch_path.to_path_buf(), "cargo metadata --no-deps --format-version 1 --offline --locked".into())
    };
    let repo = discover_repo(orig_root);
    let mut spec = build_sandbox_spec_with_network(
        orig_root, &repo.common_dir, &effective_snap, &effective_target, "metadata",
        request.allow_network || resolve_user_verify_allow_network(), request.client_env.get("HOME").map(String::as_str),
    );
    #[cfg(target_os = "macos")]
    if same_root && let Some(ref mut profile) = spec.seatbelt_profile {
        let homes = collect_macos_home_variants(request.client_env.get("HOME").map(String::as_str));
        if !homes.iter().any(|h| *h == orig_root || *h == canon_orig) {
            let mut ro = String::new();
            for v in path_raw_and_canon(orig_root) {
                for hp in &homes { append_ancestor_metadata_allows(&mut ro, &v, hp); }
                ro.push_str(&format!("(allow file-read* (subpath \"{}\")) ", escape_sbpl_string(&v)));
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

fn cargo_structure_fingerprint(snap_path: &Path) -> String {
    let mut manifests = BTreeMap::new();
    let mut rs_paths = BTreeSet::new();
    for entry in build_verify_snapshot_walker(snap_path).build().flatten() {
        let src = entry.path();
        if src == snap_path || !entry.file_type().is_some_and(|ft| ft.is_file()) { continue; }
        let Ok(rel) = src.strip_prefix(snap_path) else { continue };
        let rel_norm = rel.to_string_lossy().replace('\\', "/");
        let fname = entry.file_name().to_string_lossy();
        if matches!(fname.as_ref(), "Cargo.toml" | "Cargo.lock")
            || rel_norm.starts_with(".cargo/")
            || rel_norm.contains("/.cargo/")
        {
            manifests.insert(rel_norm, blake3::hash(&fs::read(src).unwrap_or_default()));
        } else if rel_norm.ends_with(".rs") {
            rs_paths.insert(rel_norm);
        }
    }
    let mut h = blake3::Hasher::new();
    for (rel, digest) in manifests {
        h.update(b"m:"); h.update(rel.as_bytes()); h.update(&[0]); h.update(digest.as_bytes());
    }
    for rel in rs_paths {
        h.update(b"r:"); h.update(rel.as_bytes()); h.update(&[0]);
    }
    h.finalize().to_hex().to_string()
}

fn materialize_cargo_pkgs(canon_snap_prefix: &Path, cached: &[CachedCargoPkgMeta]) -> Vec<CargoPkgMeta> {
    cached.iter().map(|c| {
        let pkg_dir = if c.rel_dir.is_empty() { canon_snap_prefix.to_path_buf() } else { canon_snap_prefix.join(&c.rel_dir) };
        let integration_tests = c.integration_test_rels.iter().map(|(n, r)| (n.clone(), pkg_dir.join(r))).collect();
        let has_doctests = c.doctest_enabled && pkg_has_any_doctest_source(&pkg_dir, c.lib_src_rel.as_deref());
        CargoPkgMeta {
            name: c.name.clone(), pkg_dir, rel_dir: c.rel_dir.clone(), has_lib: c.has_lib,
            lib_src_rel: c.lib_src_rel.clone(), has_doctests, has_other_targets: c.has_other_targets,
            bins: c.bins.clone(), integration_tests, deps: c.deps.clone(),
        }
    }).collect()
}

fn discover_cargo_workspace_packages(orig_root: &Path, snap_path: &Path, request: &VerifyRequest) -> Vec<CargoPkgMeta> {
    let canon_orig = fs::canonicalize(orig_root).unwrap_or_else(|_| orig_root.to_path_buf());
    let canon_snap_prefix = fs::canonicalize(snap_path).unwrap_or_else(|_| snap_path.to_path_buf());
    let cache_key = (canon_orig, cargo_structure_fingerprint(&canon_snap_prefix));
    if let Some(hit) = cargo_meta_cache().lock().get(&cache_key).cloned() {
        return materialize_cargo_pkgs(&canon_snap_prefix, &hit);
    }
    let meta_out = std::thread::scope(|s| {
        s.spawn(|| -> Option<CommandRunResult> {
            let scratch = TempDirGuard::new("olem-cargo-meta").ok()?;
            let scratch_path = fs::canonicalize(scratch.path()).ok()?;
            let (spec, es, et, cmd) = build_cargo_metadata_sandbox_and_cmd(orig_root, snap_path, &scratch_path, request).ok()?;
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().ok()?;
            rt.block_on(execute_command_unqueued(&spec, &cmd, &es, &et, Duration::from_secs(10))).ok().filter(|o| o.passed)
        }).join().ok().flatten()
    });
    let Some(pkgs) = meta_out.and_then(|o| serde_json::from_slice::<Value>(&o.stdout).ok())
        .and_then(|j| j.get("packages")?.as_array().cloned()) else { return fallback_single_pkg_meta(snap_path); };
    let mut cached_result = Vec::new();
    for p in &pkgs {
        let Some(name) = p.get("name").and_then(Value::as_str) else { continue };
        let Some(raw_pkg_dir) = p.get("manifest_path").and_then(Value::as_str).and_then(|s| Path::new(s).parent()) else { continue };
        let pkg_dir = fs::canonicalize(raw_pkg_dir).unwrap_or_else(|_| raw_pkg_dir.to_path_buf());
        let rel_dir = pkg_dir.strip_prefix(&canon_snap_prefix).or_else(|_| pkg_dir.strip_prefix(snap_path))
            .map(|r| r.to_string_lossy().replace('\\', "/")).unwrap_or_default();
        let (mut has_lib, mut doctest_enabled, mut has_other_targets) = (false, false, false);
        let (mut lib_src_rel, mut bins, mut integration_test_rels) = (None, Vec::new(), Vec::new());
        for t in p.get("targets").and_then(Value::as_array).into_iter().flatten() {
            let t_name = t.get("name").and_then(Value::as_str).unwrap_or("");
            let src_path = t.get("src_path").and_then(Value::as_str).map(PathBuf::from).unwrap_or_default();
            let canon_src = fs::canonicalize(&src_path).unwrap_or(src_path);
            let kinds: Vec<&str> = t.get("kind").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).collect();
            if kinds.iter().any(|k| matches!(*k, "lib" | "rlib" | "proc-macro" | "cdylib" | "dylib")) {
                has_lib = true;
                if lib_src_rel.is_none() {
                    lib_src_rel = canon_src.strip_prefix(&pkg_dir).ok().map(|r| r.to_string_lossy().replace('\\', "/"));
                }
                if kinds.iter().any(|k| matches!(*k, "lib" | "rlib" | "proc-macro"))
                    && t.get("doctest").and_then(Value::as_bool).unwrap_or(true)
                {
                    doctest_enabled = true;
                }
            }
            if kinds.contains(&"bin") {
                let rel_src = canon_src.strip_prefix(&pkg_dir).map(|r| r.to_string_lossy().replace('\\', "/")).unwrap_or_else(|_| "src/main.rs".into());
                bins.push((t_name.into(), rel_src));
            }
            if kinds.contains(&"test") {
                let rel_test = canon_src.strip_prefix(&pkg_dir).map(|r| r.to_string_lossy().replace('\\', "/")).unwrap_or_else(|_| canon_src.to_string_lossy().into_owned());
                integration_test_rels.push((t_name.into(), rel_test));
            }
            if kinds.iter().any(|k| matches!(*k, "example" | "bench")) { has_other_targets = true; }
        }
        let deps = p.get("dependencies").and_then(Value::as_array).into_iter().flatten()
            .filter_map(|d| d.get("name").and_then(Value::as_str).map(str::to_string)).collect();
        cached_result.push(CachedCargoPkgMeta { name: name.into(), rel_dir, has_lib, lib_src_rel, doctest_enabled, has_other_targets, bins, integration_test_rels, deps });
    }
    if cached_result.is_empty() {
        return fallback_single_pkg_meta(snap_path);
    }
    {
        let mut cache = cargo_meta_cache().lock();
        if cache.len() >= 64 { cache.clear(); }
        cache.insert(cache_key, cached_result.clone());
    }
    materialize_cargo_pkgs(&canon_snap_prefix, &cached_result)
}

fn fallback_single_pkg_meta(snap_path: &Path) -> Vec<CargoPkgMeta> {
    let integration_tests = fs::read_dir(snap_path.join("tests")).into_iter().flatten().flatten()
        .filter_map(|e| {
            let p = e.path();
            if p.extension().and_then(|x| x.to_str()) != Some("rs") { return None; }
            let stem = p.file_stem().and_then(|s| s.to_str())?.to_string();
            Some((stem, p))
        }).collect();
    let mut explicit_lib = None;
    if let Ok(txt) = fs::read_to_string(snap_path.join("Cargo.toml")) {
        let mut in_lib = false;
        for line in txt.lines().map(|l| l.split('#').next().unwrap_or("").trim()) {
            if line.starts_with('[') && line.ends_with(']') { in_lib = line == "[lib]"; continue; }
            if in_lib && let Some((k, v)) = line.split_once('=') && k.trim() == "path" {
                let c = v.trim().trim_matches(['"', '\'']).replace('\\', "/");
                if !c.is_empty() { explicit_lib = Some(c); }
            }
        }
    }
    let lib_candidate = explicit_lib.unwrap_or_else(|| "src/lib.rs".into());
    let has_lib = snap_path.join(&lib_candidate).exists();
    vec![CargoPkgMeta {
        name: String::new(), pkg_dir: snap_path.to_path_buf(), rel_dir: String::new(), has_lib,
        lib_src_rel: has_lib.then_some(lib_candidate), has_doctests: has_lib,
        has_other_targets: snap_path.join("examples").is_dir() || snap_path.join("benches").is_dir(),
        bins: if snap_path.join("src/main.rs").exists() { vec![("main".into(), "src/main.rs".into())] } else { Vec::new() },
        integration_tests, deps: BTreeSet::new(),
    }]
}

fn module_reexported_in_entry(pkg_dir: &Path, lib_src_rel: Option<&str>, mod_segments: &[String]) -> bool {
    let Some(first_seg) = mod_segments.first() else { return false };
    let entry_file = pkg_dir.join(lib_src_rel.unwrap_or("src/lib.rs"));
    let mut cur = entry_file.parent().map(Path::to_path_buf).unwrap_or_else(|| pkg_dir.join("src"));
    let mut candidates = vec![entry_file];
    for seg in mod_segments.iter().take(mod_segments.len().saturating_sub(1)) {
        cur = cur.join(seg);
        candidates.extend([cur.join("mod.rs"), cur.with_extension("rs")]);
    }
    candidates.into_iter().filter_map(|p| fs::read_to_string(p).ok()).any(|src| {
        src.lines().map(str::trim).any(|t| {
            !t.starts_with("//")
                && (t.contains("pub use ") || t.contains("pub(crate) use "))
                && (t.contains(first_seg) || t.contains('*'))
        })
    })
}

fn extract_file_symbol_identifiers(abs_file: &Path) -> BTreeSet<String> {
    let Ok(bytes) = fs::read(abs_file) else { return BTreeSet::new() };
    extract_outline("", GrammarId::Rust, &DecodedFile::from_bytes(&bytes).text).symbols.into_iter()
        .filter(|s| s.kind != "impl")
        .filter_map(|s| s.name.rsplit("::").next().filter(|n| n.len() >= 2 && *n != "tests" && *n != "new").map(str::to_string))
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
            let flags: Vec<String> = doc_pkgs.iter().filter(|p| !p.name.is_empty()).map(|p| format!("-p {}", p.name)).collect();
            cmds.push(if flags.is_empty() { "cargo test --doc".into() } else { format!("cargo test {} --doc", flags.join(" ")) });
        }
    }
    cmds
}

fn minimal_cargo_filters(filters: &BTreeSet<String>) -> BTreeSet<String> {
    filters.iter().filter(|f| !filters.iter().any(|o| o != *f && f.contains(o.as_str()))).cloned().collect()
}

struct CargoTargetSelection { lib_filters: BTreeSet<String>, bins: BTreeSet<String>, tests: BTreeSet<String> }

fn cargo_plan_arg(arg: &str) -> String {
    if !arg.is_empty() && arg.bytes().all(|b| b.is_ascii_alphanumeric() || b"_:-".contains(&b)) { arg.into() } else { dap::quote_shell_arg(arg) }
}

impl CargoTargetSelection {
    fn commands(&self, pkg_flag: &str) -> Vec<String> {
        let mut commands = Vec::new();
        let minimal_lib = minimal_cargo_filters(&self.lib_filters);
        match minimal_lib.len() {
            0 => {}
            1 => commands.push(format!("cargo test{pkg_flag} --lib {}", cargo_plan_arg(minimal_lib.iter().next().unwrap()))),
            _ => commands.push(format!("cargo test{pkg_flag} --lib -- {}", minimal_lib.iter().map(|f| cargo_plan_arg(f)).collect::<Vec<_>>().join(" "))),
        }
        let flags: Vec<String> = self.bins.iter().map(|b| format!("--bin {}", cargo_plan_arg(b)))
            .chain(self.tests.iter().map(|t| format!("--test {}", cargo_plan_arg(t)))).collect();
        if !flags.is_empty() { commands.push(format!("cargo test{pkg_flag} {}", flags.join(" "))); }
        commands
    }
}

fn plan_cargo_verify(orig_root: &Path, snap_path: &Path, req: &VerifyRequest) -> VerifyPlan {
    let pkgs = discover_cargo_workspace_packages(orig_root, snap_path, req);
    if pkgs.iter().all(|p| p.name.is_empty()) && fs::read_to_string(snap_path.join("Cargo.toml")).is_ok_and(|s| s.contains("[workspace]")) {
        return VerifyPlan::simple("cargo", vec!["cargo test --workspace --all-targets --no-fail-fast".into(), "cargo test --workspace --doc".into()],
            "offline metadata unavailable; conservatively verify workspace including doctests");
    }
    if req.scope == VerifyScope::Full {
        return VerifyPlan::simple("cargo", workspace_full_cargo_commands(&pkgs), "full verification scope requested (including enabled doctests)");
    }
    let changed: Vec<String> = if !req.changed_files.is_empty() {
        req.changed_files.iter().map(|p| p.replace('\\', "/")).collect()
    } else {
        detect_git_changed_files(orig_root)
    };
    if changed.is_empty() {
        return VerifyPlan::simple("cargo", workspace_full_cargo_commands(&pkgs), "no changed files detected; running full workspace test suite (including enabled doctests)");
    }
    let has_root_pkg = pkgs.iter().any(|p| p.rel_dir.is_empty());
    if changed.iter().any(|p| p == "Cargo.lock" || p.starts_with(".cargo/") || (p == "Cargo.toml" && (!has_root_pkg || pkgs.len() > 1))) {
        return VerifyPlan::simple("cargo", workspace_full_cargo_commands(&pkgs),
            format!("workspace manifest/config modified ({}); escalated to full workspace suite", changed.join(", ")));
    }

    let (mut pkg_changes, mut unmapped_files): (BTreeMap<usize, Vec<String>>, Vec<String>) = (BTreeMap::new(), Vec::new());
    for file in &changed {
        let best = pkgs.iter().enumerate().filter_map(|(idx, pkg)| {
            if pkg.rel_dir.is_empty() { Some((idx, 0)) }
            else if file == &pkg.rel_dir || file.strip_prefix(&pkg.rel_dir).is_some_and(|r| r.starts_with('/')) { Some((idx, pkg.rel_dir.len())) }
            else { None }
        }).max_by_key(|&(_, len)| len);
        if let Some((idx, _)) = best {
            let rel = if pkgs[idx].rel_dir.is_empty() { file.clone() }
            else { file.strip_prefix(&pkgs[idx].rel_dir).unwrap_or(file).trim_start_matches('/').into() };
            pkg_changes.entry(idx).or_default().push(rel);
        } else {
            unmapped_files.push(file.clone());
        }
    }
    if pkg_changes.is_empty() {
        return VerifyPlan::simple("cargo", workspace_full_cargo_commands(&pkgs),
            format!("changed files ({}) outside isolated package scopes; running full workspace suite", unmapped_files.join(", ")));
    }

    let (mut commands, mut fallback_commands, mut uncovered, mut rationale_parts) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let mut rev_adj: HashMap<&str, Vec<usize>> = HashMap::new();
    for (idx, pkg) in pkgs.iter().enumerate() {
        for dep_name in &pkg.deps { rev_adj.entry(dep_name.as_str()).or_default().push(idx); }
    }
    let (mut reverse_dep_pkgs, mut bfs, mut visited) = (BTreeSet::new(), VecDeque::new(), BTreeSet::new());
    for &idx in pkg_changes.keys() {
        if !pkgs[idx].name.is_empty() && pkgs[idx].has_lib && visited.insert(idx) { bfs.push_back(idx); }
    }
    while let Some(cur) = bfs.pop_front() {
        for &dep in rev_adj.get(pkgs[cur].name.as_str()).into_iter().flatten() {
            if !pkg_changes.contains_key(&dep) { reverse_dep_pkgs.insert(dep); }
            if pkgs[dep].has_lib && visited.insert(dep) { bfs.push_back(dep); }
        }
    }

    let push_pkg_full = |out: &mut Vec<String>, pf: &str, has_doc: bool| {
        out.push(format!("cargo test{pf} --all-targets --no-fail-fast"));
        if has_doc { out.push(format!("cargo test{pf} --doc")); }
    };
    for (&pkg_idx, rel_files) in &pkg_changes {
        let pkg = &pkgs[pkg_idx];
        let pkg_flag = if pkg.name.is_empty() { String::new() } else { format!(" -p {}", pkg.name) };
        let pkg_label = if pkg.name.is_empty() { "<root>" } else { pkg.name.as_str() };
        if rel_files.iter().any(|p| {
            matches!(p.as_str(), "Cargo.toml" | "build.rs" | "src/lib.rs" | "src/types.rs" | "src/models.rs")
                || pkg.lib_src_rel.as_deref() == Some(p.as_str())
                || p.ends_with("/types.rs") || p.ends_with("/models.rs")
        }) {
            push_pkg_full(&mut commands, &pkg_flag, pkg.has_doctests);
            rationale_parts.push(format!("{pkg_label}: full package (--all-targets)"));
            continue;
        }
        let (mut lib_filters, mut selected_bins, mut selected_int_tests) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
        let (mut candidate_symbols, mut module_stems, mut any_reexported, mut has_unclassified) = (BTreeSet::new(), BTreeSet::new(), false, false);
        let lib_dir_prefix = pkg.lib_src_rel.as_deref().map(|lr| lr.rsplit_once('/').map(|(d, _)| format!("{d}/")).unwrap_or_default());
        for rel in rel_files {
            if let Some(rest) = rel.strip_prefix("tests/") {
                let seg = rest.split('/').next().unwrap_or(rest);
                selected_int_tests.insert(Path::new(seg).file_stem().and_then(|s| s.to_str()).unwrap_or(seg).into());
                continue;
            }
            if let Some((bin_name, _)) = pkg.bins.iter().find(|(_, b_rel)| b_rel == rel) {
                selected_bins.insert(bin_name.clone());
                candidate_symbols.extend(extract_file_symbol_identifiers(&pkg.pkg_dir.join(rel)));
                continue;
            }
            if rel == "src/main.rs" {
                if let Some((b_name, _)) = pkg.bins.first() { selected_bins.insert(b_name.clone()); } else { has_unclassified = true; }
                continue;
            }
            let stripped_rs = lib_dir_prefix.as_deref()
                .and_then(|pref| if pref.is_empty() { Some(rel.as_str()) } else { rel.strip_prefix(pref) })
                .or_else(|| rel.strip_prefix("src/")).and_then(|s| s.strip_suffix(".rs"));
            if let Some(src_sub) = stripped_rs {
                let mut segs: Vec<String> = src_sub.split('/').filter(|s| !s.is_empty()).map(str::to_string).collect();
                if segs.last().map(String::as_str) == Some("mod") { segs.pop(); }
                if segs.is_empty() { has_unclassified = true; } else {
                    if let Some(last) = segs.last() { module_stems.insert(last.clone()); }
                    lib_filters.insert(segs.join("::"));
                    if module_reexported_in_entry(&pkg.pkg_dir, pkg.lib_src_rel.as_deref(), &segs) { any_reexported = true; }
                    candidate_symbols.extend(extract_file_symbol_identifiers(&pkg.pkg_dir.join(rel)));
                }
            } else { has_unclassified = true; }
        }
        if has_unclassified || (lib_filters.is_empty() && selected_bins.is_empty() && selected_int_tests.is_empty()) {
            push_pkg_full(&mut commands, &pkg_flag, pkg.has_doctests);
            rationale_parts.push(format!("{pkg_label}: fallback full package (--all-targets)"));
            continue;
        }
        for (test_name, test_abs_path) in &pkg.integration_tests {
            if any_reexported || fs::read_to_string(test_abs_path).is_ok_and(|src| {
                module_stems.iter().any(|s| src.contains(s)) || candidate_symbols.iter().any(|s| src.contains(s))
            }) {
                selected_int_tests.insert(test_name.clone());
            }
        }
        lib_filters = minimal_cargo_filters(&lib_filters);
        if !pkg.has_lib && !lib_filters.is_empty() {
            selected_bins.extend(pkg.bins.iter().map(|(b, _)| b.clone()));
        }
        let selection = CargoTargetSelection {
            lib_filters: if pkg.has_lib { lib_filters.clone() } else { BTreeSet::new() },
            bins: selected_bins.clone(), tests: selected_int_tests.clone(),
        };
        if selection.lib_filters.len() + usize::from(!selection.bins.is_empty() || !selection.tests.is_empty()) >= 4 {
            push_pkg_full(&mut commands, &pkg_flag, pkg.has_doctests);
            rationale_parts.push(format!("{pkg_label}: batched full package (fragment threshold)"));
            continue;
        }
        let all_covered = !pkg.has_other_targets && (!pkg.has_lib || !selection.lib_filters.is_empty())
            && selection.bins.len() == pkg.bins.len() && selection.tests.len() == pkg.integration_tests.len();
        commands.extend(selection.commands(&pkg_flag));
        if !all_covered { commands.push(format!("cargo check{pkg_flag} --all-targets")); }
        push_pkg_full(&mut fallback_commands, &pkg_flag, pkg.has_doctests);
        let prefix = if pkg.rel_dir.is_empty() { String::new() } else { format!("{}/", pkg.rel_dir) };
        for (test_name, _) in &pkg.integration_tests {
            if !selected_int_tests.contains(test_name) { uncovered.push(format!("integration test `{prefix}tests/{test_name}.rs`")); }
        }
        let lf_s = lib_filters.iter().cloned().collect::<Vec<_>>().join(", ");
        uncovered.push(format!("unrelated unit/doc tests in package `{pkg_label}` outside [{lf_s}] (run scope=\"full\" for complete coverage)"));
        rationale_parts.push(format!(
            "{pkg_label}: lib=[{lf_s}], bins=[{}], int_tests=[{}]{}",
            selected_bins.into_iter().collect::<Vec<_>>().join(", "),
            selected_int_tests.into_iter().collect::<Vec<_>>().join(", "),
            if any_reexported { " (re-exported via parent/root)" } else { "" }
        ));
    }

    let rev_dep_list: Vec<&CargoPkgMeta> = reverse_dep_pkgs.into_iter()
        .filter(|i| !pkg_changes.contains_key(i)).map(|i| &pkgs[i]).filter(|p| !p.name.is_empty()).collect();
    if !rev_dep_list.is_empty() {
        let p_flags: Vec<String> = rev_dep_list.iter().map(|p| format!("-p {}", p.name)).collect();
        commands.push(format!("cargo test {} --all-targets --no-fail-fast", p_flags.join(" ")));
        let doc_flags: Vec<String> = rev_dep_list.iter().filter(|p| p.has_doctests).map(|p| format!("-p {}", p.name)).collect();
        if !doc_flags.is_empty() { commands.push(format!("cargo test {} --doc", doc_flags.join(" "))); }
        rationale_parts.push(format!("transitive reverse-dependents: [{}]", rev_dep_list.iter().map(|p| p.name.as_str()).collect::<Vec<_>>().join(", ")));
    }
    let mut seen = BTreeSet::new();
    commands.retain(|c| seen.insert(c.clone()));
    VerifyPlan {
        toolchain: "cargo".into(), commands, fallback_commands, uncovered_scope: uncovered,
        selection_rationale: format!("selected affected targets from [{}]: {}", changed.join(", "), rationale_parts.join("; ")),
    }
}

fn detect_git_changed_files(root: &Path) -> Vec<String> {
    let Ok(out) = Command::new("git").args(["status", "--porcelain"]).current_dir(root).output() else { return vec![] };
    if !out.status.success() { return vec![]; }
    String::from_utf8_lossy(&out.stdout).lines().filter(|l| l.len() > 3).map(|l| l[3..].trim().into()).collect()
}

fn hash_file_streaming(path: &Path) -> Result<String> {
    let mut f = fs::File::open(path).with_context(|| format!("failed to open '{}' for hashing", path.display()))?;
    let (mut hasher, mut buf) = (blake3::Hasher::new(), [0u8; 65536]);
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 { break; }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn is_critical_verify_path(rel_norm: &str, explicit_expected_paths: &[String]) -> bool {
    explicit_expected_paths.iter().any(|p| p.replace('\\', "/") == rel_norm)
        || matches!(rel_norm, "Cargo.toml" | "Cargo.lock" | "package.json" | "pyproject.toml" | "go.mod" | "Makefile")
        || ["src/", "crates/", "tests/", "benches/", "examples/", "lib/", "pkg/", "cmd/", "app/"].iter().any(|p| rel_norm.starts_with(p))
}

fn is_permission_denied_err(err: &anyhow::Error) -> bool {
    err.chain().any(|e| e.downcast_ref::<std::io::Error>().is_some_and(|i| i.kind() == std::io::ErrorKind::PermissionDenied))
        || { let m = err.to_string().to_ascii_lowercase(); m.contains("permission denied") || m.contains("os error 13") }
}

fn file_mode_fingerprint(path: &Path) -> Result<u32> {
    Ok(file_mode_from_meta(&fs::symlink_metadata(path).with_context(|| format!("failed to stat '{}' for mode fingerprint", path.display()))?))
}

fn file_mode_from_meta(meta: &fs::Metadata) -> u32 {
    #[cfg(unix)]
    { use std::os::unix::fs::PermissionsExt; meta.permissions().mode() & 0o7777 }
    #[cfg(not(unix))]
    { u32::from(meta.permissions().readonly()) }
}

fn record_ancestor_dir_modes(canon_root: &Path, rel_norm: &str, dir_modes: &mut BTreeMap<String, u32>) {
    let mut cur = rel_norm;
    while let Some((parent, _)) = cur.rsplit_once('/') {
        if parent.is_empty() { break; }
        if !dir_modes.contains_key(parent) && let Ok(mode) = file_mode_fingerprint(&canon_root.join(parent)) {
            dir_modes.insert(parent.into(), mode);
        }
        cur = parent;
    }
}

fn compute_manifest_snapshot_id(
    file_hashes: &BTreeMap<String, String>, file_modes: &BTreeMap<String, u32>,
    dir_modes: &BTreeMap<String, u32>, symlink_targets: &BTreeMap<String, String>,
) -> String {
    let mut h = blake3::Hasher::new();
    for (rel, hash) in file_hashes {
        h.update(rel.as_bytes()); h.update(&[0]); h.update(hash.as_bytes()); h.update(&[0]);
        h.update(b"mode:"); h.update(&file_modes.get(rel).copied().unwrap_or(0).to_le_bytes()); h.update(&[0]);
    }
    for (rel, mode) in dir_modes {
        h.update(b"dir:"); h.update(rel.as_bytes()); h.update(&[0]); h.update(&mode.to_le_bytes()); h.update(&[0]);
    }
    for (rel, target) in symlink_targets {
        h.update(b"sym:"); h.update(rel.as_bytes()); h.update(&[0]); h.update(target.as_bytes()); h.update(&[0]);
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
            tree.lookup_entry_by_path(rel_norm).ok().flatten().map(|_| ())
        })
        .is_some()
}

fn build_verify_snapshot_walker(canon_root: &Path) -> WalkBuilder {
    let root_buf = canon_root.to_path_buf();
    let tracked_cache: Arc<olem_proto::Lock<HashMap<String, bool>>> =
        Arc::new(olem_proto::Lock::new(HashMap::new()));
    let mut walker = WalkBuilder::new(canon_root);
    walker
        .hidden(false)
        .require_git(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .filter_entry(move |entry| {
            let name = entry.file_name().to_string_lossy();
            let is_dir = entry.file_type().is_some_and(|ft| ft.is_dir());
            if matches!(
                name.as_ref(),
                ".git" | "target" | "node_modules" | ".olem-data" | ".agents" | ".claude"
            ) || is_olem_transient_staging_file(name.as_ref(), is_dir)
            {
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

type FileStamp = (i64, u32, u64, u64);

fn file_stamp_from_meta(meta: &fs::Metadata) -> FileStamp {
    let (secs, nanos, len) = metadata_mtime_tuple(meta).unwrap_or((0, 0, meta.len()));
    #[cfg(unix)]
    let ino = { use std::os::unix::fs::MetadataExt; meta.ino() };
    #[cfg(not(unix))]
    let ino = 0u64;
    (secs, nanos, len, ino)
}

fn collect_worktree_stamps(canon_root: &Path, explicit_expected_paths: &[String]) -> HashMap<String, FileStamp> {
    let mut stamps = HashMap::new();
    for entry in build_verify_snapshot_walker(canon_root).build().flatten() {
        let src = entry.path();
        if src == canon_root || !entry.file_type().is_some_and(|ft| ft.is_file()) { continue; }
        if let Ok(rel) = src.strip_prefix(canon_root) && let Ok(meta) = fs::symlink_metadata(src) {
            stamps.insert(rel.to_string_lossy().replace('\\', "/"), file_stamp_from_meta(&meta));
        }
    }
    for rel_str in explicit_expected_paths {
        let norm = rel_str.replace('\\', "/");
        if !stamps.contains_key(&norm)
            && let Ok(meta) = fs::symlink_metadata(canon_root.join(&norm))
            && meta.file_type().is_file()
        {
            stamps.insert(norm, file_stamp_from_meta(&meta));
        }
    }
    stamps
}

fn first_worktree_stamp_drift(pre: &HashMap<String, FileStamp>, post: &HashMap<String, FileStamp>) -> Option<String> {
    post.iter().find(|(k, v)| pre.get(*k) != Some(*v)).map(|(k, _)| k.clone())
        .or_else(|| pre.keys().find(|k| !post.contains_key(*k)).cloned())
}

pub fn compute_input_snapshot_id(source_root: &Path, explicit_expected_paths: &[String]) -> Result<String> {
    let canon_root = fs::canonicalize(source_root).unwrap_or_else(|_| source_root.to_path_buf());
    let (mut file_hashes, mut file_modes, mut dir_modes, mut symlink_targets) = (BTreeMap::new(), BTreeMap::new(), BTreeMap::new(), BTreeMap::new());
    for entry in build_verify_snapshot_walker(&canon_root).build().flatten() {
        let src = entry.path();
        if src == canon_root { continue; }
        let (Ok(rel), Some(ft)) = (src.strip_prefix(&canon_root), entry.file_type()) else { continue };
        let rel_norm = rel.to_string_lossy().replace('\\', "/");
        if ft.is_dir() {
            match file_mode_fingerprint(src) {
                Ok(mode) => { dir_modes.insert(rel_norm, mode); }
                Err(e) if is_permission_denied_err(&e) && !is_critical_verify_path(&rel_norm, explicit_expected_paths) => {}
                Err(e) => return Err(e),
            }
        } else if ft.is_symlink() {
            if let Ok(t) = fs::read_link(src) { symlink_targets.insert(rel_norm, t.to_string_lossy().into_owned()); }
        } else if ft.is_file() {
            match hash_file_streaming(src).and_then(|h| Ok((h, file_mode_fingerprint(src)?))) {
                Ok((h, m)) => { file_modes.insert(rel_norm.clone(), m); file_hashes.insert(rel_norm, h); }
                Err(e) if is_permission_denied_err(&e) && !is_critical_verify_path(&rel_norm, explicit_expected_paths) => {}
                Err(e) => return Err(e),
            }
        }
    }
    for rel_str in explicit_expected_paths {
        let norm = rel_str.replace('\\', "/");
        if file_hashes.contains_key(&norm) { continue; }
        if let Ok(c) = fs::canonicalize(canon_root.join(&norm)) && c.starts_with(&canon_root) && c.is_file() && !is_sensitive_path(&c) {
            let (h, m) = (hash_file_streaming(&c)?, file_mode_fingerprint(&c)?);
            record_ancestor_dir_modes(&canon_root, &norm, &mut dir_modes);
            file_modes.insert(norm.clone(), m);
            file_hashes.insert(norm, h);
        }
    }
    Ok(compute_manifest_snapshot_id(&file_hashes, &file_modes, &dir_modes, &symlink_targets))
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
    let Ok(meta) = fs::symlink_metadata(path) else { return };
    if meta.file_type().is_dir() {
        #[cfg(unix)]
        { use std::os::unix::fs::PermissionsExt; let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700)); }
        let _ = fs::remove_dir_all(path);
    } else {
        #[cfg(windows)]
        {
            let mut perms = meta.permissions();
            if perms.readonly() { #[allow(clippy::permissions_set_readonly_false)] perms.set_readonly(false); let _ = fs::set_permissions(path, perms); }
        }
        let _ = fs::remove_file(path);
    }
}

fn make_tree_writable_for_remove(dir: &Path) {
    #[cfg(unix)]
    { use std::os::unix::fs::PermissionsExt; let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700)); }
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_dir() { make_tree_writable_for_remove(&entry.path()); }
        #[cfg(windows)]
        if !ft.is_dir() && let Ok(m) = entry.metadata() {
            let mut perms = m.permissions();
            if perms.readonly() { #[allow(clippy::permissions_set_readonly_false)] perms.set_readonly(false); let _ = fs::set_permissions(entry.path(), perms); }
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
        anyhow::ensure!(Instant::now() < self.deadline, "node_modules seeding deadline exceeded");
        self.entries_seen = self.entries_seen.saturating_add(1);
        anyhow::ensure!(self.entries_seen <= self.max_entries, "node_modules exceeds max entry cap ({})", self.max_entries);
        self.bytes_seen = self.bytes_seen.saturating_add(bytes);
        anyhow::ensure!(self.bytes_seen <= self.max_bytes, "node_modules exceeds max byte cap ({})", self.max_bytes);
        Ok(())
    }
}

fn stamp_node_modules_entry(hasher: &mut blake3::Hasher, label: &str, path: &Path) {
    let Ok(meta) = fs::symlink_metadata(path) else { return };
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
        if pkg_json.is_file() && let Ok(h) = hash_file_streaming(&pkg_json) {
            hasher.update(b"pkg:");
            hasher.update(h.as_bytes());
        }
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
    hasher.update(&[0]);
}

fn compute_node_dep_key(canon_root: &Path) -> Option<String> {
    let pkg_json = canon_root.join("package.json");
    let nm_dir = canon_root.join("node_modules");
    if !pkg_json.is_file() || !nm_dir.is_dir() {
        return None;
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"olem-node-deps-v2\0");
    hasher.update(std::env::consts::OS.as_bytes());
    hasher.update(&[0]);
    hasher.update(std::env::consts::ARCH.as_bytes());
    hasher.update(&[0]);

    for name in NODE_DEP_MANIFEST_FILES {
        hasher.update(b"manifest:");
        hasher.update(name.as_bytes());
        hasher.update(&[0]);
        let p = canon_root.join(name);
        if p.is_file() && let Ok(h) = hash_file_streaming(&p) {
            hasher.update(b"present:");
            hasher.update(h.as_bytes());
        } else {
            hasher.update(b"absent");
        }
        hasher.update(&[0]);
    }

    let nm_pkg_lock = nm_dir.join(".package-lock.json");
    if nm_pkg_lock.is_file() && let Ok(h) = hash_file_streaming(&nm_pkg_lock) {
        hasher.update(b"nm-lock:");
        hasher.update(h.as_bytes());
        hasher.update(&[0]);
    } else if let Ok(rd) = fs::read_dir(&nm_dir) {
        let mut top_entries: Vec<(String, PathBuf)> = rd
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().to_string();
                (name != NODE_DEP_KEY_FILE).then(|| (name, e.path()))
            })
            .collect();
        top_entries.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, path) in top_entries {
            if name.starts_with('@') && path.is_dir() {
                if let Ok(scope_rd) = fs::read_dir(&path) {
                    let mut scoped: Vec<(String, PathBuf)> = scope_rd
                        .flatten()
                        .map(|e| (format!("{}/{}", name, e.file_name().to_string_lossy()), e.path()))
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
    let Ok(meta) = fs::symlink_metadata(&nm_dir) else { return false };
    if !meta.file_type().is_dir() {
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
            Component::ParentDir => { out.pop(); }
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
    let Some(parent) = src_link.parent() else { return false };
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
        if !(canon_target.starts_with(&canon_nm) || canon_target.starts_with(canon_workspace))
            || is_sensitive_path(&canon_target)
        {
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
            if name == NODE_DEP_KEY_FILE { continue; }
            let (src_p, dst_p) = (entry.path(), cur_dst.join(&name));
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
                    { let _ = std::os::unix::fs::symlink(&link_target, &dst_p); }
                    #[cfg(windows)]
                    {
                        let sym_res = if src_p.is_dir() { std::os::windows::fs::symlink_dir(&link_target, &dst_p) }
                        else { std::os::windows::fs::symlink_file(&link_target, &dst_p) };
                        if sym_res.is_err()
                            && let Ok(ct) = fs::canonicalize(&src_p)
                            && ct.is_file() && !is_sensitive_path(&ct)
                        {
                            let len = fs::metadata(&ct).map(|m| m.len()).unwrap_or(0);
                            budget.record_entry(len)?;
                            let _ = clone_or_copy_file(&ct, &dst_p);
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
    if let Ok(meta) = fs::symlink_metadata(snap_nm) {
        if meta.file_type().is_dir() {
            make_tree_writable_for_remove(snap_nm);
            let _ = fs::remove_dir_all(snap_nm);
        } else {
            remove_path_any(snap_nm);
        }
    }
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        if let (Ok(c_src), Ok(c_dst)) = (
            CString::new(cached_nm.as_os_str().as_bytes()),
            CString::new(snap_nm.as_os_str().as_bytes()),
        ) {
            // SAFETY: Valid NUL-terminated paths; APFS directory clonefile creates an O(1) isolated CoW copy.
            if unsafe { libc::clonefile(c_src.as_ptr(), c_dst.as_ptr(), 0) } == 0 {
                return Ok(());
            }
        }
    }
    copy_node_modules_tree(cached_nm, snap_nm, canon_workspace, budget)
}

fn touch_node_deps_cache_meta(entry_dir: &Path, repo: &olem_proto::RepoIdentity) {
    write_cache_entry_meta(entry_dir, &VerifyCacheEntryMeta {
        worktree_root: repo.worktree_root.clone(),
        repo_id: repo.repo_id.clone(),
        worktree_id: repo.worktree_id.clone(),
        last_used_epoch_secs: current_epoch_secs(),
    });
}

fn seed_snapshot_node_modules(
    canon_root: &Path,
    snap_root: &Path,
    repo: &olem_proto::RepoIdentity,
    cache_base: &Path,
    dep_key: &str,
    budget: NodeDepsBudget,
) -> Result<()> {
    let node_deps_root = cache_base.join("node_deps");
    let entry_dir = node_deps_root.join(dep_key);
    let cached_nm = entry_dir.join("node_modules");
    let ready_file = entry_dir.join(NODE_DEP_READY_FILE);
    let snap_nm = snap_root.join("node_modules");

    if snapshot_node_modules_matches_key(snap_root, dep_key) {
        if entry_dir.is_dir() {
            touch_node_deps_cache_meta(&entry_dir, repo);
        }
        return Ok(());
    }

    fs::create_dir_all(&node_deps_root)?;

    let cache_is_ready = || {
        cached_nm.is_dir()
            && fs::read_to_string(&ready_file)
                .ok()
                .as_deref()
                .map(str::trim)
                == Some(dep_key)
    };

    // Fast path: shared lease on an already-ready cached dependency layer.
    if let Ok(Some(_shared_lease)) = try_cache_lease_inner(&entry_dir, false, true, false)
        && cache_is_ready()
    {
        touch_node_deps_cache_meta(&entry_dir, repo);
        let mut seed_budget = budget;
        clone_or_copy_node_modules_from_cache(&cached_nm, &snap_nm, canon_root, &mut seed_budget)?;
        fs::write(snap_nm.join(NODE_DEP_KEY_FILE), dep_key.as_bytes())?;
        return Ok(());
    }

    // Cache miss: populate `<cache_base>/node_deps/<dep_key>/node_modules` under exclusive lease.
    if let Ok(Some(_excl_lease)) = try_cache_lease_inner(&entry_dir, false, false, true) {
        fs::create_dir_all(&entry_dir)?;
        if !cache_is_ready() {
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
        }
        touch_node_deps_cache_meta(&entry_dir, repo);
        let mut seed_budget = budget;
        clone_or_copy_node_modules_from_cache(&cached_nm, &snap_nm, canon_root, &mut seed_budget)?;
        fs::write(snap_nm.join(NODE_DEP_KEY_FILE), dep_key.as_bytes())?;
        return Ok(());
    }

    // Contended cache fallback: seed isolated `snap_root/node_modules` directly with the same safety cap.
    if let Ok(meta) = fs::symlink_metadata(&snap_nm) {
        if meta.file_type().is_dir() {
            make_tree_writable_for_remove(&snap_nm);
            let _ = fs::remove_dir_all(&snap_nm);
        } else {
            remove_path_any(&snap_nm);
        }
    }
    let mut direct_budget = budget;
    copy_node_modules_tree(&canon_root.join("node_modules"), &snap_nm, canon_root, &mut direct_budget)?;
    fs::write(snap_nm.join(NODE_DEP_KEY_FILE), dep_key.as_bytes())?;
    Ok(())
}

/// Fallback when `node_modules` exceeds isolation budget/timeout: symlinks host `node_modules` read-only.
fn link_snapshot_node_modules(canon_root: &Path, snap_root: &Path) {
    let (host_nm, snap_nm) = (canon_root.join("node_modules"), snap_root.join("node_modules"));
    if !host_nm.exists() { remove_path_any(&snap_nm); return; }
    if fs::read_link(&snap_nm).ok().as_deref() == Some(host_nm.as_path()) { return; }
    remove_path_any(&snap_nm);
    #[cfg(unix)]
    { let _ = std::os::unix::fs::symlink(&host_nm, &snap_nm); }
    #[cfg(windows)]
    { let _ = std::os::windows::fs::symlink_dir(&host_nm, &snap_nm); }
}

fn prune_stale_snapshot_entries(
    work_dir: &Path, live_files: &BTreeMap<String, String>, live_dirs: &BTreeMap<String, u32>,
    live_symlinks: &BTreeMap<String, String>, preserve_node_dep_key: Option<&str>,
) {
    let mut stack = vec![work_dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        for entry in fs::read_dir(&cur).into_iter().flatten().flatten() {
            let p = entry.path();
            let (Ok(rel), Ok(ft)) = (p.strip_prefix(work_dir), entry.file_type()) else { continue };
            let rel_norm = rel.to_string_lossy().replace('\\', "/");
            if ft.is_dir() {
                if rel_norm == "node_modules"
                    && preserve_node_dep_key.is_some_and(|key| snapshot_node_modules_matches_key(work_dir, key))
                {
                    continue;
                }
                let prefix = format!("{rel_norm}/");
                let needed = live_dirs.contains_key(&rel_norm)
                    || live_files.range(prefix.clone()..).next().is_some_and(|(k, _)| k.starts_with(&prefix))
                    || live_symlinks.range(prefix.clone()..).next().is_some_and(|(k, _)| k.starts_with(&prefix));
                if needed { stack.push(p); } else { make_tree_writable_for_remove(&p); let _ = fs::remove_dir_all(&p); }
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

fn try_acquire_persistent_snapshot_slot(repo: &olem_proto::RepoIdentity, cache_root_override: Option<&Path>) -> Option<(PathBuf, PathBuf, CacheLease)> {
    let snapshots_root = cache_root_override.map(Path::to_path_buf).unwrap_or_else(olem_cache_root).join("snapshots");
    fs::create_dir_all(&snapshots_root).ok()?;
    let slot_root = snapshots_root.join(format!("{}-{}", &repo.repo_id[..12], &repo.worktree_id[..8]));
    prune_dead_worktree_entries(&snapshots_root, &slot_root, true);
    let lock = try_cache_lease(&slot_root, true).ok().flatten()?;
    fs::create_dir_all(&slot_root).ok()?;
    write_cache_entry_meta(&slot_root, &VerifyCacheEntryMeta {
        worktree_root: repo.worktree_root.clone(), repo_id: repo.repo_id.clone(),
        worktree_id: repo.worktree_id.clone(), last_used_epoch_secs: current_epoch_secs(),
    });
    let work_dir = slot_root.join("worktree");
    fs::create_dir_all(&work_dir).ok()?;
    Some((slot_root, work_dir, lock))
}

fn sync_one_snapshot_file(src: &Path, dst: &Path, now_secs: i64, prev_entry: Option<&ManifestFileEntry>) -> Result<(bool, bool, ManifestFileEntry, FileStamp)> {
    let src_meta = fs::symlink_metadata(src)?;
    let src_stamp = file_stamp_from_meta(&src_meta);
    let mode = file_mode_from_meta(&src_meta);
    let (src_secs, src_nanos, src_len) = metadata_mtime_tuple(&src_meta).unwrap_or((0, 0, src_meta.len()));
    if let Some(prev) = prev_entry
        && prev.len == src_len && prev.mode == mode
        && let Ok(dst_meta) = fs::symlink_metadata(dst) && dst_meta.file_type().is_file()
        && let Some((ds, dn, dl)) = metadata_mtime_tuple(&dst_meta)
        && ds == prev.dst_mtime_secs && dn == prev.dst_mtime_nanos && dl == src_len
    {
        if src_secs > 0 && now_secs.saturating_sub(2) > src_secs && prev.src_mtime_secs == src_secs && prev.src_mtime_nanos == src_nanos {
            return Ok((prev.was_cow, true, prev.clone(), src_stamp));
        }
        let fresh_hash = hash_file_streaming(src)?;
        if fresh_hash == prev.blake3_hash {
            return Ok((prev.was_cow, true, ManifestFileEntry {
                src_mtime_secs: src_secs, src_mtime_nanos: src_nanos, dst_mtime_secs: ds, dst_mtime_nanos: dn,
                len: src_len, mode, blake3_hash: fresh_hash, was_cow: prev.was_cow,
            }, src_stamp));
        }
    }
    if let Some(parent) = dst.parent() { fs::create_dir_all(parent)?; }
    remove_path_any(dst);
    let is_cow = clone_or_copy_file(src, dst)?;
    let hash = hash_file_streaming(dst)?;
    // Ensure dst_mtime strictly advances past prev.dst_mtime when a changed file had an older/equal mtime.
    if let Some(prev) = prev_entry {
        let (cs, cn, _) = metadata_mtime_tuple(&fs::symlink_metadata(dst)?).unwrap_or((src_secs, src_nanos, src_len));
        if (cs, cn) <= (prev.dst_mtime_secs, prev.dst_mtime_nanos) {
            let min_s = prev.dst_mtime_secs.max(now_secs).saturating_add(1);
            if min_s > 0 && let Ok(f) = fs::OpenOptions::new().write(true).open(dst) {
                let _ = f.set_modified(std::time::UNIX_EPOCH + Duration::from_secs(min_s as u64));
                let _ = fs::set_permissions(dst, src_meta.permissions());
            }
        }
    }
    let (dst_secs, dst_nanos, _) = metadata_mtime_tuple(&fs::symlink_metadata(dst)?).unwrap_or((src_secs, src_nanos, src_len));
    Ok((is_cow, false, ManifestFileEntry {
        src_mtime_secs: src_secs, src_mtime_nanos: src_nanos, dst_mtime_secs: dst_secs, dst_mtime_nanos: dst_nanos,
        len: src_len, mode, blake3_hash: hash, was_cow: is_cow,
    }, src_stamp))
}

#[cfg_attr(not(test), allow(dead_code))]
fn create_frozen_snapshot(source_root: &Path, explicit_expected_paths: &[String]) -> Result<FrozenSnapshot> {
    let canon_root = fs::canonicalize(source_root).unwrap_or_else(|_| source_root.to_path_buf());
    create_frozen_snapshot_for_repo(&canon_root, &discover_repo(&canon_root), explicit_expected_paths, false)
}

fn create_frozen_snapshot_for_repo(
    source_root: &Path, repo: &olem_proto::RepoIdentity, explicit_expected_paths: &[String], use_persistent_slot: bool,
) -> Result<FrozenSnapshot> {
    create_frozen_snapshot_for_repo_in_cache(source_root, repo, explicit_expected_paths, use_persistent_slot, None)
}

fn create_frozen_snapshot_for_repo_in_cache(
    source_root: &Path, repo: &olem_proto::RepoIdentity, explicit_expected_paths: &[String],
    use_persistent_slot: bool, cache_root_override: Option<&Path>,
) -> Result<FrozenSnapshot> {
    let canon_root = fs::canonicalize(source_root).unwrap_or_else(|_| source_root.to_path_buf());
    let (mut manifest_save_path, mut prev_manifest) = (None, PersistentSnapshotManifest::default());
    let backing = if use_persistent_slot
        && let Some((slot_root, work_dir, lock)) = try_acquire_persistent_snapshot_slot(repo, cache_root_override)
    {
        let mpath = slot_root.join(".snap-manifest.json");
        if let Ok(parsed) = fs::read_to_string(&mpath).ok().and_then(|r| serde_json::from_str::<PersistentSnapshotManifest>(&r).ok()).ok_or(()) {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                for rel in &parsed.restricted_dirs { let _ = fs::set_permissions(work_dir.join(rel), fs::Permissions::from_mode(0o700)); }
            }
            prev_manifest = parsed;
        }
        manifest_save_path = Some(mpath);
        SnapshotBacking::Persistent { work_dir, meta_dir: slot_root, _lock: lock }
    } else {
        SnapshotBacking::Ephemeral(TempDirGuard::new("olem-verify-snap").context("failed to create temporary verification snapshot dir")?)
    };
    let snap_root = match &backing { SnapshotBacking::Ephemeral(t) => t.path().to_path_buf(), SnapshotBacking::Persistent { work_dir, .. } => work_dir.clone() };
    let now_secs = current_epoch_secs() as i64;
    let (mut file_hashes, mut file_stamps, mut file_modes, mut dir_modes, mut symlink_targets) = (BTreeMap::new(), HashMap::new(), BTreeMap::new(), BTreeMap::new(), BTreeMap::new());
    let (mut next_manifest_files, mut cow_count, mut regular_count) = (HashMap::new(), 0usize, 0usize);
    enum SnapItem { File { src: PathBuf, dst: PathBuf, rel_norm: String }, DirError(anyhow::Error) }
    let mut items = Vec::new();
    #[cfg(unix)]
    let mut dir_dst_modes: HashMap<String, u32> = HashMap::new();

    for entry in build_verify_snapshot_walker(&canon_root).build().flatten() {
        let src = entry.path();
        if src == canon_root { continue; }
        let (Ok(rel), Some(ft)) = (src.strip_prefix(&canon_root), entry.file_type()) else { continue };
        let (dst, rel_norm) = (snap_root.join(rel), rel.to_string_lossy().replace('\\', "/"));
        if ft.is_dir() {
            let existing = fs::symlink_metadata(&dst).ok();
            let existing_is_dir = existing.as_ref().is_some_and(|m| m.file_type().is_dir());
            if existing.is_some() && !existing_is_dir { remove_path_any(&dst); }
            if !existing_is_dir { fs::create_dir_all(&dst)?; }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let cur_m = if existing_is_dir { existing.as_ref().map(file_mode_from_meta) }
                else { fs::symlink_metadata(&dst).ok().map(|m| file_mode_from_meta(&m)) };
                match cur_m {
                    Some(m) if (m & 0o700) == 0o700 => { dir_dst_modes.insert(rel_norm.clone(), m); }
                    _ => if fs::set_permissions(&dst, fs::Permissions::from_mode(0o700)).is_ok() { dir_dst_modes.insert(rel_norm.clone(), 0o700); }
                }
            }
            match file_mode_fingerprint(src) {
                Ok(mode) => { dir_modes.insert(rel_norm, mode); }
                Err(e) if is_permission_denied_err(&e) && !is_critical_verify_path(&rel_norm, explicit_expected_paths) => {}
                Err(e) => items.push(SnapItem::DirError(e)),
            }
        } else if ft.is_symlink() {
            if let Ok(link_target) = fs::read_link(src) {
                if let Some(parent) = dst.parent() { fs::create_dir_all(parent)?; }
                remove_path_any(&dst);
                #[cfg(unix)]
                { let _ = std::os::unix::fs::symlink(&link_target, &dst); }
                #[cfg(windows)]
                {
                    let sym_res = if src.is_dir() { std::os::windows::fs::symlink_dir(&link_target, &dst) }
                    else { std::os::windows::fs::symlink_file(&link_target, &dst) };
                    if sym_res.is_err() && let Ok(ct) = fs::canonicalize(src) && ct.starts_with(&canon_root) && !is_sensitive_path(&ct) && ct.is_file() {
                        let _ = clone_or_copy_file(&ct, &dst);
                    }
                }
                symlink_targets.insert(rel_norm, link_target.to_string_lossy().into_owned());
            }
        } else if ft.is_file() {
            items.push(SnapItem::File { src: src.to_path_buf(), dst, rel_norm });
        }
    }

    use rayon::prelude::*;
    let synced: Vec<_> = items.par_iter().map(|item| match item {
        SnapItem::File { src, dst, rel_norm } => Some(sync_one_snapshot_file(src, dst, now_secs, prev_manifest.files.get(rel_norm))),
        SnapItem::DirError(_) => None,
    }).collect();
    for (item, result) in items.into_iter().zip(synced) {
        match (item, result) {
            (SnapItem::DirError(err), _) => return Err(err),
            (SnapItem::File { dst, rel_norm, .. }, Some(res)) => match res {
                Ok((is_cow, _, em, stamp)) => {
                    if is_cow { cow_count += 1; } else { regular_count += 1; }
                    file_modes.insert(rel_norm.clone(), em.mode);
                    file_hashes.insert(rel_norm.clone(), em.blake3_hash.clone());
                    file_stamps.insert(rel_norm.clone(), stamp);
                    next_manifest_files.insert(rel_norm, em);
                }
                Err(e) if is_permission_denied_err(&e) && !is_critical_verify_path(&rel_norm, explicit_expected_paths) => remove_path_any(&dst),
                Err(e) => return Err(e),
            },
            (SnapItem::File { .. }, None) => {}
        }
    }
    for rel_str in explicit_expected_paths {
        let norm = rel_str.replace('\\', "/");
        if file_hashes.contains_key(&norm) { continue; }
        if let Ok(c) = fs::canonicalize(canon_root.join(&norm)) && c.starts_with(&canon_root) && c.is_file() && !is_sensitive_path(&c) {
            let (is_cow, _, em, stamp) = sync_one_snapshot_file(&c, &snap_root.join(&norm), now_secs, prev_manifest.files.get(&norm))?;
            if is_cow { cow_count += 1; } else { regular_count += 1; }
            record_ancestor_dir_modes(&canon_root, &norm, &mut dir_modes);
            file_modes.insert(norm.clone(), em.mode);
            file_hashes.insert(norm.clone(), em.blake3_hash.clone());
            file_stamps.insert(norm.clone(), stamp);
            next_manifest_files.insert(norm, em);
        }
    }

    let desired_node_dep_key = compute_node_dep_key(&canon_root);
    if matches!(backing, SnapshotBacking::Persistent { .. }) {
        prune_stale_snapshot_entries(&snap_root, &file_hashes, &dir_modes, &symlink_targets, desired_node_dep_key.as_deref());
    }
    if let Some(ref dep_key) = desired_node_dep_key {
        let cache_base = cache_root_override.map(Path::to_path_buf).unwrap_or_else(olem_cache_root);
        if seed_snapshot_node_modules(&canon_root, &snap_root, repo, &cache_base, dep_key, NodeDepsBudget::default_cap()).is_err() {
            // Budget/timeout fallback: degrade to read-only symlink instead of leaving tests without node_modules.
            let snap_nm = snap_root.join("node_modules");
            if snap_nm.is_dir() {
                make_tree_writable_for_remove(&snap_nm);
                let _ = fs::remove_dir_all(&snap_nm);
            }
            link_snapshot_node_modules(&canon_root, &snap_root);
        }
    } else if canon_root.join("node_modules").exists() {
        link_snapshot_node_modules(&canon_root, &snap_root);
    }

    let (mut restricted_dirs, mut restricted_rel_dirs) = (Vec::new(), Vec::new());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut sorted: Vec<(&str, u32)> = dir_modes.iter().map(|(k, &v)| (k.as_str(), v)).collect();
        sorted.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(b.0)));
        for &(rel, mode) in &sorted {
            if (mode & 0o700) != 0o700 { restricted_dirs.push(snap_root.join(rel)); restricted_rel_dirs.push(rel.into()); }
        }
        for &(rel, mode) in sorted.iter().rev() {
            if dir_dst_modes.get(rel) == Some(&mode) { continue; }
            let dst = snap_root.join(rel);
            if let Err(e) = fs::set_permissions(&dst, fs::Permissions::from_mode(mode))
                && e.kind() == std::io::ErrorKind::PermissionDenied && (mode & 0o7000) != 0
            {
                let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(mode & 0o777));
            }
        }
    }
    #[cfg(not(unix))]
    let _ = (&mut restricted_dirs, &mut restricted_rel_dirs);

    if let Some(mpath) = manifest_save_path && let Ok(bytes) = serde_json::to_vec(&PersistentSnapshotManifest { files: next_manifest_files, restricted_dirs: restricted_rel_dirs }) {
        let _ = fs::write(mpath, bytes);
    }
    let cow_backend = if cow_count > 0 && regular_count == 0 {
        if cfg!(target_os = "macos") { "macos-apfs-clonefile" } else if cfg!(target_os = "linux") { "linux-ficlone" } else { "cow-clone" }
    } else if cow_count > 0 { "hybrid-clonefile-copy" } else { "copy-fallback" }.into();
    Ok(FrozenSnapshot {
        temp_dir: SnapshotTempDir { backing, restricted_dirs },
        input_snapshot_id: compute_manifest_snapshot_id(&file_hashes, &file_modes, &dir_modes, &symlink_targets),
        file_hashes, file_stamps, cow_backend,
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
}

fn current_epoch_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn read_cache_entry_meta(entry_dir: &Path) -> Option<VerifyCacheEntryMeta> {
    serde_json::from_str(&fs::read_to_string(entry_dir.join(".olem-cache-meta.json")).ok()?).ok()
}

fn write_cache_entry_meta(entry_dir: &Path, meta: &VerifyCacheEntryMeta) {
    static META_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let Ok(bytes) = serde_json::to_vec(meta) else { return };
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
    if let Ok(d) = std::env::var("OLEM_CACHE_DIR") && !d.trim().is_empty() { return PathBuf::from(d); }
    #[cfg(target_os = "macos")]
    if let Ok(h) = std::env::var("HOME") && !h.trim().is_empty() { return PathBuf::from(h).join("Library/Caches/olem"); }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(x) = std::env::var("XDG_CACHE_HOME") && !x.trim().is_empty() { return PathBuf::from(x).join("olem"); }
        if let Ok(h) = std::env::var("HOME") && !h.trim().is_empty() { return PathBuf::from(h).join(".cache/olem"); }
    }
    #[cfg(windows)]
    if let Ok(l) = std::env::var("LOCALAPPDATA") && !l.trim().is_empty() { return PathBuf::from(l).join("olem").join("cache"); }
    std::env::temp_dir().join("olem-cache")
}

fn dir_size_bytes(path: &Path, budget: &mut usize, incomplete: &mut bool) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(cur) = stack.pop() {
        if *budget == 0 { *incomplete = true; break; }
        *budget -= 1;
        let Ok(rd) = fs::read_dir(&cur) else { *incomplete = true; continue };
        for entry in rd.flatten() {
            if *budget == 0 { *incomplete = true; return total; }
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

fn try_cache_lease_inner(entry: &Path, snapshot: bool, shared: bool, create_if_missing: bool) -> Result<Option<CacheLease>> {
    let parent = entry.parent().context("cache entry has no parent")?;
    let name = entry.file_name().context("cache entry has no name")?;
    let lease_dir = parent.join(".leases");
    fs::create_dir_all(&lease_dir)?;
    let stable = fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(lease_dir.join(name))?;
    match if shared { stable.try_lock_shared() } else { stable.try_lock() } {
        Ok(()) => {}
        Err(fs::TryLockError::WouldBlock) => return Ok(None),
        Err(fs::TryLockError::Error(e)) => return Err(e.into()),
    }
    let legacy_snapshot = if snapshot && (create_if_missing || entry.exists()) {
        let Some(lock) = olem_proto::LeaderLock::try_acquire(entry.join(".snap.lock"))? else { return Ok(None); };
        Some(lock)
    } else {
        None
    };
    Ok(Some(CacheLease { _stable: stable, _legacy_snapshot: legacy_snapshot }))
}

fn prune_dead_worktree_entries(root: &Path, keep: &Path, snapshot: bool) {
    let Ok(rd) = fs::read_dir(root) else { return };
    for item in rd.flatten() {
        let p = item.path();
        if item.file_name() == ".leases" || p == keep || !p.is_dir() { continue; }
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
    let entry_dir = verify_root.join(format!("{}-{}", &repo.repo_id[..12], &repo.worktree_id[..8]));
    let Some(lease) = try_cache_lease_inner(&entry_dir, false, true, true)? else {
        return Ok(SnapshotTempDir {
            backing: SnapshotBacking::Ephemeral(TempDirGuard::new("olem-private-target")?),
            restricted_dirs: Vec::new(),
        });
    };
    fs::create_dir_all(&entry_dir)?;
    write_cache_entry_meta(&entry_dir, &VerifyCacheEntryMeta {
        worktree_root: repo.worktree_root.clone(),
        repo_id: repo.repo_id.clone(),
        worktree_id: repo.worktree_id.clone(),
        last_used_epoch_secs: current_epoch_secs(),
    });
    prune_dead_worktree_entries(&verify_root, &entry_dir, false);
    Ok(SnapshotTempDir {
        backing: SnapshotBacking::Persistent { work_dir: entry_dir.clone(), meta_dir: entry_dir, _lock: lease },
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

fn gc_verify_cache_in(cache_base: &Path, max_bytes: u64, remove_all: bool) -> Result<VerifyCacheGcReport> {
    let verify_root = cache_base.join("verify");
    let snapshots_root = cache_base.join("snapshots");
    let node_deps_root = cache_base.join("node_deps");
    let mut report = VerifyCacheGcReport { cache_root: verify_root.clone(), ..Default::default() };
    let (mut budget, mut incomplete) = (5_000_000usize, false);
    let mut cands: Vec<(PathBuf, bool, u64, u64, bool)> = Vec::new();
    for (dir_root, is_snap) in [(&verify_root, false), (&snapshots_root, true), (&node_deps_root, false)] {
        let Ok(rd) = fs::read_dir(dir_root) else { continue };
        for entry in rd.flatten() {
            let fname = entry.file_name();
            if fname == ".leases" || fname == ".trash" || !entry.file_type().is_ok_and(|ft| ft.is_dir()) {
                continue;
            }
            let p = entry.path();
            let meta = read_cache_entry_meta(&p);
            let last_used = meta.as_ref().map(|m| m.last_used_epoch_secs).unwrap_or_else(|| {
                entry.metadata().ok().and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs()).unwrap_or(0)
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
                    let refreshed = !remove_all && read_cache_entry_meta(&path).is_some_and(|m| {
                        m.last_used_epoch_secs > scanned_lu || (dead && m.worktree_root.exists() && !over_cap)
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
    let cap = std::env::var("OLEM_VERIFY_CACHE_MAX_BYTES").ok().and_then(|s| s.parse().ok()).unwrap_or(DEFAULT_VERIFY_CACHE_MAX_BYTES);
    gc_verify_cache(cap, false)
}

pub fn clone_or_copy_file(src: &Path, dst: &Path) -> Result<bool> {
    if fs::symlink_metadata(dst).is_ok() { remove_path_any(dst); }
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        if let (Ok(cs), Ok(cd)) = (CString::new(src.as_os_str().as_bytes()), CString::new(dst.as_os_str().as_bytes()))
            && unsafe { libc::clonefile(cs.as_ptr(), cd.as_ptr(), 0) } == 0
        {
            return Ok(true);
        }
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        if let (Ok(input), Ok(output)) = (fs::File::open(src), fs::File::create(dst)) {
            if unsafe { libc::ioctl(output.as_raw_fd(), libc::FICLONE, input.as_raw_fd()) } == 0 {
                if let Ok(m) = input.metadata() {
                    if let Ok(mt) = m.modified() { let _ = output.set_modified(mt); }
                    let _ = fs::set_permissions(dst, m.permissions());
                }
                return Ok(true);
            }
            drop(output);
            let _ = fs::remove_file(dst);
        }
    }
    fs::copy(src, dst).with_context(|| format!("failed to copy {} -> {}", src.display(), dst.display()))?;
    if let Ok(m) = fs::symlink_metadata(src) {
        if let Ok(mt) = m.modified() && let Ok(f) = fs::OpenOptions::new().write(true).open(dst) { let _ = f.set_modified(mt); }
        let _ = fs::set_permissions(dst, m.permissions());
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[cfg(unix)]
    async fn test_run(root: &Path, command: &str, timeout: Duration) -> CommandRunResult {
        let spec = SandboxSpec {
            seatbelt_profile: None, linux_writable_dirs: vec![], linux_extra_read_dirs: vec![],
            linux_target_dir: PathBuf::new(), linux_landlock_abi: 0, write_fenced: false,
            network_isolated: false, label: "test".into(), client_env: BTreeMap::new(),
        };
        execute_process_without_queue(&spec, build_sandboxed_command(&spec, command), command, root, root, tokio::time::Instant::now() + timeout).await.unwrap()
    }

    #[cfg(unix)]
    async fn assert_process_stopped(pid: i32) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            if unsafe { libc::kill(pid, 0) } != 0 { return; }
            #[cfg(target_os = "linux")]
            if fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| s.rsplit_once(')').is_some_and(|(_, r)| r.trim_start().starts_with('Z'))) {
                return;
            }
            assert!(tokio::time::Instant::now() < deadline, "process {pid} still alive");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn command_deadline_and_cancellation_reap_descendants() {
        let dir = tempdir().unwrap();
        let out = test_run(dir.path(), "sleep 30 & printf '%s' \"$!\" > pid1; printf leader-finished; exit 0", Duration::from_millis(250)).await;
        assert!(out.timed_out && out.exit_code == 124 && String::from_utf8_lossy(&out.stdout).contains("leader-finished"));
        assert_process_stopped(fs::read_to_string(dir.path().join("pid1")).unwrap().parse().unwrap()).await;

        let root = dir.path().to_path_buf();
        let task = tokio::spawn(async move { test_run(&root, "sleep 30 & printf '%s' \"$!\" > pid2; wait", Duration::from_secs(30)).await });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        let pid2 = loop {
            if let Ok(p) = fs::read_to_string(dir.path().join("pid2")).and_then(|t| t.parse::<i32>().map_err(std::io::Error::other)) { break p; }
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
        assert!(!check_shell_syntax("if true; then echo hi").valid && !check_shell_syntax("   ").valid);
        let commands = CargoTargetSelection {
            lib_filters: ["billing", "billing::tests", "other"].map(str::to_string).into(),
            bins: ["worker", "server"].map(str::to_string).into(),
            tests: ["checkout"].map(str::to_string).into(),
        }.commands(" -p store");
        assert_eq!(commands, vec!["cargo test -p store --lib -- billing other", "cargo test -p store --bin server --bin worker --test checkout"]);
    }

    #[tokio::test]
    async fn detects_taint_for_expected_and_unrelated_worktree_edits_and_write_fences_host() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("repo");
        fs::create_dir_all(root.join("src")).unwrap();
        Command::new("git").args(["init", "-q"]).current_dir(&root).status().unwrap();
        let (canon_root, common_dir) = (fs::canonicalize(&root).unwrap(), fs::canonicalize(root.join(".git")).unwrap());
        let orig_src = "pub fn val() -> i32 { 1 }\n";
        fs::write(canon_root.join("src/lib.rs"), orig_src).unwrap();
        fs::write(canon_root.join("src/other.rs"), "pub fn other() -> i32 { 2 }\n").unwrap();
        let expected = BTreeMap::from([("src/lib.rs".into(), blake3::hash(orig_src.as_bytes()).to_hex().to_string())]);

        let taint1 = run_verify_with_hook(&canon_root, &VerifyRequest {
            scope: VerifyScope::Affected, changed_files: vec!["src/lib.rs".into()], commands: vec!["echo ok".into()],
            expected_post_apply_hashes: expected, ..Default::default()
        }, None, Some(&|r| fs::write(r.join("src/lib.rs"), "pub fn val() -> i32 { 999 }\n").unwrap())).await.unwrap();
        assert!(taint1.tainted_by_concurrent_edit && !taint1.passed);

        let taint2 = run_verify_with_hook(&canon_root, &VerifyRequest {
            scope: VerifyScope::Affected, changed_files: vec!["src/lib.rs".into()], commands: vec!["echo ok".into()], ..Default::default()
        }, None, Some(&|r| fs::write(r.join("src/other.rs"), "pub fn other() -> i32 { 999999 }\n").unwrap())).await.unwrap();
        assert!(taint2.tainted_by_concurrent_edit && !taint2.passed, "full-worktree freeze taint check must catch edits to unrelated files");

        let (pwn_repo, pwn_git) = (canon_root.join("pwned_repo.txt"), common_dir.join("pwned_git.txt"));
        let rogue_cmd = format!("echo pwn > '{}' || echo pwn > '{}'", pwn_repo.display(), pwn_git.display());
        #[cfg_attr(not(target_os = "macos"), allow(unused_variables))]
        let sb_resp = run_verify(&canon_root, &VerifyRequest { scope: VerifyScope::Full, commands: vec![rogue_cmd], ..Default::default() }, None).await.unwrap();
        #[cfg(target_os = "macos")]
        assert!(!sb_resp.passed && !pwn_repo.exists() && !pwn_git.exists() && sb_resp.write_fenced && sb_resp.sandbox_backend.contains("seatbelt"));
    }

    #[test]
    fn transient_staging_filter_skips_only_olem_atomic_stage_and_keeps_legacy_fixtures() {
        assert!(is_olem_transient_staging_file(".olem-atomic-stage-1234-1.tmp", false));
        assert!(!is_olem_transient_staging_file(".olem-atomic-stage-1234-1.tmp", true));
        assert!(!is_olem_transient_staging_file(".olem-tmp-00000000000000000000000000000000", false));
        assert!(!is_olem_transient_staging_file(".olem.toml", false));
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/lib.rs"), "pub fn ok() -> i32 { 1 }\n").unwrap();
        fs::write(root.join("src/.olem-tmp-00000000000000000000000000000000"), "tracked fixture\n").unwrap();
        assert!(Command::new("git").args(["init", "-q"]).current_dir(root).status().unwrap().success());
        assert!(Command::new("git").args(["add", "--", "."]).current_dir(root).status().unwrap().success());
        assert!(Command::new("git").args(["-c", "user.name=T", "-c", "user.email=t@t", "commit", "-qm", "init"]).current_dir(root).status().unwrap().success());
        let base_id = compute_input_snapshot_id(root, &[]).unwrap();
        fs::write(root.join("src/.olem-atomic-stage-42-9.tmp"), "in-flight atomic write").unwrap();
        fs::write(root.join("src/.olem-tmp-11111111111111111111111111111111"), "untracked transient").unwrap();
        assert_eq!(compute_input_snapshot_id(root, &[]).unwrap(), base_id);
        let snap = create_frozen_snapshot(root, &[]).unwrap();
        assert_eq!(snap.input_snapshot_id, base_id);
        assert!(snap.temp_dir.path().join("src/.olem-tmp-00000000000000000000000000000000").exists());
        assert!(!snap.temp_dir.path().join("src/.olem-atomic-stage-42-9.tmp").exists());
        assert!(!snap.temp_dir.path().join("src/.olem-tmp-11111111111111111111111111111111").exists());
    }

    #[tokio::test]
    async fn node_verify_isolates_node_modules_from_concurrent_workspace_edits() {
        if !Command::new("node").arg("--version").output().is_ok_and(|o| o.status.success()) { return; }
        let ws = tempdir().unwrap();
        let root = fs::canonicalize(ws.path()).unwrap();
        let sync_dir = tempdir().unwrap();
        let started_flag = sync_dir.path().join("test-started.flag");
        let proceed_flag = sync_dir.path().join("host-mutated.flag");

        fs::create_dir_all(root.join("node_modules/tiny-calc")).unwrap();
        fs::write(root.join("package.json"), r#"{"name":"isolated-nm-e2e","version":"1.0.0","scripts":{"test":"node --test"}}"#).unwrap();
        fs::write(root.join("node_modules/tiny-calc/package.json"), r#"{"name":"tiny-calc","version":"1.0.0","main":"index.js"}"#).unwrap();
        fs::write(root.join("node_modules/tiny-calc/index.js"), "module.exports.version = 'v1'; module.exports.triple = (n) => n * 3;\n").unwrap();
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
            run_verify(&root_for_verify, &VerifyRequest { scope: VerifyScope::Full, ..Default::default() }, None).await
        });

        let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !started_flag.exists() {
            assert!(tokio::time::Instant::now() < wait_deadline, "node test did not signal startup");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // Mutate workspace node_modules WHILE verification is running!
        fs::write(root.join("node_modules/tiny-calc/package.json"), r#"{"name":"tiny-calc","version":"2.0.0","main":"index.js"}"#).unwrap();
        fs::write(root.join("node_modules/tiny-calc/index.js"), "module.exports.version = 'v2'; module.exports.triple = (n) => n * 999;\n").unwrap();
        fs::write(&proceed_flag, "mutated").unwrap();

        let resp1 = verify_task.await.unwrap().unwrap();
        assert!(resp1.passed && resp1.executed_test_count == Some(1), "isolated node verify failed: {}", resp1.output);
        assert!(!root.join("node_modules/.cache/probe.txt").exists(), "snapshot .cache write must not leak to host");

        // Second verification after dependency change must rebuild the dependency snapshot and observe v2.
        fs::write(
            root.join("calc.test.cjs"),
            "const { test } = require('node:test');\nconst assert = require('node:assert/strict');\nconst calc = require('tiny-calc');\ntest('sees updated v2 dependency', () => { assert.equal(calc.version, 'v2'); assert.equal(calc.triple(2), 1998); });\n",
        ).unwrap();
        let resp2 = run_verify(&root, &VerifyRequest { scope: VerifyScope::Full, ..Default::default() }, None).await.unwrap();
        assert!(resp2.passed && resp2.executed_test_count == Some(1), "rebuilt node dep verify failed: {}", resp2.output);

        // Concurrent node_modules edit DURING the freeze window must trigger taint detection.
        let taint = run_verify_with_hook(
            &root,
            &VerifyRequest { scope: VerifyScope::Full, commands: vec!["echo ok".into()], ..Default::default() },
            None,
            Some(&|r| {
                fs::write(r.join("node_modules/tiny-calc/package.json"), r#"{"name":"tiny-calc","version":"3.0.0","main":"index.js"}"#).unwrap();
            }),
        ).await.unwrap();
        assert!(taint.tainted_by_concurrent_edit && !taint.passed, "concurrent node_modules mutation during freeze must taint verify");
    }

    #[test]
    fn multi_toolchain_planners_and_test_count_parsers_work() {
        let go_dir = tempdir().unwrap();
        fs::write(go_dir.path().join("go.mod"), "module example.com/m\n\ngo 1.21\n").unwrap();
        let go_plan = resolve_verify_plan(go_dir.path(), go_dir.path(), &VerifyRequest { changed_files: vec!["pkg/util/util.go".into()], ..Default::default() }).unwrap();
        assert!(go_plan.toolchain == "go" && go_plan.commands[0].contains("./pkg/util"));
        assert_eq!(parse_executed_test_count("go", "?   \texample.com/m\t[no test files]\n"), Some(0));

        let mdir = tempdir().unwrap();
        fs::write(mdir.path().join("pom.xml"), "<project></project>\n").unwrap();
        fs::create_dir_all(mdir.path().join("src/test/java/com/acme")).unwrap();
        fs::write(mdir.path().join("src/test/java/com/acme/OrderServiceTest.java"), "package com.acme; class OrderServiceTest {}\n").unwrap();
        let mplan = resolve_verify_plan_with_net(mdir.path(), mdir.path(), &VerifyRequest {
            scope: VerifyScope::Affected, changed_files: vec!["src/main/java/com/acme/OrderServiceImpl.java".into()], ..Default::default()
        }, false).unwrap();
        assert!(mplan.toolchain == "maven" && mplan.commands[0].contains("mvn -B -o test"));
        assert_eq!(parse_executed_test_count("maven", "[INFO] Tests run: 7, Failures: 0, Errors: 0, Skipped: 0\n"), Some(7));
        assert_eq!(parse_executed_test_count("gradle", "5 tests completed, 1 failed\n"), Some(5));
        assert_eq!(parse_executed_test_count("ctest", "100% tests passed, 0 tests failed out of 4\n"), Some(4));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn seatbelt_profile_denies_credentials_and_allows_toolchain_caches() {
        let dir = tempdir().unwrap();
        let (root, fake_home) = (dir.path(), dir.path().join("fake_home"));
        fs::create_dir_all(&fake_home).unwrap();
        let profile = build_sandbox_spec_with_network(root, root, &root.join("snap"), &root.join("target"), "apfs", false, Some(fake_home.to_str().unwrap()))
            .seatbelt_profile.expect("macOS seatbelt profile");
        for needle in ["/.m2/repository\")", "/.gradle/caches\")", "/.git-credentials\"))", "/.m2/settings.xml\"))"] {
            assert!(profile.contains(needle), "missing {needle}");
        }
    }

    #[test]
    fn gc_verify_cache_evicts_unleased_entries() {
        let cache = tempdir().unwrap();
        let dead_entry = cache.path().join("verify/dead-entry");
        fs::create_dir_all(&dead_entry).unwrap();
        fs::write(dead_entry.join("blob.bin"), vec![1u8; 4096]).unwrap();
        write_cache_entry_meta(&dead_entry, &VerifyCacheEntryMeta {
            worktree_root: cache.path().join("missing-wt"), repo_id: "r1".into(), worktree_id: "w1".into(), last_used_epoch_secs: 1,
        });
        let report = gc_verify_cache_in(cache.path(), DEFAULT_VERIFY_CACHE_MAX_BYTES, false).unwrap();
        assert_eq!(report.removed_dirs, 1);
        assert!(!dead_entry.exists());
    }
}
