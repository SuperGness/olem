mod cache_gc;
pub use cache_gc::{
    DEFAULT_VERIFY_CACHE_MAX_BYTES, VerifyCacheGcReport, gc_verify_cache, gc_verify_cache_default,
};
pub mod dap;
pub mod mutation;
mod python;
mod rules;
#[cfg(test)]
#[path = "../../test-support/cache.rs"]
mod test_cache;
#[cfg(test)]
#[path = "../../test-support/git.rs"]
mod test_git;

use anyhow::{Context, Result};
use ignore::WalkBuilder;
use olem_firewall::process_output;
use olem_graph::outline::walk_preorder;
use olem_graph::{extract_outline, is_sensitive_path, parse_tree};
use olem_proto::file_meta::{
    FileMetaIdentity, extract_file_meta_identity, file_mode_from_meta, file_stamp_from_meta,
};
use olem_proto::git::{detect_changed_files, slash_path, try_collect_tracked_rel_paths};
use olem_proto::proc_exec::{JavaRunner, quote_shell_arg};
#[cfg(target_os = "macos")]
use olem_proto::seatbelt::{
    append_ancestor_metadata_allows, append_home_rules, append_read_write_allows,
    collect_macos_home_variants, escape_sbpl_string, path_raw_and_canon,
};
use olem_proto::{
    DecodedFile, ExecRequest, GrammarId, ShellCheckResult, VerifyPhaseTimings, VerifyRequest,
    VerifyResponse, VerifyRuleResult, VerifyRuleStatus, VerifyScope, discover_repo,
};
use olem_proto::{TempDirGuard, write_json_atomic};
use olem_store::StoreHandle;
use serde_json::Value;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::process::Command;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, LazyLock, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

const DEFAULT_VERIFY_TIMEOUT_SECS: u64 = 120;
const MAX_CONCURRENT_SNAPSHOTS: usize = 4;
const MAX_STREAM_CAPTURE_BYTES: usize = 2 * 1024 * 1024;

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

/// Display text only. The runner, debugger and mutation checks use the original arguments.
fn command_for_report(cmd: &str) -> String {
    olem_firewall::redact_secrets_keep_lines(&olem_firewall::normalize_ansi_and_cr(cmd)).0
}

fn check_shell_syntax_for_platform(cmd: &str, windows: bool) -> ShellCheckResult {
    let error = shell_syntax_error(cmd, windows);
    ShellCheckResult {
        command: command_for_report(cmd),
        valid: error.is_none(),
        error,
    }
}

fn shell_syntax_error(cmd: &str, windows: bool) -> Option<String> {
    if cmd.contains('\0') {
        return Some("shell command contains NUL byte".into());
    }
    if windows && cmd.contains(['\r', '\n']) {
        return Some(
            "multiline shell commands are not supported on Windows cmd.exe; pass separate commands or join with '&&'"
                .into(),
        );
    }
    if cmd.trim().is_empty() {
        return Some("empty shell command".into());
    }
    // cmd.exe accepts constructs that a Bash parser rejects.
    if windows {
        return None;
    }
    let Some(tree) = parse_tree(GrammarId::Bash, cmd.trim()) else {
        return Some("failed to initialize bash parser".into());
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
    err_msg
}

/// Runs verification in a frozen CoW snapshot with OS write-blocking on the source repo and Git common dir.
pub async fn run_verify(
    root: &Path,
    request: &VerifyRequest,
    store: Option<&StoreHandle>,
) -> Result<VerifyResponse> {
    run_verify_with_hook(root, request, store, None).await
}

/// Reuse outlines already parsed by the host when a large source has no usable excerpt.
pub async fn run_verify_with_outlines(
    root: &Path,
    request: &VerifyRequest,
    store: &StoreHandle,
    outlines: Arc<dyn mutation::CachedOutlines>,
) -> Result<VerifyResponse> {
    Box::pin(run_verify_with_hook_inner(
        root,
        request,
        Some(store),
        None,
        false,
        Some(outlines),
    ))
    .await
}

struct SuiteResult {
    exit: i32,
    tests: Option<usize>,
    empty: bool,
    last_output: std::ops::Range<usize>,
}

struct VerifyRun<'a> {
    sandbox: &'a SandboxSpec,
    snapshot: &'a Path,
    target_dir: &'a Path,
    deadline: Instant,
    output: String,
    commands: Vec<String>,
    clean_ns: u64,
    direct_argv: Option<Vec<String>>,
    direct_argv_workdir: Option<String>,
}

impl VerifyRun<'_> {
    async fn execute(
        &mut self,
        sub: &mut VerifySubPlan,
        mut fallback_checks: Option<&mut Vec<ShellCheckResult>>,
    ) -> Result<SuiteResult> {
        let start = self.output.len();
        let mut last_output = start..start;
        let dir = sub.exec_dir(self.snapshot);
        let direct = sub.toolchain == "direct-argv";
        let explicit = sub.toolchain == "custom-shell";
        let mut exit = 0;
        let mut tests = None::<usize>;
        let mut empty_command = None;
        for (i, cmd) in std::mem::take(&mut sub.commands).into_iter().enumerate() {
            if Instant::now() >= self.deadline {
                self.output.push_str(&format!(
                    "\n[olem_verify timeout] Verification deadline exceeded before launching command: {cmd}\n"
                ));
                exit = 124;
                empty_command = None;
                break;
            }
            if let Some(ref mut checks) = fallback_checks {
                checks.push(check_shell_syntax(&cmd));
            }
            let direct_argv = if i == 0 {
                self.direct_argv.take()
            } else {
                None
            };
            let result = if let Some(argv) = direct_argv {
                anyhow::ensure!(!argv.is_empty(), "direct argv must not be empty");
                let program = OsString::from(&argv[0]);
                let workdir = self
                    .direct_argv_workdir
                    .as_deref()
                    .map(|workdir| resolve_direct_argv_workdir(self.snapshot, workdir));
                match workdir {
                    Some(Err(err)) => {
                        let exit_code = match &err {
                            DirectWorkdirError::Rejected(_) => 126,
                            DirectWorkdirError::Missing(_) => 127,
                        };
                        CommandRunResult {
                            passed: false,
                            exit_code,
                            stdout: Vec::new(),
                            stderr: format!("\n[olem_exec] {err}\n").into_bytes(),
                            timed_out: false,
                        }
                    }
                    resolved => {
                        let workdir = resolved.transpose()?;
                        let current_dir = workdir.as_deref().unwrap_or(&dir);
                        execute_argv_with_deadline(
                            self.sandbox,
                            &program,
                            &argv[1..],
                            self.target_dir,
                            current_dir,
                            self.deadline,
                        )
                        .await?
                    }
                }
            } else {
                execute_with_deadline(
                    self.sandbox,
                    ProcessInvocation::shell(&cmd)?,
                    &cmd,
                    &dir,
                    self.target_dir,
                    self.deadline,
                )
                .await?
            };
            exit = result.exit_code;
            let clean_start = Instant::now();
            last_output = append_cleaned_command_output(
                &mut self.output,
                &cmd,
                &result,
                self.target_dir,
                self.snapshot,
            );
            self.clean_ns += clean_start.elapsed().as_nanos() as u64;
            if explicit {
                let output = &self.output[last_output.clone()];
                let mut empty_python = false;
                for runner in infer_toolchains_in_command(&cmd) {
                    let mut record = |n: usize| {
                        tests = Some(tests.unwrap_or(0).saturating_add(n));
                        if n == 0 {
                            empty_command.get_or_insert((i, runner));
                            empty_python |= matches!(runner, "pytest" | "unittest");
                        }
                    };
                    if matches!(runner, "pytest" | "unittest") {
                        let clean = olem_proto::encoding::strip_ansi_sequences(output);
                        let limit = python::test_invocations(&cmd, runner);
                        python_test_counts(runner, &clean)
                            .take(limit)
                            .for_each(record);
                    } else if let Some(n) = parse_executed_test_count(runner, output) {
                        record(n);
                    }
                }
                if exit != 0 && !(exit == 5 && empty_python) {
                    empty_command = None;
                }
            }
            self.commands.push(cmd);
            if exit != 0 {
                break;
            }
        }
        let empty = if direct {
            false
        } else if explicit {
            if let Some((i, runner)) = empty_command {
                let reason = format!("{runner} in commands[{i}] executed 0 tests");
                self.output.push_str(&format!(
                    "\n[olem_verify] {reason}. Check its filters and skipped cases.\n"
                ));
                sub.uncovered_scope.push(reason);
            } else {
                sub.uncovered_scope.push(
                    "only explicit commands were executed; automatic workspace test suite was not run".into(),
                );
            }
            empty_command.is_some()
        } else {
            tests = sub.test_count(exit, &self.output[start..]);
            tests == Some(0)
                && (exit == 0
                    || (exit == 5 && matches!(sub.toolchain.as_str(), "pytest" | "unittest")))
        };
        Ok(SuiteResult {
            exit,
            tests,
            empty,
            last_output,
        })
    }
}

struct RuleExecutionSummary {
    results: Vec<VerifyRuleResult>,
    uncovered_scope: Vec<String>,
    passed: bool,
    first_failure_exit: Option<i32>,
}

async fn execute_configured_rules<'a>(
    run: &mut VerifyRun<'_>,
    workspace: &Path,
    files: impl Iterator<Item = &'a str> + Clone,
    configured: &[rules::ConfiguredRule],
    request: &VerifyRequest,
    baseline_passed: bool,
    shell_checks: &mut Vec<ShellCheckResult>,
) -> Result<RuleExecutionSummary> {
    let snapshot = run.snapshot;
    let mut results = Vec::with_capacity(configured.len());
    let mut uncovered_scope = Vec::new();
    let mut any_executed = false;
    let mut blocking_skip = false;
    let mut first_failure_exit = None;

    'rules: for rule in configured {
        let definition = &rule.definition;
        let path_matches = rule.selected(snapshot, request);
        let tests = if path_matches {
            rule.matched_tests(snapshot, files.clone())
        } else {
            Vec::new()
        };
        let mut missing_env = Vec::new();
        let mut missing_files = Vec::new();
        let skip_reason = if !path_matches {
            Some("no changed file matched this rule's paths".to_string())
        } else if rule.has_test_mapping() && tests.is_empty() {
            blocking_skip = true;
            Some("rule paths matched, but no configured test path exists in the snapshot".into())
        } else if !baseline_passed {
            Some("skipped because the primary verification plan failed".into())
        } else if Instant::now() >= run.deadline {
            blocking_skip = true;
            Some("skipped because the verification deadline expired".into())
        } else {
            for name in &definition.requires_env {
                if (name == "SSH_AUTH_SOCK" && run.sandbox.network_isolated)
                    || (!run.sandbox.client_env.contains_key(name)
                        && std::env::var_os(name).is_none())
                {
                    missing_env.push(name.clone());
                }
            }
            missing_files = rule.missing_files(workspace, snapshot)?;
            if missing_env.is_empty() && missing_files.is_empty() {
                None
            } else {
                blocking_skip = true;
                Some(rules::diagnose_missing_requirements(
                    workspace,
                    &missing_env,
                    &mut missing_files,
                ))
            }
        };

        if let Some(reason) = skip_reason {
            uncovered_scope.push(format!("rule {:?}: {reason}", definition.name));
            results.push(VerifyRuleResult {
                name: definition.name.clone(),
                kind: definition.kind.clone(),
                status: VerifyRuleStatus::Skipped,
                reason: Some(reason.clone()),
                missing_env,
                missing_files,
                executed_commands: Vec::new(),
                tests,
                exit_code: None,
            });
            run.output.push_str(&format!(
                "\n[olem_verify rule skipped] {} ({}) — {reason}\n",
                definition.name, definition.kind
            ));
            continue;
        }

        let tests_arg = tests
            .iter()
            .map(|test| {
                if test.starts_with('-') {
                    quote_shell_arg(&format!("./{test}"))
                } else {
                    quote_shell_arg(test)
                }
            })
            .collect::<Vec<_>>()
            .join(" ");
        let mut commands = Vec::with_capacity(definition.commands.len());
        for command in &definition.commands {
            let expanded = command.replace("{tests}", &tests_arg);
            let check = check_shell_syntax(&expanded);
            shell_checks.push(check.clone());
            if !check.valid {
                let reason = check
                    .error
                    .clone()
                    .unwrap_or_else(|| "invalid shell command".into());
                uncovered_scope.push(format!("rule {:?}: {reason}", definition.name));
                results.push(VerifyRuleResult {
                    name: definition.name.clone(),
                    kind: definition.kind.clone(),
                    status: VerifyRuleStatus::Failed,
                    reason: Some(reason.clone()),
                    missing_env: vec![],
                    missing_files: vec![],
                    executed_commands: Vec::new(),
                    tests,
                    exit_code: Some(2),
                });
                run.output.push_str(&format!(
                    "\n[olem_verify rule failed] {} ({}) — invalid command syntax\n",
                    definition.name, definition.kind
                ));
                first_failure_exit.get_or_insert(2);
                continue 'rules;
            }
            commands.push(expanded);
        }

        let first = run.commands.len();
        let mut sub = VerifySubPlan::simple(
            "custom-shell",
            commands,
            format!("configured verification rule {}", definition.name),
        );
        sub.work_subdir = Some(
            rule.cwd
                .strip_prefix(snapshot)
                .context("validated rule working directory escaped the frozen snapshot")?
                .to_owned(),
        );
        any_executed = true;
        let outcome = run.execute(&mut sub, None).await?;
        let executed_commands = run.commands[first..]
            .iter()
            .map(|cmd| command_for_report(cmd))
            .collect();
        let status = if outcome.exit == 0 && !outcome.empty {
            VerifyRuleStatus::Passed
        } else {
            first_failure_exit.get_or_insert(if outcome.exit == 0 { 68 } else { outcome.exit });
            VerifyRuleStatus::Failed
        };
        let reason = match status {
            VerifyRuleStatus::Passed => None,
            VerifyRuleStatus::Failed if outcome.empty => {
                Some("command reported zero test cases".into())
            }
            VerifyRuleStatus::Failed => Some(format!("command exited with code {}", outcome.exit)),
            VerifyRuleStatus::Skipped => unreachable!(),
        };
        if let Some(reason) = &reason {
            uncovered_scope.push(format!("rule {:?}: {reason}", definition.name));
        }
        results.push(VerifyRuleResult {
            name: definition.name.clone(),
            kind: definition.kind.clone(),
            status,
            reason,
            missing_env: vec![],
            missing_files: vec![],
            executed_commands,
            tests,
            exit_code: Some(outcome.exit),
        });
    }

    let passed = any_executed
        && !blocking_skip
        && first_failure_exit.is_none()
        && results
            .iter()
            .all(|result| result.status != VerifyRuleStatus::Failed);
    if !any_executed {
        let reason = "no configured verification rule executed".to_string();
        uncovered_scope.push(reason.clone());
        run.output
            .push_str(&format!("\n[olem_verify rules uncovered] {reason}\n"));
    }
    Ok(RuleExecutionSummary {
        results,
        uncovered_scope,
        passed,
        first_failure_exit,
    })
}

pub async fn run_verify_with_hook(
    root: &Path,
    request: &VerifyRequest,
    store: Option<&StoreHandle>,
    freeze_hook: FreezeWindowHook<'_>,
) -> Result<VerifyResponse> {
    Box::pin(run_verify_with_hook_inner(
        root,
        request,
        store,
        freeze_hook,
        false,
        None,
    ))
    .await
}

/// Explicit CLI authorization only. No wire request or project rule selects this mode.
pub async fn run_local_verify(root: &Path, request: &VerifyRequest) -> Result<VerifyResponse> {
    anyhow::ensure!(
        request.expected_post_apply_hashes.is_empty() && request.op_id.is_none(),
        "post-apply verification requires an isolated snapshot"
    );
    Box::pin(run_verify_with_hook_inner(
        root, request, None, None, true, None,
    ))
    .await
}

async fn run_verify_with_hook_inner(
    root: &Path,
    request: &VerifyRequest,
    store: Option<&StoreHandle>,
    freeze_hook: FreezeWindowHook<'_>,
    local: bool,
    outlines: Option<Arc<dyn mutation::CachedOutlines>>,
) -> Result<VerifyResponse> {
    let started = Instant::now();
    let is_direct_argv = request.argv.is_some();
    if let Some(argv) = request.argv.as_ref() {
        ExecRequest {
            worktree_root: request.worktree_root.clone(),
            command: argv.clone(),
            workdir: request.argv_workdir.clone(),
            ..Default::default()
        }
        .validate()
        .map_err(anyhow::Error::msg)?;
        anyhow::ensure!(
            request.commands.len() <= 1,
            "direct argv cannot be combined with multiple shell commands"
        );
        anyhow::ensure!(
            !request.rules,
            "direct argv cannot be combined with verify rules"
        );
        anyhow::ensure!(
            request.mutate != Some(true),
            "direct argv cannot enable mutation testing"
        );
    } else {
        anyhow::ensure!(
            request.argv_workdir.is_none(),
            "direct argv workdir requires direct argv"
        );
    }
    for (path, hash) in &request.expected_post_apply_hashes {
        anyhow::ensure!(
            hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()),
            "expected_post_apply_hashes[{path:?}] must be the full 64-digit BLAKE3 hex digest returned by apply"
        );
    }
    let canon_root = olem_proto::normalize_canon_path(root);
    let repo = discover_repo(&canon_root);
    let expected_keys = snapshot_paths(
        &canon_root,
        request.expected_post_apply_hashes.keys(),
        "expected_post_apply_hashes",
    )?;
    let changed = snapshot_paths(&canon_root, request.changed_files.iter(), "changed_files")?;
    let normalized;
    let request = if changed == request.changed_files {
        request
    } else {
        normalized = VerifyRequest {
            changed_files: changed,
            ..request.clone()
        };
        &normalized
    };

    let abort = |exit_code,
                 toolchain: &str,
                 rationale: &str,
                 uncovered: &str,
                 shell_checks,
                 output: String| {
        let raw_bytes = output.len();
        if let Some(store) = store {
            store.record_telemetry_nowait(
                &repo.worktree_id,
                "olem_verify",
                0,
                raw_bytes as u64,
                raw_bytes as u64,
                0,
                toolchain,
            );
        }
        VerifyResponse {
            scope: request.scope,
            exit_code,
            passed: false,
            commands_succeeded: false,
            verified_scope: olem_proto::VerifiedCoverage::Uncovered,
            toolchain: toolchain.into(),
            executed_targets: vec![],
            executed_test_count: None,
            zero_tests_executed: false,
            selection_rationale: rationale.into(),
            uncovered_scope: vec![uncovered.into()],
            shell_checks,
            rule_results: vec![],
            raw_bytes,
            folded_bytes: raw_bytes,
            output,
            spill_id: None,
            input_snapshot_id: String::new(),
            plan_id: String::new(),
            sandbox_backend: "none".into(),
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
            phase_timings: None,
        }
    };
    let mut shell_checks = Vec::new();
    if request.argv.is_none() {
        for cmd in &request.commands {
            let check = check_shell_syntax(cmd);
            let error = check.error.clone();
            shell_checks.push(check);
            if let Some(message) = error {
                return Ok(abort(
                    2,
                    "shell-precheck",
                    "aborted before execution due to shell syntax error",
                    "all tests skipped due to invalid shell command",
                    shell_checks,
                    message,
                ));
            }
        }
    }

    let (frozen, _verify_permit, pre_scan_ms, queue_wait_ms, node_roots) = if local {
        (None, None, 0, 0, Vec::new())
    } else {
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
                .then(|| collect_worktree_stamps(&r, &expected_keys))
                .transpose()?;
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

        let node_roots = pre_deps.roots().to_vec();
        let collect_names = request.mode == Some(olem_proto::OlemMode::Full)
            && request.mutate.is_none()
            && (request.changed_files.is_empty()
                || request
                    .changed_files
                    .iter()
                    .any(|p| mutation::is_automatic_source(p)));
        let (frozen, drift, dependencies_changed, php_vendor_changed) = {
            let (r, rp, keys) = (canon_root.clone(), repo.clone(), expected_keys.clone());
            olem_proto::spawn_blocking_with_disk_io(move || -> Result<_> {
                let mut snap = create_frozen_snapshot_for_repo(
                    &r,
                    &rp,
                    &keys,
                    true,
                    &pre_deps,
                    &dependency_files,
                    collect_names,
                )?;
                let dep_start = Instant::now();
                let dependencies_changed =
                    !pre_deps.same_inputs(&inspect_node_dependencies(&r, None)?);
                let php_vendor_changed = php_vendor_mirror_stamps(
                    &r,
                    snap.file_hashes.keys().map(String::as_str),
                    None,
                )? != snap.php_vendor_stamps;
                snap.timings.dep_check_ms =
                    pre_dep_ms.saturating_add(dep_start.elapsed().as_millis() as u64);
                let post_start = Instant::now();
                let fast_clean = !snap.has_out_of_walk_files
                    && watch_seq_before
                        .and_then(|seq| olem_graph::verify_watch_window_clean(&r, seq))
                        == Some(true);
                let drift = if fast_clean {
                    None
                } else {
                    let post = collect_worktree_stamps(&r, &keys)?;
                    let files_changed = if let Some(pre) = &pre_stamps {
                        first_worktree_stamp_drift(&pre.files, post.files)
                    } else {
                        let frozen = snap
                            .file_hashes
                            .iter()
                            .map(|(path, file)| (path, &file.identity));
                        first_worktree_stamp_drift(frozen, post.files)
                    };
                    files_changed
                        .or_else(|| first_worktree_stamp_drift(&snap.links, post.links))
                        .or_else(|| {
                            pre_stamps
                                .and_then(|pre| first_worktree_stamp_drift(&snap.links, pre.links))
                        })
                };
                snap.timings.post_scan_ms = post_start.elapsed().as_millis() as u64;
                Ok((snap, drift, dependencies_changed, php_vendor_changed))
            })
            .await
            .context("snapshot worker task panicked")??
        };
        let taint = |message, rationale: &str| VerifyResponse {
            input_snapshot_id: frozen.input_snapshot_id.clone(),
            sandbox_backend: frozen.cow_backend.clone(),
            tainted_by_concurrent_edit: true,
            workspace_cloned: true,
            queue_wait_ms,
            ..abort(
                75,
                "snapshot-guard",
                rationale,
                "entire verification skipped due to concurrent edit",
                shell_checks.clone(),
                message,
            )
        };
        for (path, expected) in expected_keys
            .iter()
            .zip(request.expected_post_apply_hashes.values())
        {
            let actual = frozen.file_hashes.get(path).map(|file| &file.hash);
            if !actual.is_some_and(|hash| hash.eq_ignore_ascii_case(expected)) {
                return Ok(taint(
                    format!(
                        "[Verify Aborted: tainted_by_concurrent_edit] Concurrent external edit modified '{}' before verification snapshot '{}' froze (expected={}, actual={:?}). Committed edits remain on disk; re-run olem_verify to verify current workspace.",
                        path,
                        frozen.input_snapshot_id,
                        &expected[..16],
                        actual.map(|s| &s[..16.min(s.len())])
                    ),
                    "aborted because frozen snapshot diverged from expected_post_apply_hashes",
                ));
            }
        }
        let changed = if let Some(path) = drift {
            Some((format!("'{path}'"), "worktree file"))
        } else if dependencies_changed {
            Some((
                "'node_modules' dependencies".into(),
                "node_modules dependencies",
            ))
        } else if php_vendor_changed {
            Some((
                "Composer 'vendor' dependencies".into(),
                "Composer vendor dependencies",
            ))
        } else {
            None
        };
        if let Some((what, reason)) = changed {
            return Ok(taint(
                format!(
                    "[Verify Aborted: tainted_by_concurrent_edit] Concurrent external edit modified {what} during verification snapshot '{}' freeze window. Re-run olem_verify to verify current workspace.",
                    frozen.input_snapshot_id
                ),
                &format!("aborted because {reason} mutated during snapshot freeze window"),
            ));
        }

        (
            Some(frozen),
            Some(_verify_permit),
            pre_scan_ms,
            queue_wait_ms,
            node_roots,
        )
    };
    let snap_path = frozen.as_ref().map_or_else(
        || canon_root.clone(),
        |f| olem_proto::normalize_canon_path(f.temp_dir.path()),
    );
    // Resolve the plan and all rules against the same selected workspace.
    let configured_rules = if request.rules {
        Some(rules::load(&snap_path)?)
    } else {
        None
    };
    if let Some(configured) = &configured_rules {
        for (rule_index, rule) in configured.iter().enumerate() {
            for (command_index, command) in rule.definition.commands.iter().enumerate() {
                let check = check_shell_syntax(command);
                anyhow::ensure!(
                    check.valid,
                    "olem.verify.json.rules[{rule_index}].commands[{command_index}] is invalid: {}",
                    check
                        .error
                        .unwrap_or_else(|| "invalid shell command".into())
                );
            }
        }
    }

    let target_cache = prepare_verify_target_cache_dir(&repo)?;
    let canon_target_dir = olem_proto::normalize_canon_path(target_cache.path());
    let effective_allow_network = request.allow_network || resolve_user_verify_allow_network();
    let mut sandbox_spec = build_sandbox_spec_with_network(
        &canon_root,
        &repo.common_dir,
        &snap_path,
        &canon_target_dir,
        frozen.as_ref().map_or("local", |f| &f.cow_backend),
        effective_allow_network,
        request.client_env.get("HOME").map(String::as_str),
    )?;
    sandbox_spec.client_env = request.client_env.clone();

    let explicit_cmds = !request.commands.is_empty();
    let (frozen, _verify_permit, plan_opt, mutation_selection) = {
        let (r, s, mut req) = (canon_root.clone(), snap_path.clone(), request.clone());
        if explicit_cmds && let Some(configured) = &configured_rules {
            // 显式命令从工作区根目录执行。相同命令交给已选中的同目录规则检查前置条件。
            let managed: HashSet<_> = configured
                .iter()
                .filter(|rule| rule.cwd == s && rule.selected(&s, request))
                .flat_map(|rule| &rule.definition.commands)
                .collect();
            req.commands.retain(|cmd| !managed.contains(cmd));
        }
        let probe_callers = frozen.is_some()
            && req.mutate.is_none()
            && req.mode == Some(olem_proto::OlemMode::Full);
        let caller_cache =
            frozen
                .as_ref()
                .filter(|_| probe_callers)
                .and_then(|f| match &f.temp_dir.backing {
                    SnapshotBacking::Persistent(slot) => Some(mutation::CallerCache {
                        dir: slot.meta_dir.clone(),
                        snapshot: f.input_snapshot_id.clone(),
                    }),
                    SnapshotBacking::Ephemeral(_) => None,
                });
        let caller_store = store
            .filter(|_| probe_callers)
            .map(|db| (db.clone(), repo.worktree_id.clone()));
        olem_proto::spawn_blocking_with_disk_io(move || {
            // Share checkout status between Cargo and mutation selection, without
            // narrowing the baseline or querying independent worktrees twice.
            let changes = WorkspaceChanges::default();
            let files = frozen.as_ref().map(|f| ProjectFiles {
                hashes: &f.file_hashes,
                prefix: "",
                root: &r,
                changes: &changes,
            });
            let plan = if let Some(argv) = req.argv.as_ref() {
                VerifyPlan::from_subplans(
                    vec![VerifySubPlan::simple(
                        "direct-argv",
                        vec![direct_argv_report(OsStr::new(&argv[0]), &argv[1..])],
                        "direct argv command supplied by caller",
                    )],
                    Vec::new(),
                )
            } else if explicit_cmds && req.commands.is_empty() {
                // 显式命令全部由规则负责时，不能额外启动自动测试。
                None
            } else {
                resolve_verify_plan_with_hashes(&r, &s, &req, effective_allow_network, files)?
            };
            let selection = match (files, &plan) {
                (Some(files), Some(plan)) => {
                    let graphs = caller_store
                        .as_ref()
                        .map_or_else(Vec::new, |(db, worktree)| db.cached_call_graphs(worktree));
                    mutation::plan_selection(
                        files,
                        plan,
                        &req,
                        &graphs,
                        caller_store,
                        mutation::CallerCaches {
                            disk: caller_cache,
                            outlines,
                        },
                        &s,
                    )
                }
                _ => mutation::SelectionPlan::Ready(Ok(None)),
            };
            anyhow::Ok((frozen, _verify_permit, plan, selection))
        })
        .await
        .context("verify planner panicked")??
    };
    let snapshot_isolated = frozen
        .as_ref()
        .is_some_and(|f| f.shared_dependencies.is_none());
    let snapshot_id = frozen
        .as_ref()
        .map_or_else(String::new, |f| f.input_snapshot_id.clone());
    let plan_opt = match plan_opt {
        Some(plan) => Some(plan),
        None if request.rules => VerifyPlan::from_subplans(
            vec![VerifySubPlan::simple(
                "custom-shell",
                Vec::new(),
                "no automatic verification plan; executing configured rules",
            )],
            if explicit_cmds {
                Vec::new()
            } else {
                vec!["no automatic verification plan was available".into()]
            },
        ),
        None => None,
    };
    let Some(mut plan) = plan_opt else {
        return Ok(VerifyResponse {
            input_snapshot_id: snapshot_id,
            sandbox_backend: sandbox_spec.label,
            workspace_cloned: !local,
            write_fenced: !local && sandbox_spec.write_fenced,
            network_isolated: sandbox_spec.network_isolated,
            snapshot_isolated,
            queue_wait_ms,
            ..abort(
                1,
                "unknown",
                "no supported toolchain manifest (Cargo.toml / package.json / pyproject.toml / go.mod / pom.xml / build.gradle / CMakeLists.txt) found",
                "entire repository",
                shell_checks,
                "Unable to detect verification toolchain; provide explicit `commands`.".into(),
            )
        });
    };
    let plan_id = hash_verify_plan_id(request, &plan);
    let _python_runner = if is_direct_argv {
        None
    } else {
        python::prepare(&plan, &canon_root, &canon_target_dir, &mut sandbox_spec)?
    };
    if !explicit_cmds && !is_direct_argv {
        shell_checks.extend(plan.commands().map(check_shell_syntax));
    }
    let local_files = if local
        && configured_rules
            .as_ref()
            .is_some_and(|rules| rules.iter().any(|r| r.has_test_mapping()))
    {
        collect_verify_rel_files(&snap_path, None)?
    } else {
        Vec::new()
    };
    let mut run = VerifyRun {
        sandbox: &sandbox_spec,
        snapshot: &snap_path,
        target_dir: &canon_target_dir,
        deadline: Instant::now() + verify_command_timeout(),
        output: String::new(),
        commands: Vec::new(),
        clean_ns: 0,
        direct_argv: request.argv.clone(),
        direct_argv_workdir: request.argv_workdir.clone(),
    };
    let baseline_exec_started = Instant::now();
    let mut failure = None;
    let mut commands_succeeded = true;
    let mut executed_test_count = None::<usize>;
    let mut all_counted = true;
    let mut empty_suite = false;
    let mut executed_ranges = Vec::new();

    for (index, sub) in plan.subplans.iter_mut().enumerate() {
        if Instant::now() >= run.deadline {
            failure.get_or_insert((index, 124, 0..0));
            commands_succeeded = false;
            for pending in &plan.subplans[index..] {
                plan.extra_uncovered.push(format!(
                    "{} test suite was not executed because verification timeout expired",
                    pending.toolchain
                ));
            }
            break;
        }
        let mut first = run.commands.len();
        let mut outcome = run.execute(sub, None).await?;
        let no_collection = outcome.exit == 5 && sub.toolchain == "pytest";
        if outcome.empty
            && (outcome.exit == 0 || no_collection)
            && !sub.fallback_commands.is_empty()
        {
            run.output.push_str("\n[olem_verify] Targeted affected filter executed 0 tests; escalating to package/workspace test targets...\n");
            // Replaying the empty pytest filter would stop mutation at exit 5.
            if no_collection {
                first = run.commands.len();
            }
            sub.commands = std::mem::take(&mut sub.fallback_commands);
            outcome = run.execute(sub, Some(&mut shell_checks)).await?;
            sub.selection_rationale.push_str(
                " -> escalated to package/workspace targets after 0 isolated tests matched",
            );
            sub.uncovered_scope = std::mem::take(&mut sub.fallback_uncovered);
        }
        if outcome.empty && !explicit_cmds {
            sub.uncovered_scope.push(format!(
                "0 test cases executed in {} test command(s)",
                sub.toolchain
            ));
            run.output.push_str("\n[olem_verify] 0 test cases were executed; refusing to report behavioral verification PASS.\n");
        }
        executed_ranges.push(first..run.commands.len());
        commands_succeeded &= outcome.exit == 0;
        empty_suite |= outcome.empty;
        if outcome.exit != 0 && !outcome.empty {
            failure.get_or_insert((index, outcome.exit, outcome.last_output));
        }
        if let Some(n) = outcome.tests {
            executed_test_count = Some(executed_test_count.unwrap_or(0).saturating_add(n));
        }
        all_counted &= outcome.tests.is_some_and(|n| n > 0);
    }
    let baseline_had_commands = !run.commands.is_empty();
    // A real failure takes precedence. Keep empty targets in uncovered_scope.
    let zero_tests_executed = empty_suite && failure.is_none();
    let baseline_passed = commands_succeeded && !empty_suite;
    let mut all_passed = baseline_passed;
    let mut final_exit = match &failure {
        Some((_, exit, _)) => *exit,
        None if explicit_cmds && !commands_succeeded => 5,
        None if empty_suite => 68,
        None => 0,
    };
    let rule_summary = if let Some(configured) = &configured_rules {
        Some(
            execute_configured_rules(
                &mut run,
                &canon_root,
                frozen
                    .iter()
                    .flat_map(|f| f.file_hashes.keys().map(String::as_str))
                    .chain(local_files.iter().map(|s| s.as_ref())),
                configured,
                request,
                baseline_passed,
                &mut shell_checks,
            )
            .await?,
        )
    } else {
        None
    };
    let baseline_exec_ms = baseline_exec_started.elapsed().as_millis() as u64;
    if let Some(summary) = &rule_summary
        && !summary.passed
    {
        all_passed = false;
        commands_succeeded = false;
        if baseline_passed {
            final_exit = summary.first_failure_exit.unwrap_or(68);
        }
    }
    let actual_executed_targets = run.commands;
    let diagnostic_snapshot = if !is_direct_argv
        && let Some((index, exit, output)) = failure
        && exit != 124
        && !local
    {
        let sub = &plan.subplans[index];
        Some(
            dap::capture_failure_diagnostic(
                &sandbox_spec,
                &sub.exec_dir(&snap_path),
                &canon_target_dir,
                &sub.toolchain,
                &run.output[output],
                &actual_executed_targets[executed_ranges[index].clone()],
            )
            .await,
        )
    } else {
        None
    };

    let mutation_selection = match mutation_selection {
        mutation::SelectionPlan::Ready(result) => result,
        mutation::SelectionPlan::Detect(task) => task.await.context("mutation planner panicked")?,
    };
    let mutation_report = if all_passed
        && baseline_had_commands
        && let Some(frozen) = &frozen
    {
        let mutation_selection = match mutation_selection {
            Ok(Some(selection)) => Ok(selection
                .with_runtime(&canon_root, &snap_path, frozen, &plan_id)
                .await?),
            other => other,
        };
        match mutation_selection {
            Ok(None) => None,
            Err(reason) => Some(mutation::empty_report("automatic".into(), Some(reason))),
            Ok(Some(selection)) => {
                let (toolchain, targets, subdir) = select_mutation_subplan(
                    &plan,
                    &actual_executed_targets,
                    &executed_ranges,
                    &selection.files,
                );
                if let Some(selection) = selection.for_project(subdir, toolchain) {
                    let project = subdir.map(|dir| canon_root.join(dir));
                    let snapshot = subdir.map(|dir| snap_path.join(dir));
                    mutation::run_mutation_testing(
                        project.as_deref().unwrap_or(&canon_root),
                        &repo.common_dir,
                        snapshot.as_deref().unwrap_or(&snap_path),
                        &canon_target_dir,
                        &frozen.cow_backend,
                        toolchain,
                        &targets,
                        selection,
                        baseline_exec_ms,
                        &sandbox_spec.client_env,
                    )
                    .await
                    .with_context(|| {
                        format!("stage=mutation snapshot={}", frozen.input_snapshot_id)
                    })?
                } else {
                    None
                }
            }
        }
    } else {
        None
    };

    if !all_passed
        && snapshot_isolated
        && let Some(link) = missing_node_link(&canon_root, &snap_path, &node_roots, &run.output)
    {
        run.output.push_str(&format!(
            "\n[olem_verify] stage=dependency_link path={link:?} points outside the workspace and was excluded from the snapshot. Install the dependency locally or verify from a workspace containing both packages.\n"
        ));
    }
    let shared_dependencies = frozen.as_ref().and_then(|f| f.shared_dependencies);
    let timings = frozen.map(|f| f.timings).unwrap_or_default();
    drop(_verify_permit);

    if let Some(reason) = shared_dependencies {
        let detail = format!(
            "node_modules uses live workspace dependencies ({reason}). Changes during verification can affect results."
        );
        olem_proto::log_daemon_event(
            "warn",
            "verify_shared_dependencies",
            &format!("snapshot={snapshot_id} {detail}"),
        );
        plan.extra_uncovered.push(detail);
    }
    let proc_t0 = Instant::now();
    let mut open_warning = None;
    let local_store = if local {
        match StoreHandle::open(repo.db_path()) {
            Ok(store) => {
                repo.remember_project();
                Some(store)
            }
            Err(err) => {
                open_warning = Some(format!("stage=verify_store_open: {err:#}"));
                None
            }
        }
    } else {
        None
    };
    let store = store.or(local_store.as_ref());
    let log_source = if is_direct_argv {
        olem_firewall::LogSource::Exec
    } else {
        olem_firewall::LogSource::Verify {
            passed: all_passed,
            zero_tests: zero_tests_executed,
        }
    };
    let processed = process_output(store, log_source, &run.output).await;
    let log_clean_ms = run.clean_ns / 1_000_000;
    let log_process_ms = log_clean_ms.saturating_add(proc_t0.elapsed().as_millis() as u64);
    // Account once at the log boundary, including inline apply and local verification.
    if let Some(store) = store {
        let hint_bytes = processed
            .spill_id
            .as_ref()
            .filter(|id| !processed.text.contains(id.as_str()))
            .map_or(0, |id| "\nspill_id=".len() + id.len());
        let telemetry_tool = if is_direct_argv {
            "olem_exec"
        } else {
            "olem_verify"
        };
        if let Err(err) = store
            .record_telemetry(
                &repo.worktree_id,
                telemetry_tool,
                0,
                processed.raw_bytes as u64,
                (processed.folded_bytes + hint_bytes) as u64,
                processed.redaction_count as u64,
                &plan.toolchain,
            )
            .await
        {
            olem_proto::log_daemon_event(
                "warn",
                "verify_telemetry_failed",
                &format!("worktree={} error={err:#}", repo.worktree_id),
            );
        }
    }
    if let Some(store) = local_store {
        store.shutdown().await;
    }
    let phase_timings = VerifyPhaseTimings {
        queue_wait_ms,
        pre_scan_ms,
        command_ms: baseline_exec_ms.saturating_sub(log_clean_ms),
        log_process_ms,
        self_current_rss_bytes: olem_proto::current_live_rss_bytes(),
        peak_rss_bytes: olem_proto::current_peak_rss_bytes(),
        ..timings
    };
    let mut uncovered_scope = plan.uncovered_scope();
    let rule_results = if let Some(summary) = rule_summary {
        uncovered_scope.extend(summary.uncovered_scope);
        summary.results
    } else {
        Vec::new()
    };
    let verified_scope = if !all_passed {
        olem_proto::VerifiedCoverage::Uncovered
    } else if explicit_cmds || is_direct_argv {
        olem_proto::VerifiedCoverage::ExplicitCommands
    } else if uncovered_scope.is_empty()
        && all_counted
        // An affected run can select just one nested project without enumerating
        // its siblings. Its full test suite only covers that project.
        && (request.scope == VerifyScope::Full || plan.work_subdir.is_none())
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
    let input_label = if local {
        "none (live worktree)"
    } else {
        snapshot_id.as_str()
    };
    let banner = if all_passed {
        let coverage_note = if verified_scope == olem_proto::VerifiedCoverage::ExplicitCommands {
            "Only explicit command(s) executed; automatic workspace test suite was not run."
        } else if shared_dependencies.is_some() {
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
            request.scope, tests_label, input_label, sandbox_spec.label, coverage_note
        )
    } else if zero_tests_executed {
        format!(
            "[Verified UNCOVERED | scope={:?} | verified=uncovered | tests={} | snapshot={}] At least one test target executed 0 cases. Check uncovered_scope.\n",
            request.scope,
            executed_test_count.unwrap_or(0),
            input_label,
        )
    } else {
        let diag_line = diagnostic_snapshot
            .as_ref()
            .map(dap::format_snapshot_summary_line)
            .unwrap_or_default();
        format!(
            "[Verified FAIL | scope={:?} | verified=uncovered | snapshot={} | exit={}]\n{diag_line}",
            request.scope, input_label, final_exit
        )
    };

    Ok(VerifyResponse {
        passed: all_passed,
        commands_succeeded,
        exit_code: final_exit,
        scope: request.scope,
        verified_scope,
        selection_rationale: plan.selection_rationale(),
        toolchain: plan.toolchain,
        executed_targets: actual_executed_targets
            .iter()
            .map(|cmd| command_for_report(cmd))
            .collect(),
        executed_test_count,
        zero_tests_executed,
        uncovered_scope,
        shell_checks,
        rule_results,
        raw_bytes: processed.raw_bytes,
        folded_bytes: processed.folded_bytes,
        output: if is_direct_argv {
            processed.text
        } else {
            format!("{banner}{}", processed.text)
        },
        spill_id: processed.spill_id,
        input_snapshot_id: snapshot_id,
        plan_id,
        sandbox_backend: sandbox_spec.label,
        tainted_by_concurrent_edit: false,
        workspace_cloned: !local,
        write_fenced: !local && sandbox_spec.write_fenced,
        network_isolated: sandbox_spec.network_isolated,
        snapshot_isolated,
        queue_wait_ms,
        duration_ms: started.elapsed().as_millis() as u64,
        diagnostic_snapshot,
        mutation_report,
        persistence_warning: processed.spill_warning.or(open_warning),
        phase_timings: Some(phase_timings),
    })
}

enum SnapshotBacking {
    Ephemeral(TempDirGuard),
    Persistent(CacheSlot),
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
            SnapshotBacking::Persistent(slot) => &slot.work_dir,
        }
    }
}

fn is_snapshot_dir(root: &Path, dir: &Path) -> bool {
    dir.starts_with(root)
        && dir
            .ancestors()
            .take_while(|p| p.starts_with(root))
            .all(|p| fs::symlink_metadata(p).is_ok_and(|m| m.is_dir()))
}

impl Drop for SnapshotTempDir {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Restore owner rwx in shallowest-first order before TempDir::drop or next incremental sync
            // so read-only (0555/0500/0400) directories never cause cleanup EACCES or leaked temp dirs.
            let root = self.path();
            for dir in &self.restricted_dirs {
                // A test command can replace a directory or its parent with a link.
                if is_snapshot_dir(root, dir) {
                    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
                }
            }
        }
        #[cfg(windows)]
        if let SnapshotBacking::Ephemeral(t) = &self.backing {
            // Clear FILE_ATTRIBUTE_READONLY on copied regular files before TempDir::drop removes them.
            make_tree_writable_for_remove(t.path());
        }
        if let SnapshotBacking::Persistent(slot) = &self.backing
            && let Some(mut meta) = read_cache_entry_meta(&slot.meta_dir)
        {
            meta.last_used_epoch_secs = current_epoch_secs().max(meta.last_used_epoch_secs);
            write_cache_entry_meta(&slot.meta_dir, &meta);
        }
    }
}

struct FrozenSnapshot {
    temp_dir: SnapshotTempDir,
    shared_dependencies: Option<&'static str>,
    input_snapshot_id: String,
    file_hashes: Arc<FileHashes>,
    cow_backend: String,
    timings: VerifyPhaseTimings,
    links: BTreeMap<String, OsString>,
    /// Files captured outside the regular snapshot walk (tracked or explicitly expected paths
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
    resolve_verify_plan_with_hashes(orig_root, work_root, request, false, None).unwrap_or_else(
        |error| {
            eprintln!("stage=verify_plan_id root={work_root:?} error={error:#}");
            None
        },
    )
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
        || has_phpunit_config(dir)
        || (dir.join("composer.json").is_file()
            && (dir.join("tests").is_dir()
                || dir.join("vendor/bin/phpunit").is_file()
                || dir.join("vendor/bin/pest").is_file()
                || composer_has_test_script(dir)))
}

fn enclosing_manifest_subdir(work_root: &Path, rel_file: &str) -> Option<String> {
    let trimmed = rel_file.trim_start_matches("./");
    let full = work_root.join(trimmed);
    let mut cur = full.parent();
    while let Some(dir) = cur {
        if dir == work_root {
            break;
        }
        if has_supported_verify_manifest(dir)
            && let Ok(rel) = dir.strip_prefix(work_root)
        {
            let s = slash_path(rel);
            if !s.is_empty() {
                return Some(s);
            }
        }
        cur = dir.parent();
    }
    None
}

fn select_mutation_subplan<'a>(
    plan: &'a VerifyPlan,
    targets: &'a [String],
    ranges: &[std::ops::Range<usize>],
    changed_files: &[String],
) -> (&'a str, Cow<'a, [String]>, Option<&'a Path>) {
    let executed = &plan.subplans;
    if let [only] = executed.as_slice() {
        return (
            &only.toolchain,
            Cow::Borrowed(&targets[ranges[0].clone()]),
            only.work_subdir.as_deref(),
        );
    }
    let (families, _) = classify_changed_file_families(changed_files);
    let mut chosen = executed
        .iter()
        .position(|s| families.contains(toolchain_language_family(&s.toolchain)))
        .or_else(|| executed.iter().position(|s| s.toolchain == "cargo"))
        .unwrap_or(0);
    let mut best = 0;
    for (i, sub) in executed.iter().enumerate() {
        let Some(dir) = &sub.work_subdir else {
            continue;
        };
        let dir = slash_path(dir);
        // A nested project can run several toolchains. Count only files
        // that this particular baseline can verify.
        let hits = changed_files
            .iter()
            .filter_map(|file| strip_subproject(file, &dir))
            .filter(|file| mutation_toolchain_matches(&sub.toolchain, file))
            .count();
        if hits > best {
            best = hits;
            chosen = i;
        }
    }
    let step = &executed[chosen];
    let mut commands = Cow::Borrowed(&targets[ranges[chosen].clone()]);
    // A single Python project may need both unittest hooks and pytest
    // collection. Mutants must be checked against both parts of the baseline.
    if toolchain_language_family(&step.toolchain) == "python" {
        for (i, sub) in executed.iter().enumerate() {
            if i != chosen
                && sub.work_subdir == step.work_subdir
                && toolchain_language_family(&sub.toolchain) == "python"
            {
                commands
                    .to_mut()
                    .extend_from_slice(&targets[ranges[i].clone()]);
            }
        }
    }
    (&step.toolchain, commands, step.work_subdir.as_deref())
}

fn strip_subproject<'a>(path: &'a str, subdir: &str) -> Option<&'a str> {
    path.trim_start_matches("./")
        .strip_prefix(subdir.trim_end_matches('/'))?
        .strip_prefix('/')
}

fn subproject_files(files: &[String], subdir: &str) -> Vec<String> {
    files
        .iter()
        .filter_map(|path| strip_subproject(path, subdir).map(str::to_owned))
        .collect()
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

fn mutation_toolchain_matches(toolchain: &str, path: &str) -> bool {
    let family = toolchain_language_family(toolchain);
    family == "other" || changed_file_family(path) == Some(family)
}

fn changed_file_family(path: &str) -> Option<&'static str> {
    let base = path.rsplit('/').next().unwrap();
    let ext = Path::new(base)
        .extension()
        .and_then(OsStr::to_str)
        .map(|e| e.to_ascii_lowercase());
    match (base, ext.as_deref()) {
        ("Cargo.toml" | "Cargo.lock" | "rust-toolchain.toml", _) | (_, Some("rs")) => Some("rust"),
        (
            "package.json" | "package-lock.json" | "pnpm-lock.yaml" | "yarn.lock" | "bun.lockb"
            | "tsconfig.json",
            _,
        )
        | (_, Some("js" | "mjs" | "cjs" | "ts" | "mts" | "cts" | "jsx" | "tsx")) => Some("node"),
        ("pyproject.toml" | "pytest.ini" | "requirements.txt" | "setup.py" | "setup.cfg", _)
        | (_, Some("py" | "pyi")) => Some("python"),
        ("go.mod" | "go.sum" | "go.work", _) | (_, Some("go")) => Some("go"),
        ("pom.xml" | "build.gradle" | "build.gradle.kts" | "settings.gradle", _)
        | (_, Some("java" | "kt" | "kts" | "groovy")) => Some("java"),
        ("CMakeLists.txt" | "CTestTestfile.cmake", _)
        | (_, Some("c" | "cc" | "cpp" | "cxx" | "h" | "hh" | "hpp" | "hxx")) => Some("cpp"),
        (
            "composer.json" | "composer.lock" | "phpunit.xml" | "phpunit.xml.dist" | "pest.php"
            | "phpstan.neon" | "phpstan.neon.dist" | "psalm.xml" | "psalm.xml.dist",
            _,
        )
        | (_, Some("php" | "phtml")) => Some("php"),
        _ => None,
    }
}

fn classify_changed_file_families(changed_files: &[String]) -> (BTreeSet<&'static str>, bool) {
    let mut families = BTreeSet::new();
    let mut has_shared_or_unknown = false;
    for path in changed_files {
        if let Some(f) = changed_file_family(path) {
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
        || in_test_dir(rel)
        || rel.starts_with("tests/")
        || rel.starts_with("__tests__/")
        || rel.contains("/tests/")
        || rel.contains("/__tests__/")
}

fn is_example_dir(seg: &str) -> bool {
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
}

fn detect_unexecuted_subprojects(work_root: &Path, rel_files: &[Cow<'_, str>]) -> Vec<String> {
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
        if !matches!(
            base,
            "package.json"
                | "go.mod"
                | "pom.xml"
                | "build.gradle"
                | "build.gradle.kts"
                | "composer.json"
        ) {
            continue;
        }
        if dir.split('/').any(is_example_dir) {
            continue;
        }
        // Both the snapshot index and the filesystem walk give us sorted paths.
        let has_test = |test: fn(&str) -> bool| {
            let prefix = format!("{dir}/");
            let start = rel_files.partition_point(|p| p.as_ref() < prefix.as_str());
            rel_files[start..]
                .iter()
                .map_while(|p| p.strip_prefix(&prefix))
                .any(test)
        };
        let skipped = match base {
            "package.json" if !root_node_has_workspaces => {
                node_package_has_test_script(&work_root.join(dir))
                    || has_test(is_js_ts_test_rel_path)
            }
            "go.mod" if !root_has_go_work => has_test(|p| p.ends_with("_test.go")),
            "pom.xml" if !root_has_pom => has_test(|p| p.ends_with(".java") && in_test_dir(p)),
            "build.gradle" | "build.gradle.kts" if !root_has_gradle => {
                has_test(|p| (p.ends_with(".java") || p.ends_with(".kt")) && in_test_dir(p))
            }
            "composer.json" => {
                let sub = work_root.join(dir);
                has_phpunit_config(&sub)
                    || composer_has_test_script(&sub)
                    || has_test(is_php_test_rel_path)
            }
            _ => false,
        };
        if skipped {
            unexecuted.push(format!(
                "subproject '{rel}' test suite was not executed by root runner"
            ));
        }
    }
    unexecuted
}

fn in_test_dir(path: &str) -> bool {
    path.starts_with("test/") || path.contains("/test/")
}

#[derive(Clone)]
struct FileHash {
    hash: String,
    identity: FileMetaIdentity,
    names: mutation::NameFilter,
}

type FileHashes = BTreeMap<String, FileHash>;
// Request-local. Planning runs on a single blocking worker.
type WorkspaceChanges = std::cell::RefCell<BTreeMap<PathBuf, Result<Arc<Vec<String>>, String>>>;

#[derive(Clone, Copy)]
struct ProjectFiles<'a> {
    hashes: &'a Arc<FileHashes>,
    prefix: &'a str,
    root: &'a Path,
    changes: &'a WorkspaceChanges,
}

// A parent repository only reports a nested repository as a directory or
// submodule. Keep changes from each checkout in workspace-relative form.
fn checkout_scope<'a>(root: &Path, subdir: &'a Path) -> &'a Path {
    subdir
        .ancestors()
        .take_while(|dir| !dir.as_os_str().is_empty())
        .find(|dir| {
            let path = root.join(dir);
            path.join(".git").exists() || path.join(".svn/wc.db").is_file()
        })
        .unwrap_or(Path::new(""))
}

impl<'a> ProjectFiles<'a> {
    fn changes(self, scope: &Path) -> Result<Arc<Vec<String>>, String> {
        self.changes
            .borrow_mut()
            .entry(scope.to_owned())
            .or_insert_with(|| changes_in_scope(self.root, scope))
            .clone()
    }

    fn iter(self) -> impl Iterator<Item = (&'a str, &'a str)> + Clone {
        use std::ops::Bound::{Included, Unbounded};
        self.hashes
            .range::<str, _>((Included(self.prefix), Unbounded))
            .map_while(move |(path, file)| {
                Some((path.strip_prefix(self.prefix)?, file.hash.as_str()))
            })
    }
}

fn changes_in_scope(root: &Path, scope: &Path) -> Result<Arc<Vec<String>>, String> {
    let mut paths = detect_changed_files(&root.join(scope)).map_err(|e| format!("{e:#}"))?;
    if !scope.as_os_str().is_empty() {
        let prefix = format!("{}/", slash_path(scope));
        for path in &mut paths {
            path.insert_str(0, &prefix);
        }
    }
    Ok(Arc::new(paths))
}

fn resolve_verify_plan_direct(
    orig_root: &Path,
    work_root: &Path,
    request: &VerifyRequest,
    allow_network: bool,
    file_hashes: Option<ProjectFiles<'_>>,
) -> Result<Option<VerifyPlan>> {
    if !request.commands.is_empty() {
        let explicit = VerifySubPlan::simple(
            "custom-shell",
            python::explicit_commands(orig_root, request),
            "explicit commands supplied by caller",
        );
        return Ok(VerifyPlan::from_subplans(vec![explicit], Vec::new()));
    }

    let rel_files = collect_verify_rel_files(work_root, file_hashes)?;
    let mut discovered = Vec::new();
    // A manifest used only for tooling must not displace a runnable suite.
    let mut fallback = None;
    if work_root.join("Cargo.toml").is_file() {
        discovered.push(plan_cargo_verify(
            orig_root,
            work_root,
            request,
            file_hashes,
        ));
    }
    if work_root.join("package.json").is_file() {
        let has_script = node_package_has_test_script(work_root);
        let node = plan_node_verify(has_script, request);
        if has_script || rel_files.iter().any(|p| is_js_ts_test_rel_path(p)) {
            discovered.push(node);
        } else {
            fallback = Some(node);
        }
    }

    let python = python::plan(orig_root, work_root, request, &rel_files, false)?;
    if python.is_empty() && work_root.join("pyproject.toml").is_file() {
        fallback
            .get_or_insert_with(|| python::plan_pytest(orig_root, work_root, request, None, false));
    }
    discovered.extend(python);

    if work_root.join("go.mod").is_file() {
        discovered.push(plan_go_verify(request));
    }
    discovered.extend(plan_java_verify(work_root, request, allow_network)?);
    discovered.extend(plan_ctest_verify(work_root));
    if let Some((php, has_tests)) = plan_php_verify(orig_root, work_root, request, &rel_files) {
        if has_tests {
            discovered.push(php);
        } else {
            fallback.get_or_insert(php);
        }
    }
    if discovered.is_empty() {
        discovered.extend(fallback.or_else(|| plan_makefile_verify(work_root)));
    }

    let mut extra_uncovered = detect_unexecuted_subprojects(work_root, &rel_files);
    if discovered.len() > 1
        && request.scope == VerifyScope::Affected
        && !request.changed_files.is_empty()
    {
        let (families, has_shared) = classify_changed_file_families(&request.changed_files);
        if !has_shared
            && discovered
                .iter()
                .any(|s| families.contains(toolchain_language_family(&s.toolchain)))
        {
            discovered.retain(|sub| {
                let fam = toolchain_language_family(&sub.toolchain);
                if families.contains(fam) {
                    return true;
                }
                extra_uncovered.push(format!(
                    "{} test suite skipped in affected mode (no {fam} files in changed_files; run scope=\"full\" for complete polyglot coverage)",
                    sub.toolchain
                ));
                false
            });
        }
    }
    Ok(VerifyPlan::from_subplans(discovered, extra_uncovered))
}

fn resolve_verify_plan_with_hashes(
    orig_root: &Path,
    work_root: &Path,
    request: &VerifyRequest,
    allow_network: bool,
    files: Option<ProjectFiles<'_>>,
) -> Result<Option<VerifyPlan>> {
    let mut normalized = Cow::Borrowed(request);
    // The isolated snapshot omits .svn. Resolve local changes against the original
    // checkout before deciding which subproject and language suites are affected.
    if request.scope == VerifyScope::Affected
        && request.commands.is_empty()
        && request.changed_files.is_empty()
        && olem_proto::svn::working_copy_root(orig_root).is_some()
    {
        let changes = match files {
            Some(project) => project.changes(Path::new("")),
            None => changes_in_scope(orig_root, Path::new("")),
        };
        match changes {
            Ok(paths) => normalized.to_mut().changed_files = Arc::unwrap_or_clone(paths),
            Err(error) => {
                normalized.to_mut().scope = VerifyScope::Full;
                let mut plan = resolve_verify_plan_with_hashes(
                    orig_root,
                    work_root,
                    &normalized,
                    allow_network,
                    files,
                )?;
                if let Some(plan) = &mut plan {
                    plan.subplans[0].selection_rationale.insert_str(
                        0,
                        &format!("SVN status unavailable ({error}). Running full verification. "),
                    );
                }
                return Ok(plan);
            }
        }
    }
    for (i, path) in request.changed_files.iter().enumerate() {
        if let Cow::Owned(alias) = request_path(orig_root, path) {
            normalized.to_mut().changed_files[i] = alias;
        }
    }
    let request = normalized.as_ref();
    if !request.commands.is_empty() || has_supported_verify_manifest(work_root) {
        return resolve_verify_plan_direct(orig_root, work_root, request, allow_network, files);
    }

    let plan_for = |sub: &str| -> Result<Option<VerifyPlan>> {
        let mut sub_req = request.clone();
        sub_req.worktree_root = Some(orig_root.to_owned());
        sub_req.changed_files = subproject_files(&request.changed_files, sub);
        let prefix = format!("{sub}/");
        let mut plan = resolve_verify_plan_direct(
            &orig_root.join(sub),
            &work_root.join(sub),
            &sub_req,
            allow_network,
            files.map(|project| ProjectFiles {
                prefix: &prefix,
                ..project
            }),
        )?;
        if let Some(plan) = &mut plan {
            plan.set_work_subdir(PathBuf::from(sub));
        }
        Ok(plan)
    };

    // An affected run prioritizes the project with the most changed files,
    // with project path breaking ties. A full run always visits every project.
    let mut counts = BTreeMap::new();
    let mut outside_projects = 0usize;
    if request.scope == VerifyScope::Affected {
        for file in &request.changed_files {
            if let Some(sub) = enclosing_manifest_subdir(work_root, file) {
                *counts.entry(sub).or_insert(0usize) += 1;
            } else {
                outside_projects += 1;
            }
        }
    }
    let rel_files;
    let nested: Vec<_> = if counts.is_empty() {
        rel_files = collect_verify_rel_files(work_root, files)?;
        let mut projects: BTreeSet<_> = olem_proto::try_discover_nested_manifest_roots(work_root)?
            .into_iter()
            .filter(|(rel, _)| has_supported_verify_manifest(&work_root.join(rel)))
            .map(|(rel, _)| rel)
            .collect();
        // Container discovery only lists top-level projects. Look through
        // source directories for runnable packages, never fixtures or packages
        // already owned by a parent project.
        for rel in &rel_files {
            if let Some(dir) = rel.strip_suffix("/package.json")
                && !dir.split('/').any(is_example_dir)
                && !projects.contains(dir)
                && node_package_has_test_script(&work_root.join(dir))
            {
                projects.insert(dir.to_owned());
            }
        }
        projects
            .iter()
            .filter(|dir| {
                !dir.match_indices('/')
                    .any(|(i, _)| projects.contains(&dir[..i]))
            })
            .cloned()
            .collect()
    } else {
        rel_files = Vec::new();
        let mut projects: Vec<_> = counts.keys().cloned().collect();
        projects.sort_by_key(|name| std::cmp::Reverse(counts[name]));
        projects
    };
    if !counts.is_empty() || (nested.len() == 1 && request.scope != VerifyScope::Full) {
        let chosen = &nested[0];
        let Some(mut plan) = plan_for(chosen)? else {
            return Ok(None);
        };
        plan.subplans[0]
            .selection_rationale
            .insert_str(0, &format!("[subproject: {chosen}/] "));
        if outside_projects > 0 {
            plan.extra_uncovered.push(format!(
                "{outside_projects} changed file(s) outside any detected subproject were not tested in '{chosen}/'"
            ));
        }
        for other in &nested[1..] {
            plan.extra_uncovered.push(format!(
                "changed files in sibling subproject '{other}/' were not covered by single-toolchain run in '{chosen}/'"
            ));
        }
        return Ok(Some(plan));
    }

    if !nested.is_empty() {
        let mut subplans = Vec::new();
        let mut extra_uncovered = Vec::new();
        for sub in &nested {
            if let Some(plan) = plan_for(sub)? {
                for mut step in plan.subplans {
                    step.selection_rationale =
                        format!("[subproject: {sub}/] {}", step.selection_rationale);
                    subplans.push(step);
                }
                extra_uncovered.extend(plan.extra_uncovered);
            } else {
                extra_uncovered.push(format!(
                    "subproject '{sub}/' has a manifest but no runnable test command was detected"
                ));
            }
        }
        let projects: HashSet<_> = nested.iter().map(String::as_str).collect();
        let outside = |path: &str| {
            let path = path.trim_start_matches("./");
            !path
                .match_indices('/')
                .any(|(end, _)| projects.contains(&path[..end]))
        };
        let loose: Vec<_> = rel_files
            .iter()
            .filter(|path| outside(path))
            .map(|path| Cow::Borrowed(path.as_ref()))
            .collect();
        let mut loose_req = request.clone();
        loose_req.changed_files.retain(|path| outside(path));
        subplans.extend(python::plan(
            orig_root, work_root, &loose_req, &loose, true,
        )?);
        if let Some(plan) = VerifyPlan::from_subplans(subplans, extra_uncovered) {
            return Ok(Some(plan));
        }
    }
    let steps = if let Some(step) =
        plan_ctest_verify(work_root).or_else(|| plan_makefile_verify(work_root))
    {
        vec![step]
    } else {
        python::plan(orig_root, work_root, request, &rel_files, false)?
    };
    Ok(VerifyPlan::from_subplans(steps, Vec::new()))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VerifyWalk {
    Snapshot,
    Project,
    Sources,
}

fn verification_walk(root: &Path, purpose: VerifyWalk) -> ignore::Walk {
    verification_walker(root, purpose, olem_proto::resolve_global_gitignore()).build()
}

fn verification_walker(
    root: &Path,
    purpose: VerifyWalk,
    global_ignore: Option<PathBuf>,
) -> WalkBuilder {
    let extra = olem_proto::load_workspace_ignore_config(root);
    let patterns = olem_graph::build_extra_ignore_matcher(root, &extra);
    let has_root_gi = olem_proto::root_has_gitignore_coverage(root);
    let snapshot = purpose == VerifyWalk::Snapshot;
    let prune = if snapshot {
        olem_proto::should_prune_verify_snapshot_entry
    } else {
        olem_proto::should_prune_walk_entry
    };
    let mut walker = WalkBuilder::new(root);
    walker
        .hidden(!snapshot)
        .require_git(false)
        .git_global(false)
        .max_depth(match purpose {
            VerifyWalk::Snapshot => None,
            VerifyWalk::Project => Some(8),
            VerifyWalk::Sources => Some(12),
        });
    if let Some(g) = global_ignore {
        let _ = walker.add_ignore(g);
    }
    let root = root.to_owned();
    walker.filter_entry(move |entry| {
        if entry.depth() == 0 {
            return true;
        }
        let name = entry.file_name().to_string_lossy();
        let is_dir = entry.file_type().is_some_and(|ft| ft.is_dir());
        let path = entry.path();
        if (purpose == VerifyWalk::Project && is_dir && name == "site-packages")
            || (snapshot && is_olem_transient_staging_file(&name, is_dir))
            || patterns
                .as_ref()
                .is_some_and(|p| p.matched(path, is_dir).is_ignore())
            || prune(&root, path, &name, is_dir, &root, has_root_gi, Some(&extra))
        {
            return false;
        }
        true
    });
    walker
}

fn collect_verify_rel_files<'a>(
    work_root: &Path,
    file_hashes: Option<ProjectFiles<'a>>,
) -> Result<Vec<Cow<'a, str>>> {
    if let Some(files) = file_hashes {
        return Ok(files.iter().map(|(path, _)| Cow::Borrowed(path)).collect());
    }
    let mut found = Vec::new();
    for entry in verification_walk(work_root, VerifyWalk::Project) {
        let entry = entry.with_context(|| format!("stage=verify_discovery root={work_root:?}"))?;
        if entry.file_type().is_some_and(|ft| ft.is_file()) {
            found.push(Cow::Owned(slash_path(
                entry.path().strip_prefix(work_root)?,
            )));
        }
    }
    found.sort_unstable();
    found.dedup();
    Ok(found)
}

fn find_matching_java_test_stems(
    work_root: &Path,
    changed_files: &[String],
) -> Result<Vec<String>> {
    let mut wanted = BTreeSet::new();
    for norm in changed_files {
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
        return Ok(Vec::new());
    }
    let mut found = BTreeSet::new();
    for entry in verification_walk(work_root, VerifyWalk::Sources) {
        let entry = entry.with_context(|| format!("stage=verify_discovery root={work_root:?}"))?;
        let p = entry.path();
        if p.is_file()
            && p.extension().and_then(OsStr::to_str) == Some("java")
            && let Some(stem) = p.file_stem().and_then(OsStr::to_str)
            && wanted.contains(stem)
        {
            found.insert(stem.to_string());
        }
    }
    Ok(found.into_iter().collect())
}

fn plan_java_verify(
    root: &Path,
    request: &VerifyRequest,
    allow_network: bool,
) -> Result<Option<VerifySubPlan>> {
    let Some(project) = JavaRunner::detect(root) else {
        return Ok(None);
    };
    let (tool, label, full, rationale) = match project {
        JavaRunner::Maven(runner) => {
            let offline = if allow_network { "" } else { " -o" };
            (
                "maven",
                "Maven",
                format!("{runner} -B{offline} test"),
                "detected Maven project (pom.xml); running mvn test",
            )
        }
        JavaRunner::Gradle {
            command: runner, ..
        } => {
            let hash = blake3::hash(root.to_string_lossy().as_bytes()).to_hex();
            let cache = std::env::temp_dir().join(format!("olem-gradle-proj-{}", &hash[..12]));
            let offline = if allow_network { "" } else { " --offline" };
            let cmd = format!(
                "{runner} --no-daemon --console=plain{offline} --project-cache-dir {} test",
                quote_shell_arg(&cache.to_string_lossy())
            );
            (
                "gradle",
                "Gradle",
                cmd,
                "detected Gradle project; running gradle test (--no-daemon)",
            )
        }
    };
    let matched = if request.scope == VerifyScope::Affected {
        find_matching_java_test_stems(root, &request.changed_files)?
    } else {
        Vec::new()
    };
    if matched.is_empty() {
        return Ok(Some(VerifySubPlan::simple(tool, vec![full], rationale)));
    }
    let (tests, filters) = if matches!(project, JavaRunner::Maven(_)) {
        let select = quote_shell_arg(&format!("-Dtest={}", matched.join(",")));
        (
            "Surefire test(s)",
            format!("{select} -Dsurefire.failIfNoSpecifiedTests=false"),
        )
    } else {
        let filters = matched
            .iter()
            .map(|name| format!("--tests {}", quote_shell_arg(&format!("*{name}"))))
            .collect::<Vec<_>>()
            .join(" ");
        ("tests", filters)
    };
    let mut step = VerifySubPlan::with_fallback(
        tool,
        vec![format!("{full} {filters}")],
        vec![full],
        format!(
            "detected {label} project; running targeted {tests} for {} matched class(es)",
            matched.len()
        ),
    );
    step.uncovered_scope.push(format!(
        "other {label} test classes outside affected selection were not verified (run scope=\"full\" for complete coverage)"
    ));
    Ok(Some(step))
}

fn plan_ctest_verify(work_root: &Path) -> Option<VerifySubPlan> {
    if work_root.join("build/CTestTestfile.cmake").is_file() {
        return Some(VerifySubPlan::simple(
            "ctest",
            vec!["ctest --test-dir build --output-on-failure".into()],
            "detected CMake/CTest build directory; running ctest",
        ));
    }
    if work_root.join("CTestTestfile.cmake").is_file() {
        return Some(VerifySubPlan::simple(
            "ctest",
            vec!["ctest --output-on-failure".into()],
            "detected CTestTestfile.cmake; running ctest",
        ));
    }
    if work_root.join("CMakeLists.txt").is_file() && work_root.join("build").is_dir() {
        return Some(VerifySubPlan::simple(
            "ctest",
            vec!["cmake --build build && ctest --test-dir build --output-on-failure".into()],
            "detected CMakeLists.txt with build/; building and running ctest",
        ));
    }
    None
}

fn plan_makefile_verify(work_root: &Path) -> Option<VerifySubPlan> {
    if fs::read_to_string(work_root.join("Makefile"))
        .is_ok_and(|t| t.starts_with("test:") || t.contains("\ntest:"))
    {
        return Some(VerifySubPlan::simple(
            "make",
            vec!["make test".into()],
            "detected Makefile `test:` target; running make test",
        ));
    }
    None
}

fn plan_go_verify(request: &VerifyRequest) -> VerifySubPlan {
    if request.scope == VerifyScope::Full {
        return VerifySubPlan::simple(
            "go",
            vec!["go test ./...".into()],
            "detected Go module; running full go test ./...",
        );
    }
    let dirs: BTreeSet<String> = request
        .changed_files
        .iter()
        .filter(|n| n.ends_with(".go"))
        .map(|n| {
            Path::new(&n)
                .parent()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default()
        })
        .collect();
    if dirs.is_empty() {
        return VerifySubPlan::simple(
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
                format!("go test {}", quote_shell_arg(&format!("./{d}")))
            }
        })
        .collect();
    let n = commands.len();
    let mut plan = VerifySubPlan::with_fallback(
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
        let rest = ["ok", "?", "FAIL"].iter().find_map(|p| {
            t.strip_prefix(p)
                .filter(|r| r.starts_with(char::is_whitespace))
        });
        let Some(rest) = rest else {
            continue;
        };
        let is_empty_marker = t.contains("[no test files]") || t.contains("[no tests to run]");
        // Match real `go test` package summaries (tab-separated status or empty marker)
        // rather than arbitrary stdout log lines like "ok cache warmed in 2ms".
        let is_pkg_summary = is_empty_marker
            || t.contains('\t')
                && (rest.contains("(cached)")
                    || rest.trim().ends_with('s')
                    || rest.contains("coverage:"));
        if !is_pkg_summary {
            continue;
        }
        pkg_lines += 1;
        if !is_empty_marker {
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
        for (section, key, value) in olem_proto::toml_fields::settings(&raw) {
            if section == "verify" && key == "allow_network" {
                let value = value.trim_matches(['"', '\'']);
                return value.eq_ignore_ascii_case("true") || value == "1";
            }
        }
    }
    false
}

fn hash_verify_plan_id(request: &VerifyRequest, plan: &VerifyPlan) -> String {
    let mut h = blake3::Hasher::new();
    let scope = request.scope;
    h.update(format!("scope:{scope:?}\0toolchain:{}\0", plan.toolchain).as_bytes());
    // Identical baseline commands can trigger different mutations on an apply replay.
    if request.mode == Some(olem_proto::OlemMode::Full) {
        h.update(b"mode:full\0");
    }
    h.update(
        format!(
            "mutate:{:?}\0rules:{}\0net:{}\0",
            request.mutate, request.rules, request.allow_network
        )
        .as_bytes(),
    );
    if let Some(argv) = request.argv.as_deref() {
        h.update(b"direct_argv:");
        for arg in argv {
            h.update(arg.as_bytes());
            h.update(&[0]);
        }
    }
    if let Some(workdir) = request.argv_workdir.as_deref() {
        h.update(b"argv_workdir:");
        h.update(workdir.as_bytes());
        h.update(&[0]);
    }
    if let Some(ref sub) = plan.work_subdir {
        h.update(b"subdir:");
        h.update(sub.to_string_lossy().as_bytes());
        h.update(&[0]);
    }
    for sub in &plan.subplans {
        h.update(b"sub:");
        h.update(sub.toolchain.as_bytes());
        h.update(&[0]);
        if let Some(ref dir) = sub.work_subdir {
            h.update(b"sub_dir:");
            h.update(dir.to_string_lossy().as_bytes());
            h.update(&[0]);
        }
        for (tag, item) in sub
            .commands
            .iter()
            .map(|c| (b"cmd:".as_slice(), c.as_str()))
            .chain(
                sub.fallback_commands
                    .iter()
                    .map(|c| (b"fb:".as_slice(), c.as_str())),
            )
        {
            h.update(tag);
            h.update(item.as_bytes());
            h.update(&[0]);
        }
        h.update(b"end_sub\0");
    }
    for (tag, item) in plan
        .commands()
        .map(|c| (b"cmd:".as_slice(), c))
        .chain(plan.fallback_commands().map(|c| (b"fb:".as_slice(), c)))
    {
        h.update(tag);
        h.update(item.as_bytes());
        h.update(&[0]);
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
        request,
        &resolve_verify_plan(&canon_orig, &canon_work, request)?,
    ))
}

#[derive(Clone, Default)]
pub(crate) struct SandboxSpec {
    seatbelt_profile: Option<String>,
    #[cfg(target_os = "macos")]
    isolated_tmpdir: Option<Arc<TempDirGuard>>,
    #[cfg(target_os = "linux")]
    linux: Option<LinuxSandbox>,
    write_fenced: bool,
    network_isolated: bool,
    label: String,
    pub(crate) client_env: BTreeMap<String, String>,
    python_bins: Vec<PathBuf>,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl SandboxSpec {
    fn allow_read_directory(&mut self, path: &Path) {
        let canon = olem_proto::normalize_canon_path(path);
        if canon.parent().is_none() || olem_proto::is_user_home_dir(&canon) {
            return;
        }
        #[cfg(target_os = "macos")]
        if let Some(profile) = &mut self.seatbelt_profile {
            let homes =
                collect_macos_home_variants(self.client_env.get("HOME").map(String::as_str));
            if !homes.iter().any(|home| home == path || *home == canon) {
                append_read_directory(profile, path, &homes);
            }
        }
        #[cfg(target_os = "linux")]
        if let Some(linux) = &mut self.linux {
            linux.paths.push((canon, olem_proto::landlock::READ_EXEC));
        }
    }
}

#[cfg(target_os = "macos")]
fn append_read_directory(profile: &mut String, dir: &Path, homes: &[PathBuf]) {
    for path in path_raw_and_canon(dir) {
        for home in homes {
            append_ancestor_metadata_allows(profile, &path, home);
        }
        let s = escape_sbpl_string(&path);
        profile.push_str(&format!(" (allow file-read* (subpath \"{s}\")) "));
    }
}

pub(crate) struct CommandRunResult {
    pub(crate) passed: bool,
    pub(crate) exit_code: i32,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
    pub(crate) timed_out: bool,
}

// DAP sessions keep an interactive child alive while exchanging protocol messages. The shared
// runner handles command verification pipes, while this guard retains DAP's explicit cleanup.
pub(crate) struct VerifyProcessGuard {
    pub(crate) inner: olem_proto::ProcessTreeGuard,
    reaped: bool,
}

impl VerifyProcessGuard {
    pub(crate) fn new(child: &tokio::process::Child, limits: olem_proto::JobQuotaLimits) -> Self {
        Self {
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
        #[cfg(windows)]
        self.inner.wait_terminated(Duration::from_millis(200));
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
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
    homes: &[PathBuf],
    snap_path: &Path,
    target_dir: &Path,
) {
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

    for home_p in homes {
        append_home_rules(
            clauses,
            home_p,
            &[snap_path, target_dir],
            cur_exe.as_deref(),
        );
        for rel in HOME_TOOL_READ_DIRS {
            let p = home_p.join(rel);
            append_ancestor_metadata_allows(clauses, &p, home_p);
            for path in path_raw_and_canon(&p) {
                let s = escape_sbpl_string(&path);
                clauses.push_str(&format!("(allow file-read* (subpath \"{s}\")) "));
            }
        }
        if let Ok(tc) = std::env::var("RUNNER_TOOL_CACHE")
            && !tc.trim().is_empty()
        {
            for cand in path_raw_and_canon(Path::new(&tc)) {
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
            for path in path_raw_and_canon(&home_p.join(rel)) {
                let s = escape_sbpl_string(&path);
                clauses.push_str(&format!("(allow file-write* (subpath \"{s}\")) "));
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
    homes: &[PathBuf],
) {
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
        for p in path_raw_and_canon(&cand) {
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
fn linux_toolchain_writable_dirs() -> Vec<PathBuf> {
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
    candidates
}

#[cfg(target_os = "linux")]
#[derive(Clone)]
struct LinuxSandbox {
    abi: i32,
    paths: Vec<(PathBuf, u64)>,
    isolated_tmpdir: Option<PathBuf>,
}

#[cfg(target_os = "linux")]
impl LinuxSandbox {
    fn new(abi: i32, root: &Path, common: &Path, snap: &Path, target: &Path) -> Self {
        use olem_proto::landlock::{BUILD_TARGET, READ_EXEC, READ_WRITE, SYSTEM_DIRS};
        let mut paths = Vec::new();
        if let Some(home) = std::env::var("HOME").ok().filter(|s| !s.trim().is_empty())
            && Path::new("/usr").exists()
        {
            paths.extend(SYSTEM_DIRS.iter().map(|p| (PathBuf::from(p), READ_EXEC)));
            let home = PathBuf::from(home);
            for rel in HOME_TOOL_READ_DIRS.iter().copied().chain([
                ".cargo/env",
                ".cargo/config",
                ".cargo/config.toml",
            ]) {
                paths.push((home.join(rel), READ_EXEC));
            }
            for key in ["RUNNER_TOOL_CACHE", "CARGO_HOME", "RUSTUP_HOME"] {
                if let Ok(value) = std::env::var(key)
                    && !value.trim().is_empty()
                    && !home.starts_with(&value)
                    && value != "/"
                {
                    paths.push((PathBuf::from(value), READ_EXEC));
                }
            }
        } else {
            paths.push((PathBuf::from("/"), READ_EXEC));
        }
        if fs::symlink_metadata(snap.join("node_modules")).is_ok_and(|m| m.is_symlink()) {
            paths.push((root.join("node_modules"), READ_EXEC));
        }

        // Landlock grants are additive. A writable ancestor would also authorize
        // writes to the original project, Git metadata and shared snapshots.
        let mut protected = discover_all_repo_worktree_roots(root, common);
        protected.push(olem_proto::normalize_canon_path(common));
        protected.push(olem_proto::normalize_canon_path(&olem_cache_root()));
        let overlaps = |path: &Path| {
            protected
                .iter()
                .any(|p| p.starts_with(path) || path.starts_with(p))
        };
        let tmp = olem_proto::normalize_canon_path(&std::env::temp_dir());
        let isolated_tmpdir = if overlaps(&tmp) {
            // The build target is already writable. No separate grant for a child path.
            Some(target.join(".olem-tmp"))
        } else {
            paths.push((tmp, READ_WRITE));
            None
        };
        paths.push((snap.to_owned(), READ_WRITE));
        paths.push((PathBuf::from("/dev"), READ_WRITE));
        paths.push((target.to_owned(), BUILD_TARGET));
        for path in linux_toolchain_writable_dirs() {
            if let Ok(path) = path.canonicalize()
                && !overlaps(&path)
            {
                paths.push((path, READ_WRITE));
            }
        }
        Self {
            abi,
            paths,
            isolated_tmpdir,
        }
    }

    fn attach(&self, cmd: &mut tokio::process::Command, program: &OsStr) -> Result<()> {
        use olem_proto::landlock::{READ_EXEC, Ruleset};
        if let Some(tmp) = &self.isolated_tmpdir {
            fs::create_dir_all(tmp)
                .with_context(|| format!("stage=verify_tmpdir path={}", tmp.display()))?;
        }
        let rules = Ruleset::new(self.abi, false)?;
        for (path, access) in &self.paths {
            rules.allow(path, *access)?;
        }
        let program = Path::new(program);
        if program.is_file() {
            rules.allow(program, READ_EXEC)?;
        }
        rules.attach(cmd);
        Ok(())
    }
}

pub(crate) fn build_sandbox_spec(
    orig_root: &Path,
    common_dir: &Path,
    snap_path: &Path,
    target_dir: &Path,
    cow_backend: &str,
) -> Result<SandboxSpec> {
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
) -> Result<SandboxSpec> {
    #[cfg(target_os = "macos")]
    if Path::new("/usr/bin/sandbox-exec").exists() {
        let mut allow_write = String::from(
            "(allow file-write* (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/dtracehelper\") (literal \"/dev/tty\") (subpath \"/dev/fd\")) ",
        );
        let homes = collect_macos_home_variants(extra_home);
        append_macos_toolchain_write_allows(&mut allow_write, orig_root, common_dir, &homes);

        let tmp = std::env::temp_dir();
        let tmp_paths: Vec<_> = path_raw_and_canon(&tmp).collect();
        let mut isolate_tmp = tmp_paths.iter().any(|dir| {
            homes
                .iter()
                .any(|home| home.starts_with(dir) || dir.starts_with(home))
        });
        let mut deny = String::new();
        append_macos_home_allowlist_rules(&mut deny, allow_network, &homes, snap_path, target_dir);
        // A cache under a writable temporary directory still needs protection. Only
        // the snapshot and build target will be reopened by the final rules.
        for root in discover_all_repo_worktree_roots(orig_root, common_dir)
            .into_iter()
            .chain([common_dir.to_path_buf(), olem_cache_root()])
        {
            for path in path_raw_and_canon(&root) {
                isolate_tmp |= tmp_paths.iter().any(|dir| dir.starts_with(&path));
                let s = escape_sbpl_string(&path);
                deny.push_str(&format!("(deny file-write* (subpath \"{s}\")) "));
            }
        }

        // A temporary directory containing HOME cannot be granted write access.
        // Keep scratch files inside the existing target grant for this run only.
        let isolated_tmpdir = if isolate_tmp {
            let dir = TempDirGuard::new_in(target_dir, ".olem-tmp")
                .with_context(|| format!("stage=verify_tmpdir target={}", target_dir.display()))?;
            Some(Arc::new(dir))
        } else {
            None
        };
        let effective_tmp = isolated_tmpdir
            .as_deref()
            .map_or(tmp.as_path(), TempDirGuard::path);
        let mut net = String::new();
        if !allow_network {
            net.push_str("(deny network*) (allow network-bind (local ip \"localhost:*\")) (allow network-inbound (local ip \"localhost:*\")) (allow network-outbound (remote ip \"localhost:*\")) ");
            for sock_root in
                std::iter::once(snap_path.to_path_buf()).chain(path_raw_and_canon(effective_tmp))
            {
                let s = escape_sbpl_string(&sock_root);
                net.push_str(&format!("(allow network* (local unix-socket (subpath \"{s}\")) (remote unix-socket (subpath \"{s}\"))) "));
            }
        }

        // 4-layer write allowlist: deny all writes -> allow temp/toolchain caches -> re-deny repo/git/$HOME -> re-allow snapshot & target_dir.
        let mut final_allows = String::new();
        for dir in [snap_path, target_dir] {
            append_read_write_allows(&mut final_allows, dir);
        }
        let snap_nm_links_host = fs::symlink_metadata(snap_path.join("node_modules"))
            .is_ok_and(|m| m.file_type().is_symlink());
        let host_nm = orig_root.join("node_modules");
        if snap_nm_links_host && host_nm.exists() {
            append_read_directory(&mut final_allows, &host_nm, &homes);
        }
        return Ok(SandboxSpec {
            isolated_tmpdir,
            seatbelt_profile: Some(format!(
                "(version 1) (allow default) (deny file-write*) {allow_write}{deny}{net}{final_allows}"
            )),
            write_fenced: true,
            network_isolated: !allow_network,
            label: format!("{cow_backend}+seatbelt"),
            ..Default::default()
        });
    }

    #[cfg(target_os = "linux")]
    {
        let abi = olem_proto::landlock::abi_version();
        if abi >= 1 {
            return Ok(SandboxSpec {
                linux: Some(LinuxSandbox::new(
                    abi, orig_root, common_dir, snap_path, target_dir,
                )),
                write_fenced: true,
                label: format!("{cow_backend}+landlock"),
                ..Default::default()
            });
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
    Ok(SandboxSpec {
        label: if cfg!(windows) {
            format!("{cow_backend}+win32-job")
        } else {
            format!("{cow_backend}+unrestricted-cwd")
        },
        ..Default::default()
    })
}

#[cfg(not(windows))]
fn wrap_unix_shell_pipefail(shell_cmd: &str) -> String {
    format!("(set -o pipefail) 2>/dev/null && set -o pipefail\n{shell_cmd}")
}

#[cfg_attr(not(windows), allow(dead_code))]
fn format_windows_cmd_raw_arg(shell_cmd: &str) -> String {
    format!("\"{shell_cmd}\"")
}

fn build_sandboxed_command(
    spec: &SandboxSpec,
    shell_cmd: &str,
    target_dir: &Path,
) -> Result<tokio::process::Command> {
    #[cfg(windows)]
    {
        let mut cmd = tokio::process::Command::new("cmd.exe");
        apply_spec_env(&mut cmd, spec, target_dir);
        let command = python::activate(spec, shell_cmd, &mut cmd)?;
        // cmd.exe /s /c strips the outer quotes and needs the inner quotes unchanged.
        cmd.args(["/d", "/s", "/c"])
            .raw_arg(format_windows_cmd_raw_arg(&command));
        olem_proto::configure_no_window_tokio(&mut cmd, true);
        Ok(cmd)
    }
    #[cfg(not(windows))]
    {
        let shell = if spec.seatbelt_profile.is_some() {
            "/bin/sh"
        } else {
            "sh"
        };
        let mut cmd = build_sandboxed_argv_command(
            spec,
            OsStr::new(shell),
            &[
                "-c".into(),
                wrap_unix_shell_pipefail(&python::activate(spec, shell_cmd)),
            ],
        )?;
        apply_spec_env(&mut cmd, spec, target_dir);
        Ok(cmd)
    }
}

pub(crate) fn build_sandboxed_argv_command(
    spec: &SandboxSpec,
    program: &OsStr,
    args: &[String],
) -> Result<tokio::process::Command> {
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
    if let Some(linux) = &spec.linux {
        linux
            .attach(&mut cmd, program)
            .context("stage=verify_sandbox backend=landlock")?;
    }
    Ok(cmd)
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
    cmd.envs(&spec.client_env);
    #[cfg(target_os = "macos")]
    if let Some(dir) = &spec.isolated_tmpdir {
        for key in ["TMPDIR", "TMP", "TEMP"] {
            cmd.env(key, dir.path());
        }
    }
    #[cfg(target_os = "linux")]
    if let Some(iso_tmp) = spec
        .linux
        .as_ref()
        .and_then(|linux| linux.isolated_tmpdir.as_ref())
        && spec
            .client_env
            .get("TMPDIR")
            .is_none_or(|value| Path::new(value) == std::env::temp_dir())
    {
        cmd.env("TMPDIR", iso_tmp);
    }
    if spec.network_isolated {
        cmd.env_remove("SSH_AUTH_SOCK");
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

pub(crate) async fn execute_command_unqueued(
    spec: &SandboxSpec,
    cmd_str: &str,
    snap_path: &Path,
    canon_target_dir: &Path,
    timeout_dur: Duration,
) -> Result<CommandRunResult> {
    execute_process_without_queue(
        spec,
        ProcessInvocation::shell(cmd_str)?,
        cmd_str,
        snap_path,
        canon_target_dir,
        tokio::time::Instant::now() + timeout_dur,
    )
    .await
}

enum ProcessInvocation<'a> {
    Shell(&'a str),
    Argv {
        program: &'a OsStr,
        args: &'a [String],
    },
}

impl<'a> ProcessInvocation<'a> {
    fn shell(cmd_str: &'a str) -> Result<Self> {
        anyhow::ensure!(
            !cmd_str.contains('\0'),
            "verification command contains NUL byte"
        );
        #[cfg(windows)]
        anyhow::ensure!(
            !cmd_str.contains(['\r', '\n']),
            "multiline verification commands are not supported on Windows cmd.exe"
        );
        Ok(Self::Shell(cmd_str))
    }
}

fn build_process_invocation_command(
    spec: &SandboxSpec,
    invocation: &ProcessInvocation<'_>,
    target_dir: &Path,
) -> Result<tokio::process::Command> {
    match invocation {
        ProcessInvocation::Shell(command) => build_sandboxed_command(spec, command, target_dir),
        ProcessInvocation::Argv { program, args } => {
            let mut command = build_sandboxed_argv_command(spec, program, args)?;
            apply_spec_env(&mut command, spec, target_dir);
            Ok(command)
        }
    }
}

fn direct_argv_report(program: &OsStr, args: &[String]) -> String {
    let mut report = quote_shell_arg(&program.to_string_lossy());
    for arg in args {
        report.push(' ');
        report.push_str(&quote_shell_arg(arg));
    }
    report
}

#[derive(Debug)]
enum DirectWorkdirError {
    Rejected(String),
    Missing(String),
}

impl std::fmt::Display for DirectWorkdirError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rejected(msg) | Self::Missing(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for DirectWorkdirError {}

fn resolve_direct_argv_workdir(
    snapshot: &Path,
    workdir: &str,
) -> std::result::Result<PathBuf, DirectWorkdirError> {
    let trimmed = workdir.trim();
    let path = Path::new(trimmed);
    if trimmed.is_empty() || path.is_absolute() {
        return Err(DirectWorkdirError::Rejected(
            "direct argv workdir must be a non-empty relative path".to_owned(),
        ));
    }
    if path
        .components()
        .any(|component| matches!(component, std::path::Component::Prefix(_)))
    {
        return Err(DirectWorkdirError::Rejected(
            "direct argv workdir must be relative to the workspace root".to_owned(),
        ));
    }
    let mut depth = 0usize;
    for component in path.components() {
        match component {
            std::path::Component::Normal(_) => depth += 1,
            std::path::Component::ParentDir => {
                if depth == 0 {
                    return Err(DirectWorkdirError::Rejected(format!(
                        "direct argv workdir '{trimmed}' escapes the workspace root"
                    )));
                }
                depth -= 1;
            }
            _ => {}
        }
    }
    let resolved = match olem_proto::try_normalize_canon_path(&snapshot.join(path)) {
        Ok(resolved) => resolved,
        Err(err) => {
            return Err(DirectWorkdirError::Missing(format!(
                "direct argv workdir '{trimmed}' is unavailable in the isolated snapshot (gitignored or pruned paths are not copied): {err}"
            )));
        }
    };
    let canon_snapshot = olem_proto::normalize_canon_path(snapshot);
    if !resolved.starts_with(&canon_snapshot) {
        return Err(DirectWorkdirError::Rejected(format!(
            "direct argv workdir '{trimmed}' escapes the workspace root"
        )));
    }
    if !resolved.is_dir() {
        return Err(DirectWorkdirError::Missing(format!(
            "direct argv workdir '{trimmed}' is not a directory in the isolated snapshot"
        )));
    }
    Ok(resolved)
}

async fn execute_argv_with_deadline(
    spec: &SandboxSpec,
    program: &OsStr,
    args: &[String],
    canon_target_dir: &Path,
    current_dir: &Path,
    overall_deadline: Instant,
) -> Result<CommandRunResult> {
    let label = direct_argv_report(program, args);
    #[cfg(windows)]
    let resolved_program =
        olem_proto::resolve_windows_command_program(&program.to_string_lossy(), current_dir);
    #[cfg(windows)]
    let program = resolved_program
        .as_deref()
        .map(Path::as_os_str)
        .unwrap_or(program);
    execute_with_deadline(
        spec,
        ProcessInvocation::Argv { program, args },
        &label,
        current_dir,
        canon_target_dir,
        overall_deadline,
    )
    .await
}

async fn execute_with_deadline(
    spec: &SandboxSpec,
    invocation: ProcessInvocation<'_>,
    label: &str,
    current_dir: &Path,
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
                "\n[olem_verify timeout] Command deadline exceeded while waiting for execution slot: {label}\n"
            )
            .into_bytes(),
            timed_out: true,
        });
    };
    let _permit = permit_res.context("verification execution semaphore closed")?;
    execute_process_without_queue(
        spec,
        invocation,
        label,
        current_dir,
        canon_target_dir,
        tokio_deadline,
    )
    .await
}

async fn execute_process_without_queue(
    spec: &SandboxSpec,
    invocation: ProcessInvocation<'_>,
    label: &str,
    current_dir: &Path,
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
    let mut command = build_process_invocation_command(spec, &invocation, canon_target_dir)?;
    command
        .current_dir(current_dir)
        .env("CARGO_TARGET_DIR", canon_target_dir)
        // Cargo can configure intermediate artifacts separately via build.build-dir.
        .env("CARGO_BUILD_BUILD_DIR", canon_target_dir)
        .env("CARGO_TERM_COLOR", "never")
        .env("NO_COLOR", "1")
        .env("CI", "true");
    let mut sink = olem_proto::NullCommandOutputSink;
    let output = match olem_proto::run_command_bounded_async(
        &mut command,
        deadline,
        olem_proto::JobQuotaLimits {
            process_memory_bytes: usize::try_from(4u64 * 1024 * 1024 * 1024).ok(),
            active_processes: Some(64),
            cpu_time_limit_ms: None,
            isolate_ui: true,
        },
        Some(MAX_STREAM_CAPTURE_BYTES),
        &mut sink,
    )
    .await
    {
        Ok(output) => output,
        Err(err) => {
            // A shell spawn failure belongs to infrastructure, not the verification command.
            if matches!(invocation, ProcessInvocation::Argv { .. })
                && let Some(spawn_err) = err.downcast_ref::<olem_proto::CommandSpawnError>()
            {
                let exit_code = match spawn_err.0.kind() {
                    std::io::ErrorKind::NotFound => 127,
                    std::io::ErrorKind::PermissionDenied => 126,
                    _ => 1,
                };
                return Ok(CommandRunResult {
                    passed: false,
                    exit_code,
                    stdout: Vec::new(),
                    stderr: format!(
                        "[olem_exec] failed to spawn command `{}`: {}\n",
                        command_for_report(label),
                        spawn_err.0
                    )
                    .into_bytes(),
                    timed_out: false,
                });
            }
            return Err(err).with_context(|| {
                format!(
                    "failed to execute verification command: {}",
                    command_for_report(label)
                )
            });
        }
    };
    let mut stderr = output.stderr;
    if output.timed_out {
        stderr.extend_from_slice(
            format!("\n[olem_verify timeout] Command deadline exceeded: {label}\n").as_bytes(),
        );
    }
    Ok(CommandRunResult {
        passed: output.success,
        exit_code: output.exit_code,
        stdout: output.stdout,
        stderr,
        timed_out: output.timed_out,
    })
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
) -> std::ops::Range<usize> {
    combined_raw.reserve(cmd_str.len() + run_out.stderr.len() + run_out.stdout.len() + 8);
    combined_raw.push_str("$ ");
    combined_raw.push_str(cmd_str);
    combined_raw.push('\n');
    let body_start = combined_raw.len();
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
    body_start..combined_raw.len()
}

// Reporter totals often include skipped tests. Prefer the executed categories
// and use a bare total only for reporters that emit no breakdown at all.
fn test_result_counts(line: &str, reporter: &str) -> Option<usize> {
    let mut previous = "";
    let mut executed = None::<usize>;
    let mut total = None;
    for label in line
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '=' | '(' | ')'))
        .filter(|s| !s.is_empty())
    {
        let Ok(n) = std::mem::replace(&mut previous, label).parse::<usize>() else {
            continue;
        };
        match (reporter, label) {
            (_, "passed" | "failed")
            | ("pest", "risky" | "warnings" | "errors")
            | ("pytest", "error" | "errors" | "xfailed" | "xpassed") => {
                executed = Some(executed.unwrap_or(0).saturating_add(n));
            }
            ("node" | "pest", "skipped" | "todo" | "pending") => {
                executed.get_or_insert(0);
            }
            ("pytest", "deselected" | "skipped") if line.contains(" in ") => {
                executed.get_or_insert(0);
            }
            ("node", "total") => total = Some(n),
            _ => {}
        }
    }
    executed.or(total)
}

fn parse_node_test_count(raw_output: &str) -> Option<usize> {
    let (mut node_total, mut skipped, mut saw_tap_empty) = (None::<usize>, 0usize, false);
    let (mut mocha_passing, mut mocha_failing) = (0usize, 0usize);
    let (mut saw_mocha_passing, mut saw_mocha_failing) = (false, false);
    let (mut summary_total, mut saw_no_tests) = (None::<usize>, false);
    for line in raw_output.lines().map(str::trim) {
        if line.contains("No tests found") || line.contains("No test files found") {
            saw_no_tests = true;
            continue;
        }
        if let Some(rest) = line
            .strip_prefix("Tests:")
            .or_else(|| line.strip_prefix("Tests  "))
            && let Some(n) = test_result_counts(rest, "node").or_else(|| {
                rest.rsplit_once('(')?
                    .1
                    .split_once(')')?
                    .0
                    .trim()
                    .parse()
                    .ok()
            })
        {
            summary_total = Some(summary_total.unwrap_or(0).saturating_add(n));
            continue;
        }
        let mut words = line.split_whitespace();
        match (words.next(), words.next()) {
            (Some("#" | "ℹ" | "i"), Some(label)) => {
                let Some(n) = words.next().and_then(|s| s.parse::<usize>().ok()) else {
                    continue;
                };
                match label {
                    "tests" => node_total = Some(node_total.unwrap_or(0).saturating_add(n)),
                    "skipped" | "todo" | "cancelled" => skipped = skipped.saturating_add(n),
                    _ => {}
                }
            }
            (Some("1..0"), None) => saw_tap_empty = true,
            (Some(n), Some("passing")) => {
                if let Ok(n) = n.parse::<usize>() {
                    mocha_passing = mocha_passing.saturating_add(n);
                    saw_mocha_passing = true;
                }
            }
            (Some(n), Some("failing")) => {
                if let Ok(n) = n.parse::<usize>() {
                    mocha_failing = mocha_failing.saturating_add(n);
                    saw_mocha_failing = true;
                }
            }
            _ => {}
        }
    }
    if let Some(total) = summary_total {
        Some(total)
    } else if let Some(total) = node_total {
        Some(total.saturating_sub(skipped))
    } else if saw_mocha_passing || saw_mocha_failing {
        Some(mocha_passing.saturating_add(mocha_failing))
    } else if saw_no_tests || saw_tap_empty {
        Some(0)
    } else {
        None
    }
}

fn summary_number(line: &str, label: &str) -> Option<usize> {
    line.split_once(label)?
        .1
        .trim_start()
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()
}

// A command can run the same framework in several projects. Read summaries
// backwards so skipped counts belong to the immediately preceding unittest run.
fn is_pytest_summary_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.starts_with("===") && trimmed.ends_with("===") {
        return true;
    }
    if let Some((_, tail)) = trimmed.rsplit_once(" in ") {
        let dur = tail
            .trim()
            .trim_end_matches('=')
            .split_whitespace()
            .next()
            .unwrap_or("");
        return dur.ends_with('s')
            && dur.len() > 1
            && dur[..dur.len() - 1]
                .bytes()
                .all(|b| b.is_ascii_digit() || b == b'.');
    }
    false
}

fn python_test_counts<'a>(runner: &'a str, output: &'a str) -> impl Iterator<Item = usize> + 'a {
    let mut skipped = 0;
    let mut empty_pytest = false;
    output.lines().rev().map(str::trim).filter_map(move |line| {
        if runner == "pytest" {
            if line.contains("no tests ran") {
                empty_pytest = true;
                return Some(0);
            }
            if line.contains("collected 0 items") {
                return (!std::mem::take(&mut empty_pytest)).then_some(0);
            }
            if !is_pytest_summary_line(line) {
                return None;
            }
            return test_result_counts(line, "pytest");
        }
        if line.starts_with("OK (") || line.starts_with("FAILED (") {
            skipped = summary_number(line, "skipped=").unwrap_or(0);
        }
        let mut words = line.strip_prefix("Ran ")?.split_whitespace();
        let n = words.next()?.parse::<usize>().ok()?;
        matches!(words.next()?, "test" | "tests")
            .then(|| n.saturating_sub(std::mem::take(&mut skipped)))
    })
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
            &[
                "composer test",
                "composer run test",
                "composer run-script test",
            ],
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

fn parse_executed_test_count(toolchain: &str, raw_output: &str) -> Option<usize> {
    let clean = olem_proto::encoding::strip_ansi_sequences(raw_output);
    let raw_output = clean.as_ref();
    match toolchain {
        "cargo" => raw_output
            .lines()
            .map(str::trim)
            .filter_map(|line| {
                if let Some(rest) = line.strip_prefix("test result:") {
                    return test_result_counts(rest, "cargo");
                }
                let (_, rest) = line.strip_prefix("Summary [")?.split_once(']')?;
                let mut fields = rest.split_whitespace();
                let n = fields.next()?.parse().ok()?;
                (matches!(fields.next(), Some("test" | "tests")) && fields.next()? == "run:")
                    .then_some(n)
            })
            .reduce(usize::saturating_add),
        "node" => parse_node_test_count(raw_output),
        "pytest" | "unittest" => python_test_counts(toolchain, raw_output).next(),
        "go" => parse_go_test_count(raw_output),
        "maven" => parse_maven_test_count(raw_output),
        "gradle" => parse_gradle_test_count(raw_output),
        "ctest" => parse_ctest_test_count(raw_output),
        "phpunit" | "pest" | "composer" => parse_php_test_count(raw_output),
        _ => None,
    }
}

fn has_phpunit_config(dir: &Path) -> bool {
    dir.join("phpunit.xml").is_file() || dir.join("phpunit.xml.dist").is_file()
}

fn php_stem(path: &str) -> Option<&str> {
    let base = path.rsplit('/').next()?;
    let (stem, ext) = base.rsplit_once('.')?;
    ext.eq_ignore_ascii_case("php").then_some(stem)
}

fn is_php_test_rel_path(rel: &str) -> bool {
    let Some(stem) = php_stem(rel) else {
        return false;
    };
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

fn collect_php_affected_tests(changed_files: &[String], rel_files: &[Cow<'_, str>]) -> Vec<String> {
    let mut wanted_stems = BTreeSet::new();
    let mut direct_tests = BTreeSet::new();
    for norm in changed_files {
        let Some(stem) = php_stem(norm) else {
            continue;
        };
        if is_php_test_rel_path(norm)
            && rel_files.binary_search_by(|p| p.as_ref().cmp(norm)).is_ok()
        {
            direct_tests.insert(norm.clone());
            continue;
        }
        if !stem.is_empty() {
            wanted_stems.insert(format!("{stem}Test").to_ascii_lowercase());
            wanted_stems.insert(format!("{stem}Tests").to_ascii_lowercase());
        }
    }
    if !wanted_stems.is_empty() {
        for rel in rel_files {
            if php_stem(rel).is_some_and(|stem| wanted_stems.contains(&stem.to_ascii_lowercase())) {
                direct_tests.insert(rel.to_string());
            }
        }
    }
    direct_tests.into_iter().collect()
}

fn plan_php_verify(
    orig_root: &Path,
    work_root: &Path,
    request: &VerifyRequest,
    rel_files: &[Cow<'_, str>],
) -> Option<(VerifySubPlan, bool)> {
    let has_phpunit_cfg = has_phpunit_config(work_root);
    if !has_phpunit_cfg && !work_root.join("composer.json").is_file() {
        return None;
    }
    let pest_bin = php_local_runner(work_root, orig_root, "pest");
    let phpunit_bin = php_local_runner(work_root, orig_root, "phpunit");
    let has_composer_script = composer_has_test_script(work_root);
    let has_tests = has_phpunit_cfg
        || has_composer_script
        || pest_bin.is_some()
        || phpunit_bin.is_some()
        || rel_files.iter().any(|p| is_php_test_rel_path(p));

    let (toolchain, runner_cmd, rationale_prefix) = if let Some(bin) = pest_bin {
        ("pest", bin, "detected Pest PHP test runner")
    } else if composer_mentions_pest(work_root) {
        ("pest", "pest".into(), "detected Pest in composer.json")
    } else if let Some(bin) = phpunit_bin {
        ("phpunit", bin, "detected PHPUnit test runner")
    } else if has_phpunit_cfg {
        (
            "phpunit",
            "phpunit".into(),
            "detected phpunit.xml configuration",
        )
    } else if has_composer_script {
        let mut plan = VerifySubPlan::simple(
            "composer",
            vec!["composer test".into()],
            "detected composer.json scripts.test; running composer test",
        );
        if request.scope == VerifyScope::Affected {
            plan.uncovered_scope.push(
                "composer toolchain ran full `composer test` (no isolated test mapping)".into(),
            );
        }
        return Some((plan, has_tests));
    } else {
        let mut plan = VerifySubPlan::simple(
            "phpunit",
            vec!["phpunit".into()],
            "detected PHP Composer project; running phpunit",
        );
        if request.scope == VerifyScope::Affected {
            plan.uncovered_scope.push(
                "phpunit ran full suite (no matching affected *Test.php files detected)".into(),
            );
        }
        return Some((plan, has_tests));
    };

    if request.scope == VerifyScope::Affected && !request.changed_files.is_empty() {
        let targets = collect_php_affected_tests(&request.changed_files, rel_files);
        if !targets.is_empty() {
            let args: Vec<String> = targets.iter().map(|t| quote_shell_arg(t)).collect();
            let mut plan = VerifySubPlan::with_fallback(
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
            return Some((plan, has_tests));
        }
    }

    let plan = VerifySubPlan::simple(
        toolchain,
        vec![runner_cmd.clone()],
        format!("{rationale_prefix}; running `{runner_cmd}`"),
    );
    Some((plan, has_tests))
}

fn parse_php_test_count(raw_output: &str) -> Option<usize> {
    raw_output.lines().rev().map(str::trim).find_map(|line| {
        if line.contains("No tests executed!") || line.contains("No tests found") {
            return Some(0);
        }
        if let Some(rest) = line.strip_prefix("OK (") {
            return rest.split_whitespace().next()?.parse().ok();
        }
        let counts = line.strip_prefix("Tests:")?;
        // PHPUnit starts with the number alone. Pest attaches a result label.
        if let Ok(n) = counts.split(',').next()?.trim().parse::<usize>() {
            Some(n.saturating_sub(summary_number(counts, "Skipped:").unwrap_or(0)))
        } else {
            test_result_counts(counts, "pest")
        }
    })
}

fn parse_maven_test_count(raw_output: &str) -> Option<usize> {
    let mut suites = None::<usize>;
    let mut totals = None::<usize>;
    for line in raw_output.lines() {
        if let Some(n) = summary_number(line, "Tests run:") {
            let sum = if line.contains("Time elapsed:") {
                &mut suites
            } else {
                &mut totals
            };
            let ran = n.saturating_sub(summary_number(line, "Skipped:").unwrap_or(0));
            *sum = Some(sum.unwrap_or(0).saturating_add(ran));
        }
    }
    totals.or(suites)
}

fn parse_gradle_test_count(raw_output: &str) -> Option<usize> {
    let mut no_source = false;
    let mut total: Option<usize> = None;
    for line in raw_output.lines() {
        no_source |=
            line.contains(":test NO-SOURCE") || line.contains("No tests found for given includes");
        if let Some((before, after)) = line.split_once(" completed") {
            let mut words = before.split_whitespace().rev();
            if matches!(words.next(), Some("tests" | "test"))
                && let Some(n) = words.next().and_then(|s| s.parse::<usize>().ok())
            {
                let skipped = after
                    .split_once(" skipped")
                    .and_then(|(prefix, _)| prefix.split_whitespace().next_back()?.parse().ok())
                    .unwrap_or(0);
                total = Some(total.unwrap_or(0).saturating_add(n.saturating_sub(skipped)));
            }
        }
    }
    total.or_else(|| no_source.then_some(0))
}

fn parse_ctest_test_count(raw_output: &str) -> Option<usize> {
    let mut total = None;
    let mut skipped = 0;
    for line in raw_output.lines() {
        if line.contains("No tests were found") {
            return Some(0);
        }
        if line.contains("% tests passed") {
            total = summary_number(line, "out of ");
        }
        // CTest counts skipped cases in the denominator, but excludes disabled cases.
        if total.is_some() && line.trim_end().ends_with(" (Skipped)") {
            skipped += 1;
        }
    }
    total.map(|n| n.saturating_sub(skipped))
}

fn node_package_has_test_script(snap_path: &Path) -> bool {
    let Some(package) = fs::read_to_string(snap_path.join("package.json"))
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
    else {
        return false;
    };
    let scripts = &package["scripts"];
    let Some(test) = scripts["test"].as_str().map(str::trim) else {
        return false;
    };
    !test.is_empty()
        && !test.contains("no test specified")
        && ["pretest", "test", "posttest"].iter().any(|key| {
            scripts[key].as_str().is_some_and(|s| {
                !matches!(
                    s.trim().trim_end_matches(';').trim_end(),
                    "" | ":" | "true" | "exit 0"
                )
            })
        })
}

fn plan_node_verify(has_test_script: bool, req: &VerifyRequest) -> VerifySubPlan {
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
    let mut plan = VerifySubPlan::simple("node", vec![cmd.into()], rationale);
    if req.scope == VerifyScope::Affected {
        plan.uncovered_scope.push(format!(
            "node toolchain ran full `{cmd}` (no isolated test mapping)"
        ));
    }
    plan
}

#[derive(Debug)]
struct VerifySubPlan {
    toolchain: String,
    commands: Vec<String>,
    fallback_commands: Vec<String>,
    fallback_uncovered: Vec<String>,
    selection_rationale: String,
    uncovered_scope: Vec<String>,
    work_subdir: Option<PathBuf>,
    python_target_lists: Vec<(String, Vec<u8>)>,
}

struct VerifyPlan {
    toolchain: String,
    work_subdir: Option<PathBuf>,
    extra_uncovered: Vec<String>,
    subplans: Vec<VerifySubPlan>,
}

impl VerifySubPlan {
    fn exec_dir<'a>(&self, snapshot: &'a Path) -> Cow<'a, Path> {
        match &self.work_subdir {
            Some(dir) => Cow::Owned(snapshot.join(dir)),
            None => Cow::Borrowed(snapshot),
        }
    }

    fn test_count(&self, exit: i32, output: &str) -> Option<usize> {
        match self.toolchain.as_str() {
            // Each import root reports its own result, independently of
            // summaries that the tests themselves write to stdout.
            "unittest" => output
                .lines()
                .filter_map(|line| line.strip_prefix("[olem_unittest] executed=")?.parse().ok())
                .reduce(usize::saturating_add),
            // With extra quiet flags pytest emits no summary at all.
            "pytest" if exit == 5 => Some(0),
            _ => parse_executed_test_count(&self.toolchain, output),
        }
    }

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
            python_target_lists: Vec::new(),
        }
    }
}

impl VerifyPlan {
    fn set_work_subdir(&mut self, subdir: PathBuf) {
        for sub in &mut self.subplans {
            sub.work_subdir = Some(subdir.clone());
        }
        self.work_subdir = Some(subdir);
    }

    fn commands(&self) -> impl Iterator<Item = &str> {
        self.subplans
            .iter()
            .flat_map(|s| &s.commands)
            .map(String::as_str)
    }

    fn fallback_commands(&self) -> impl Iterator<Item = &str> {
        self.subplans
            .iter()
            .flat_map(|s| &s.fallback_commands)
            .map(String::as_str)
    }

    fn selection_rationale(&self) -> String {
        self.subplans
            .iter()
            .map(|s| s.selection_rationale.as_str())
            .collect::<Vec<_>>()
            .join("; ")
    }

    fn uncovered_scope(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        self.subplans
            .iter()
            .flat_map(|s| &s.uncovered_scope)
            .chain(&self.extra_uncovered)
            .filter(|item| seen.insert(item.as_str()))
            .cloned()
            .collect()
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
        Some(Self {
            toolchain: toolchains.join("+"),
            work_subdir: match subplans.as_slice() {
                [only] => only.work_subdir.clone(),
                _ => None,
            },
            extra_uncovered,
            subplans,
        })
    }
}

#[derive(Debug, Default)]
struct CargoPkgMeta {
    name: String,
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
            quote_shell_arg(&canon_orig.join("Cargo.toml").to_string_lossy())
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
    )?;
    spec.client_env = request.client_env.clone();
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if same_root {
        spec.allow_read_directory(orig_root);
    }
    Ok((spec, effective_snap, effective_target, cmd_str))
}

type CargoMetaCache = HashMap<(PathBuf, String), Arc<[CargoPkgMeta]>>;
static CARGO_META: LazyLock<olem_proto::Lock<CargoMetaCache>> =
    LazyLock::new(olem_proto::Lock::default);

fn cargo_manifest(path: &str) -> bool {
    matches!(path.rsplit('/').next(), Some("Cargo.toml" | "Cargo.lock"))
        || path.starts_with(".cargo/")
        || path.contains("/.cargo/")
}

fn cargo_structure_fingerprint(
    root: &Path,
    file_hashes: Option<ProjectFiles<'_>>,
) -> Result<String> {
    if let Some(files) = file_hashes {
        return Ok(cargo_layout_hash(files.iter()));
    }
    let mut scanned = BTreeMap::new();
    for entry in verification_walk(root, VerifyWalk::Snapshot) {
        let entry = entry?;
        if !entry.file_type().is_some_and(|ft| ft.is_file()) {
            continue;
        }
        let rel = slash_path(entry.path().strip_prefix(root)?);
        if cargo_manifest(&rel) {
            scanned.insert(rel, hash_file_streaming(entry.path())?);
        } else if rel.ends_with(".rs") {
            scanned.insert(rel, String::new());
        }
    }
    Ok(cargo_layout_hash(
        scanned
            .iter()
            .map(|(path, digest)| (path.as_str(), digest.as_str())),
    ))
}

fn cargo_layout_hash<'a>(files: impl Iterator<Item = (&'a str, &'a str)> + Clone) -> String {
    let mut hash = blake3::Hasher::new();
    for (path, digest) in files.clone() {
        if cargo_manifest(path) {
            hash.update(b"m:").update(path.as_bytes()).update(&[0]);
            hash.update(digest.to_ascii_lowercase().as_bytes());
        }
    }
    for (path, _) in files {
        if path.ends_with(".rs") && !cargo_manifest(path) {
            hash.update(b"r:").update(path.as_bytes()).update(&[0]);
        }
    }
    hash.finalize().to_hex().to_string()
}

#[derive(serde::Deserialize)]
struct CargoMetadata {
    packages: Vec<CargoPackage>,
}

#[derive(serde::Deserialize)]
struct CargoPackage {
    name: String,
    manifest_path: PathBuf,
    targets: Vec<CargoTarget>,
    dependencies: Vec<CargoDependency>,
}

#[derive(serde::Deserialize)]
struct CargoDependency {
    name: String,
}

#[derive(serde::Deserialize)]
struct CargoTarget {
    name: String,
    kind: Vec<String>,
    src_path: PathBuf,
    doctest: Option<bool>,
}

fn discover_cargo_workspace_packages(
    orig_root: &Path,
    snap_path: &Path,
    request: &VerifyRequest,
    file_hashes: Option<ProjectFiles<'_>>,
) -> Arc<[CargoPkgMeta]> {
    let snapshot = olem_proto::normalize_canon_path(snap_path);
    let key = match cargo_structure_fingerprint(&snapshot, file_hashes) {
        Ok(hash) => Some((olem_proto::normalize_canon_path(orig_root), hash)),
        Err(error) => {
            olem_proto::log_daemon_event(
                "warn",
                "cargo_manifest_scan_failed",
                &format!("root={} error={error:#}", snapshot.display()),
            );
            None
        }
    };
    if let Some(key) = &key
        && let Some(hit) = CARGO_META.lock().get(key)
    {
        return Arc::clone(hit);
    }
    let metadata = std::thread::scope(|s| {
        s.spawn(|| -> Result<CargoMetadata> {
            let scratch = TempDirGuard::new("olem-cargo-meta")?;
            let scratch_path = olem_proto::try_normalize_canon_path(scratch.path())?;
            let (spec, dir, target, cmd) =
                build_cargo_metadata_sandbox_and_cmd(orig_root, snap_path, &scratch_path, request)?;
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            let result = rt.block_on(execute_command_unqueued(
                &spec,
                &cmd,
                &dir,
                &target,
                Duration::from_secs(10),
            ))?;
            anyhow::ensure!(
                result.passed,
                "offline cargo metadata exited {}",
                result.exit_code
            );
            serde_json::from_slice(&result.stdout).context("invalid cargo metadata")
        })
        .join()
        .map_err(|_| anyhow::anyhow!("cargo metadata worker panicked"))?
    });
    let metadata = match metadata {
        Ok(meta) if !meta.packages.is_empty() => meta,
        result => {
            let reason = result
                .err()
                .map_or_else(|| "no packages".into(), |e| format!("{e:#}"));
            olem_proto::log_daemon_event(
                "warn",
                "cargo_metadata_unavailable",
                &format!("root={} reason={reason}", snap_path.display()),
            );
            return fallback_single_pkg_meta(snap_path);
        }
    };
    let mut packages = Vec::with_capacity(metadata.packages.len());
    for package in metadata.packages {
        let Some(dir) = package.manifest_path.parent() else {
            return fallback_single_pkg_meta(snap_path);
        };
        let dir = olem_proto::normalize_canon_path(dir);
        let rel_dir = dir
            .strip_prefix(&snapshot)
            .or_else(|_| dir.strip_prefix(snap_path))
            .map(slash_path)
            .unwrap_or_default();
        let mut pkg = CargoPkgMeta {
            name: package.name,
            rel_dir,
            deps: package.dependencies.into_iter().map(|d| d.name).collect(),
            ..Default::default()
        };
        for target in package.targets {
            let src = olem_proto::normalize_canon_path(&target.src_path);
            let relative = src.strip_prefix(&dir).ok();
            for kind in &target.kind {
                match kind.as_str() {
                    "lib" | "rlib" | "proc-macro" | "cdylib" | "dylib" => {
                        pkg.has_lib = true;
                        if pkg.lib_src_rel.is_none() {
                            pkg.lib_src_rel = relative.map(slash_path);
                        }
                        pkg.has_doctests |= matches!(kind.as_str(), "lib" | "rlib" | "proc-macro")
                            && target.doctest.unwrap_or(true);
                    }
                    "bin" => pkg.bins.push((
                        target.name.clone(),
                        relative
                            .map(slash_path)
                            .unwrap_or_else(|| "src/main.rs".into()),
                    )),
                    "test" => pkg
                        .integration_tests
                        .push((target.name.clone(), relative.unwrap_or(&src).to_owned())),
                    "example" | "bench" => pkg.has_other_targets = true,
                    _ => {}
                }
            }
        }
        packages.push(pkg);
    }
    let packages: Arc<[CargoPkgMeta]> = packages.into();
    if let Some(key) = key {
        let mut cache = CARGO_META.lock();
        if cache.len() >= 64 {
            cache.clear();
        }
        cache.insert(key, Arc::clone(&packages));
    }
    packages
}

fn fallback_single_pkg_meta(snap_path: &Path) -> Arc<[CargoPkgMeta]> {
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
            Some((stem, p.strip_prefix(snap_path).ok()?.to_owned()))
        })
        .collect();
    let mut lib_candidate = String::from("src/lib.rs");
    let mut doctest = true;
    if let Ok(txt) = fs::read_to_string(snap_path.join("Cargo.toml")) {
        for (section, key, value) in olem_proto::toml_fields::settings(&txt) {
            match (section, key) {
                ("lib", "path") => {
                    if let Some(path) = olem_proto::toml_fields::string(value) {
                        lib_candidate = path.replace('\\', "/");
                    }
                }
                ("lib", "doctest") => doctest = value != "false",
                _ => {}
            }
        }
    }
    let has_lib = snap_path.join(&lib_candidate).exists();
    Arc::from([CargoPkgMeta {
        has_lib,
        lib_src_rel: has_lib.then_some(lib_candidate),
        has_doctests: has_lib && doctest,
        has_other_targets: snap_path.join("examples").is_dir()
            || snap_path.join("benches").is_dir(),
        bins: if snap_path.join("src/main.rs").exists() {
            vec![("main".into(), "src/main.rs".into())]
        } else {
            Vec::new()
        },
        integration_tests,
        ..Default::default()
    }])
}

fn module_reexported_in_entry(entry: &Path, segments: &[&str]) -> bool {
    let first = segments[0];
    let mut cur = entry.parent().unwrap().to_owned();
    let mut candidates = vec![entry.to_owned()];
    for segment in &segments[..segments.len() - 1] {
        cur.push(segment);
        candidates.extend([cur.join("mod.rs"), cur.with_extension("rs")]);
    }
    candidates
        .into_iter()
        .filter_map(|p| fs::read_to_string(p).ok())
        .any(|src| {
            src.lines().map(str::trim).any(|t| {
                !t.starts_with("//")
                    && (t.contains("pub use ") || t.contains("pub(crate) use "))
                    && (t.contains(first) || t.contains('*'))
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

fn minimal_cargo_filters(mut filters: Vec<String>, limit: usize) -> Vec<String> {
    // Cargo matches substrings. A longer filter cannot displace a shorter one.
    filters.sort_unstable_by_key(String::len);
    let mut minimal = Vec::new();
    for filter in filters {
        if !minimal.iter().any(|other: &String| filter.contains(other)) {
            minimal.push(filter);
            if minimal.len() == limit {
                break;
            }
        }
    }
    minimal.sort_unstable();
    minimal
}

fn cargo_target_commands(
    pkg_flag: &str,
    filters: &[String],
    bins: &BTreeSet<String>,
    tests: &BTreeSet<String>,
) -> Vec<String> {
    let mut commands = Vec::new();
    if !filters.is_empty() {
        let separator = if filters.len() > 1 { " --" } else { "" };
        let args = filters
            .iter()
            .map(|f| quote_shell_arg(f))
            .collect::<Vec<_>>();
        commands.push(format!(
            "cargo test{pkg_flag} --lib{separator} {}",
            args.join(" ")
        ));
    }
    let flags: Vec<_> = bins
        .iter()
        .map(|b| format!("--bin {}", quote_shell_arg(b)))
        .chain(
            tests
                .iter()
                .map(|t| format!("--test {}", quote_shell_arg(t))),
        )
        .collect();
    if !flags.is_empty() {
        commands.push(format!("cargo test{pkg_flag} {}", flags.join(" ")));
    }
    commands
}

fn plan_cargo_verify(
    orig_root: &Path,
    snap_path: &Path,
    req: &VerifyRequest,
    file_hashes: Option<ProjectFiles<'_>>,
) -> VerifySubPlan {
    let pkgs = discover_cargo_workspace_packages(orig_root, snap_path, req, file_hashes);
    if pkgs.iter().all(|p| p.name.is_empty())
        && fs::read_to_string(snap_path.join("Cargo.toml")).is_ok_and(|s| s.contains("[workspace]"))
    {
        return VerifySubPlan::simple(
            "cargo",
            vec![
                "cargo test --workspace --all-targets --no-fail-fast".into(),
                "cargo test --workspace --doc".into(),
            ],
            "offline metadata unavailable; conservatively verify workspace including doctests",
        );
    }
    if req.scope == VerifyScope::Full {
        return VerifySubPlan::simple(
            "cargo",
            workspace_full_cargo_commands(&pkgs),
            "full verification scope requested (including enabled doctests)",
        );
    }
    let detected;
    let scoped;
    let changed = if req.changed_files.is_empty() {
        let changes = match file_hashes {
            Some(files) => files.changes(checkout_scope(
                files.root,
                Path::new(files.prefix.trim_end_matches('/')),
            )),
            None => detect_changed_files(orig_root)
                .map(Arc::new)
                .map_err(|e| format!("{e:#}")),
        };
        match changes {
            Ok(paths) => {
                detected = paths;
                if let Some(files) = file_hashes.filter(|f| !f.prefix.is_empty()) {
                    scoped = subproject_files(&detected, files.prefix);
                    &scoped
                } else {
                    &*detected
                }
            }
            Err(error) => {
                return VerifySubPlan::simple(
                    "cargo",
                    workspace_full_cargo_commands(&pkgs),
                    format!("stage=cargo_changes {error:#}. Running the full workspace suite."),
                );
            }
        }
    } else {
        &req.changed_files
    };
    if changed.is_empty() {
        return VerifySubPlan::simple(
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
        return VerifySubPlan::simple(
            "cargo",
            workspace_full_cargo_commands(&pkgs),
            format!(
                "workspace manifest/config modified ({}); escalated to full workspace suite",
                changed.join(", ")
            ),
        );
    }

    let by_dir: HashMap<_, _> = pkgs
        .iter()
        .enumerate()
        .map(|(i, pkg)| (pkg.rel_dir.as_str(), i))
        .collect();
    let mut pkg_changes: BTreeMap<usize, Vec<&str>> = BTreeMap::new();
    for file in changed {
        let mut ancestors = std::iter::once(file.as_str())
            .chain(file.rmatch_indices('/').map(|(i, _)| &file[..i]))
            .chain(std::iter::once(""));
        if let Some(&idx) = ancestors.find_map(|dir| by_dir.get(dir)) {
            let suffix = &file[pkgs[idx].rel_dir.len()..];
            pkg_changes
                .entry(idx)
                .or_default()
                .push(suffix.trim_start_matches('/'));
        }
    }
    if pkg_changes.is_empty() {
        return VerifySubPlan::simple(
            "cargo",
            workspace_full_cargo_commands(&pkgs),
            format!(
                "changed files ({}) outside isolated package scopes; running full workspace suite",
                changed.join(", ")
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
    let mut affected = vec![false; pkgs.len()];
    let mut pending: Vec<_> = pkg_changes.keys().copied().collect();
    while let Some(idx) = pending.pop() {
        if affected[idx] {
            continue;
        }
        affected[idx] = true;
        let pkg = &pkgs[idx];
        if pkg.has_lib
            && let Some(dependents) = rev_adj.get(pkg.name.as_str())
        {
            pending.extend(dependents);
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
        let pkg_dir = snap_path.join(&pkg.rel_dir);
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
        if rel_files.iter().any(|&p| {
            matches!(
                p,
                "Cargo.toml" | "build.rs" | "src/lib.rs" | "src/types.rs" | "src/models.rs"
            ) || pkg.lib_src_rel.as_deref() == Some(p)
                || p.ends_with("/types.rs")
                || p.ends_with("/models.rs")
        }) {
            push_pkg_full(&mut commands, &pkg_flag, pkg.has_doctests);
            rationale_parts.push(format!("{pkg_label}: full package (--all-targets)"));
            continue;
        }
        let mut lib_filters = Vec::new();
        let mut bins = BTreeSet::new();
        let mut tests = BTreeSet::new();
        let mut candidate_symbols = BTreeSet::new();
        let mut any_reexported = false;
        let mut has_unclassified = false;
        let lib_path = pkg.lib_src_rel.as_deref().unwrap_or("src/lib.rs");
        let lib_entry = pkg_dir.join(lib_path);
        let lib_prefix = lib_path.rfind('/').map_or("", |i| &lib_path[..=i]);
        for &rel in rel_files {
            if let Some(rest) = rel.strip_prefix("tests/") {
                let seg = rest.split('/').next().unwrap();
                tests.insert(
                    Path::new(seg)
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or(seg)
                        .to_owned(),
                );
                continue;
            }
            if let Some((name, _)) = pkg.bins.iter().find(|(_, path)| path == rel) {
                bins.insert(name.clone());
            } else if rel == "src/main.rs" {
                if let Some((name, _)) = pkg.bins.first() {
                    bins.insert(name.clone());
                    continue;
                }
                has_unclassified = true;
                break;
            } else {
                let Some(module) = rel
                    .strip_prefix(lib_prefix)
                    .or_else(|| rel.strip_prefix("src/"))
                    .and_then(|s| s.strip_suffix(".rs"))
                else {
                    has_unclassified = true;
                    break;
                };
                let mut segments: Vec<_> = module.split('/').filter(|s| !s.is_empty()).collect();
                if segments.last() == Some(&"mod") {
                    segments.pop();
                }
                let Some(&stem) = segments.last() else {
                    has_unclassified = true;
                    break;
                };
                candidate_symbols.insert(stem.to_owned());
                lib_filters.push(segments.join("::"));
                any_reexported =
                    any_reexported || module_reexported_in_entry(&lib_entry, &segments);
            }
            if !any_reexported && !pkg.integration_tests.is_empty() {
                candidate_symbols.extend(extract_file_symbol_identifiers(&pkg_dir.join(rel)));
            }
        }
        if has_unclassified {
            push_pkg_full(&mut commands, &pkg_flag, pkg.has_doctests);
            rationale_parts.push(format!(
                "{pkg_label}: fallback full package (--all-targets)"
            ));
            continue;
        }
        let candidate_ac = (!any_reexported && !candidate_symbols.is_empty()).then(|| {
            olem_proto::aho_corasick::MultiPatternMatcher::new(
                candidate_symbols.iter().map(String::as_str),
            )
        });
        for (test_name, test_path) in &pkg.integration_tests {
            if any_reexported
                || candidate_ac.as_ref().is_some_and(|ac| {
                    fs::read_to_string(pkg_dir.join(test_path))
                        .is_ok_and(|src| ac.is_match(src.as_bytes()))
                })
            {
                tests.insert(test_name.clone());
            }
        }
        const FRAGMENT_LIMIT: usize = 4;
        let limit = if pkg.has_lib {
            FRAGMENT_LIMIT
        } else {
            usize::MAX
        };
        let lib_filters = minimal_cargo_filters(lib_filters, limit);
        let filters = if pkg.has_lib {
            lib_filters.as_slice()
        } else {
            if !lib_filters.is_empty() {
                bins.extend(pkg.bins.iter().map(|(name, _)| name.clone()));
            }
            &[]
        };
        if filters.len() + usize::from(!bins.is_empty() || !tests.is_empty()) >= FRAGMENT_LIMIT {
            push_pkg_full(&mut commands, &pkg_flag, pkg.has_doctests);
            rationale_parts.push(format!(
                "{pkg_label}: batched full package (fragment threshold)"
            ));
            continue;
        }
        let all_covered = !pkg.has_other_targets
            && (!pkg.has_lib || !filters.is_empty())
            && bins.len() == pkg.bins.len()
            && tests.len() == pkg.integration_tests.len();
        commands.extend(cargo_target_commands(&pkg_flag, filters, &bins, &tests));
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
            if !tests.contains(test_name) {
                uncovered.push(format!("integration test `{prefix}tests/{test_name}.rs`"));
            }
        }
        let lf_s = lib_filters.join(", ");
        uncovered.push(format!("unrelated unit/doc tests in package `{pkg_label}` outside [{lf_s}] (run scope=\"full\" for complete coverage)"));
        rationale_parts.push(format!(
            "{pkg_label}: lib=[{lf_s}], bins=[{}], int_tests=[{}]{}",
            bins.into_iter().collect::<Vec<_>>().join(", "),
            tests.into_iter().collect::<Vec<_>>().join(", "),
            if any_reexported {
                " (re-exported via parent/root)"
            } else {
                ""
            }
        ));
    }

    let mut rev_dep_list = Vec::new();
    let mut untouched_pkgs = Vec::new();
    for (idx, pkg) in pkgs.iter().enumerate() {
        if !pkg.name.is_empty() && !pkg_changes.contains_key(&idx) {
            if affected[idx] {
                rev_dep_list.push(pkg);
            } else {
                untouched_pkgs.push(pkg.name.as_str());
            }
        }
    }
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
    VerifySubPlan {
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
        python_target_lists: Vec::new(),
    }
}

fn hash_file_streaming(path: &Path) -> Result<String> {
    let mut f = fs::File::open(path)
        .with_context(|| format!("failed to open '{}' for hashing", path.display()))?;
    let mut hasher = blake3::Hasher::new();
    let bytes = std::io::copy(&mut f, &mut hasher)
        .with_context(|| format!("failed to hash '{}'", path.display()))?;
    olem_proto::record_disk_read(bytes);
    Ok(hasher.finalize().to_hex().to_string())
}

fn file_mode_fingerprint(path: &Path) -> Result<u32> {
    Ok(file_mode_from_meta(
        &fs::symlink_metadata(path)
            .with_context(|| format!("failed to stat '{}' for mode fingerprint", path.display()))?,
    ))
}

fn record_ancestor_dir_modes(
    canon_root: &Path,
    rel_norm: &str,
    dir_modes: &mut BTreeMap<String, u32>,
) -> Result<()> {
    let mut cur = rel_norm;
    while let Some((parent, _)) = cur.rsplit_once('/') {
        if parent.is_empty() {
            break;
        }
        if !dir_modes.contains_key(parent) {
            dir_modes.insert(
                parent.into(),
                file_mode_fingerprint(&canon_root.join(parent))?,
            );
        }
        cur = parent;
    }
    Ok(())
}

#[derive(Default)]
struct SnapshotIndex {
    files: FileHashes,
    dirs: BTreeMap<String, u32>,
    links: BTreeMap<String, OsString>,
}

impl SnapshotIndex {
    fn id(
        &self,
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
        for (rel, file) in &self.files {
            h.update(rel.as_bytes());
            h.update(&[0]);
            h.update(file.hash.as_bytes());
            h.update(&[0]);
            h.update(b"mode:");
            h.update(&file.identity.mode.to_le_bytes());
            h.update(&[0]);
        }
        for (rel, mode) in &self.dirs {
            h.update(b"dir:");
            h.update(rel.as_bytes());
            h.update(&[0]);
            h.update(&mode.to_le_bytes());
            h.update(&[0]);
        }
        for (rel, target) in &self.links {
            h.update(b"sym:");
            h.update(rel.as_bytes());
            h.update(&[0]);
            h.update(target.as_encoded_bytes());
            h.update(&[0]);
        }
        format!("snap-{}", &h.finalize().to_hex()[..16])
    }
}

/// Returns `true` strictly for Olem's own transient atomic-edit and rollback staging files.
pub fn is_olem_transient_staging_file(name: &str, is_dir: bool) -> bool {
    !is_dir && olem_proto::workspace_filter::is_atomic_staging_file_name(name)
}

fn is_legacy_olem_tmp_name(name: &str) -> bool {
    name.strip_prefix(".olem-tmp-")
        .is_some_and(|rest| rest.len() == 32 && rest.bytes().all(|b| b.is_ascii_hexdigit()))
}

enum SnapshotInput {
    Directory,
    // Compare the exact readlink result. Path equality ignores trailing separators.
    Symlink(OsString),
    File,
}

fn in_node_modules(rel: &str) -> bool {
    rel.starts_with("node_modules/") || rel.contains("/node_modules/")
}

// The stamp scans, input ID and frozen copy must agree on every path. A
// tracked symlink seen in the walk must never be copied again as a file.
fn visit_snapshot_inputs(
    root: &Path,
    expected: &[String],
    mut visit: impl FnMut(&Path, String, SnapshotInput, bool) -> Result<()>,
) -> Result<()> {
    let mut extra: HashSet<_> = try_collect_tracked_rel_paths(root)
        .with_context(|| format!("stage=snapshot_inputs root={root:?}"))?
        .into_iter()
        .filter(|rel| !in_node_modules(rel))
        .chain(expected.iter().cloned())
        .collect();
    let mut emit = |src: &Path, rel: String, ft: fs::FileType, supplemental: bool| {
        let kind = if ft.is_symlink() {
            SnapshotInput::Symlink(
                fs::read_link(src)
                    .with_context(|| format!("stage=snapshot_readlink path={rel:?}"))?
                    .into_os_string(),
            )
        } else if ft.is_file() {
            SnapshotInput::File
        } else if ft.is_dir() && !supplemental {
            SnapshotInput::Directory
        } else {
            return Ok(());
        };
        visit(src, rel, kind, supplemental)
    };
    for entry in verification_walk(root, VerifyWalk::Snapshot) {
        let entry = entry.map_err(|err| anyhow::anyhow!("stage=snapshot_walk {err}"))?;
        if entry.depth() == 0 {
            continue;
        }
        let src = entry.path();
        let rel = slash_path(src.strip_prefix(root)?);
        let tracked_or_expected = extra.remove(&rel);
        let Some(ft) = entry.file_type() else {
            continue;
        };
        // Reuse the index gathered for this scan. Spawning git for each short-lived
        // staging file can keep a directory walk busy while edits are in flight.
        if !tracked_or_expected
            && !ft.is_dir()
            && is_legacy_olem_tmp_name(&entry.file_name().to_string_lossy())
        {
            continue;
        }
        emit(src, rel, ft, false)?;
    }
    for rel in extra {
        let src = root.join(&rel);
        if !src.starts_with(root) || is_sensitive_path(&src) {
            continue;
        }
        // Never follow a substituted parent directory. Inspect the final link itself,
        // including dangling links, exactly as the regular walk does.
        let parent = src.parent().context("missing snapshot input parent")?;
        if parent != root {
            match olem_proto::try_normalize_canon_path(parent) {
                Ok(dir) if olem_proto::paths_eq_platform(&dir, parent) => {}
                Ok(_) => continue,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => {
                    return Err(err)
                        .with_context(|| format!("stage=snapshot_resolve path={rel:?}"));
                }
            }
        }
        if let Some(meta) = metadata_if_present(&src)
            .with_context(|| format!("stage=snapshot_stat path={rel:?}"))?
        {
            emit(&src, rel, meta.file_type(), true)?;
        }
    }
    Ok(())
}

fn source_stamp(src: &Path) -> Result<FileMetaIdentity> {
    let meta =
        fs::symlink_metadata(src).with_context(|| format!("stage=snapshot_stat path={src:?}"))?;
    Ok(file_stamp_from_meta(src, &meta))
}

#[derive(Default)]
struct WorktreeStamps {
    files: HashMap<String, FileMetaIdentity>,
    links: HashMap<String, OsString>,
}

fn collect_worktree_stamps(root: &Path, expected: &[String]) -> Result<WorktreeStamps> {
    let mut stamps = WorktreeStamps::default();
    visit_snapshot_inputs(root, expected, |src, rel, kind, _| {
        match kind {
            SnapshotInput::File => {
                stamps.files.insert(rel, source_stamp(src)?);
            }
            SnapshotInput::Symlink(target) => {
                stamps.links.insert(rel, target);
            }
            SnapshotInput::Directory => {}
        }
        Ok(())
    })?;
    Ok(stamps)
}

fn first_worktree_stamp_drift<'a, T: PartialEq + 'a>(
    pre: impl IntoIterator<Item = (&'a String, &'a T)>,
    mut post: HashMap<String, T>,
) -> Option<String> {
    for (path, stamp) in pre {
        if post.remove(path).as_ref() != Some(stamp) {
            return Some(path.clone());
        }
    }
    post.into_keys().next()
}

// Accept Windows spelling on Unix only when there is no literal directory entry.
fn request_path<'a>(root: &Path, path: &'a str) -> Cow<'a, str> {
    if path.contains('\\')
        && (cfg!(windows)
            || matches!(fs::symlink_metadata(root.join(path)), Err(e) if e.kind() == std::io::ErrorKind::NotFound))
    {
        Cow::Owned(path.replace('\\', "/"))
    } else {
        Cow::Borrowed(path)
    }
}

// Apply accepts absolute paths and symlink aliases. Resolve them on the source
// side only, so joining a snapshot destination can never select the host file.
fn snapshot_paths<'a>(
    root: &Path,
    paths: impl Iterator<Item = &'a String>,
    field: &str,
) -> Result<Vec<String>> {
    paths
        .map(|path| {
            let source = root.join(request_path(root, path).as_ref());
            let resolved = match olem_proto::try_normalize_canon_path(&source) {
                Ok(p) => p,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => source,
                Err(e) => {
                    return Err(e).with_context(|| format!("cannot resolve {field}[{path:?}]"));
                }
            };
            let rel = olem_proto::strip_prefix_platform(&resolved, root)
                .with_context(|| format!("{field}[{path:?}] is outside the workspace"))?;
            rel.to_str().context("expected file path is not UTF-8")?;
            let norm = slash_path(&rel);
            anyhow::ensure!(
                !norm.is_empty()
                    && Path::new(&norm)
                        .components()
                        .all(|c| matches!(c, std::path::Component::Normal(_))),
                "{field}[{path:?}] must identify a file inside the workspace"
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
    let normalized = snapshot_paths(
        &canon_root,
        explicit_expected_paths.iter(),
        "expected_post_apply_hashes",
    )?;
    let mut index = SnapshotIndex::default();
    visit_snapshot_inputs(&canon_root, &normalized, |src, rel, kind, supplemental| {
        if supplemental {
            record_ancestor_dir_modes(&canon_root, &rel, &mut index.dirs)?;
        }
        match kind {
            SnapshotInput::Directory => {
                index.dirs.insert(rel, file_mode_fingerprint(src)?);
            }
            SnapshotInput::Symlink(target) => {
                index.links.insert(rel, target);
            }
            SnapshotInput::File => {
                let identity = source_stamp(src)?;
                let hash = hash_file_streaming(src)
                    .with_context(|| format!("stage=snapshot_hash path={rel:?}"))?;
                index.files.insert(
                    rel,
                    FileHash {
                        hash,
                        identity,
                        names: Default::default(),
                    },
                );
            }
        }
        Ok(())
    })?;
    let dependencies = inspect_node_dependencies(&canon_root, None)?;
    let php_stamps =
        php_vendor_mirror_stamps(&canon_root, index.files.keys().map(String::as_str), None)?;
    Ok(index.id(&dependencies, &php_stamps))
}

// Older snapshots can reuse node_modules with absolute pnpm paths into the live workspace.
const SNAPSHOT_MANIFEST_VERSION: u32 = 5;
const DEP_BASELINE_VERSION: u32 = 3;
const RACY_IDENTITY_NANOS_MARGIN: i64 = 20_000_000; // 20ms (> coarse kernel FS timer ticks)
const RACY_IDENTITY_SECS_MARGIN: i64 = 2;

fn current_epoch_timestamp() -> (i64, i64) {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, i64::from(d.subsec_nanos())),
        Err(_) => (0, 0),
    }
}

fn identity_times(id: &FileMetaIdentity) -> [(i64, i64); 2] {
    [
        (id.ctime_secs, id.ctime_nanos),
        (id.mtime_secs, id.mtime_nanos.into()),
    ]
}

fn age_ns((secs, nanos): (i64, i64), now: (i64, i64)) -> i64 {
    now.0
        .saturating_sub(secs)
        .saturating_mul(1_000_000_000)
        .saturating_add(now.1.saturating_sub(nanos))
}

fn identity_settled_before_now(id: &FileMetaIdentity, now: (i64, i64)) -> bool {
    id.ino != 0
        && identity_times(id).into_iter().all(|(secs, nanos)| {
            secs > 0
                && if nanos == 0 {
                    now.0.saturating_sub(secs) >= RACY_IDENTITY_SECS_MARGIN
                } else {
                    age_ns((secs, nanos), now) >= RACY_IDENTITY_NANOS_MARGIN
                }
        })
}

fn identity_wait_ns_until_settled(id: &FileMetaIdentity, now: (i64, i64)) -> u64 {
    identity_times(id)
        .into_iter()
        .filter(|&(secs, nanos)| secs > 0 && nanos != 0)
        .map(|t| RACY_IDENTITY_NANOS_MARGIN.saturating_sub(age_ns(t, now)))
        .max()
        .unwrap_or(0)
        .clamp(0, RACY_IDENTITY_NANOS_MARGIN) as u64
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct ManifestFileEntry {
    src: FileMetaIdentity,
    dst: FileMetaIdentity,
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

fn remove_snapshot_tree(path: &Path) -> std::io::Result<()> {
    match fs::remove_dir_all(path) {
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            make_tree_writable_for_remove(path);
            fs::remove_dir_all(path)
        }
        result => result,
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
    File(FileMetaIdentity),
    Symlink(PathBuf),
}

struct DepEntryRecord {
    rel: PathBuf,
    kind: DepEntryKind,
}

// Keep the scan's per-root order so parents precede their children during a copy.
struct DepRoot {
    rel: PathBuf,
    stamp: String,
    entries: Vec<DepEntryRecord>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct SnapDepRootManifest {
    baseline_stamp: String,
    root_dir_identity: FileMetaIdentity,
    tree_digest: String,
    entry_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct DepBaselineRootsMeta {
    version: u32,
    root_stamps: BTreeMap<String, String>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct DepBaselineManifest {
    roots: DepBaselineRootsMeta,
    entries: BTreeMap<String, DepEntryKind>,
}

#[derive(Debug, PartialEq, Eq)]
enum NodeDependencies {
    Absent,
    Local {
        stamp: blake3::Hash,
        roots: Vec<PathBuf>,
        file_count: usize,
    },
    Shared {
        reason: &'static str,
        roots: Vec<PathBuf>,
        scanned_files: usize,
    },
}

impl NodeDependencies {
    fn same_inputs(&self, other: &Self) -> bool {
        // Parallel scans can reach the same limit after visiting different numbers
        // of files. A shared tree is explicitly reported as live, never isolated.
        match (self, other) {
            (
                Self::Shared { roots, reason, .. },
                Self::Shared {
                    roots: next,
                    reason: why,
                    ..
                },
            ) => roots == next && reason == why,
            _ => self == other,
        }
    }

    fn roots(&self) -> &[PathBuf] {
        match self {
            Self::Absent => &[],
            Self::Local { roots, .. } | Self::Shared { roots, .. } => roots,
        }
    }
}

// Absolute workspace links cannot be copied verbatim into a reusable mirror.
// Use the same relative destination in the input stamp, baseline and snapshot.
fn node_link_target(workspace: &Path, rel: &Path, target: PathBuf) -> PathBuf {
    if !target.is_absolute() {
        return target;
    }
    let Some(local) =
        olem_proto::strip_prefix_platform(&lexical_normalize_path(&target), workspace).or_else(
            || {
                let actual = olem_proto::try_normalize_canon_path(&workspace.join(rel)).ok()?;
                olem_proto::strip_prefix_platform(&actual, workspace)
            },
        )
    else {
        return target;
    };
    let mut rebased = PathBuf::new();
    for _ in rel.parent().unwrap().components() {
        rebased.push("..");
    }
    rebased.join(local)
}

// Only inspect a missing package named by the runner. Never print the
// external destination or use a relative/absolute file request as a package.
fn missing_node_link(
    workspace: &Path,
    snapshot: &Path,
    roots: &[PathBuf],
    output: &str,
) -> Option<String> {
    let name = output
        .lines()
        .filter(|s| !s.starts_with("$ "))
        .find_map(|line| {
            let (_, tail) = line
                .split_once("Cannot find module '")
                .or_else(|| line.split_once("Cannot find package '"))?;
            Some(tail.split_once('\'')?.0)
        })?;
    if name.starts_with(['/', '.', '\\']) || name.contains([':', '\\']) {
        return None;
    }
    let mut parts = name.split('/');
    let first = parts.next()?;
    let package = if first.starts_with('@') {
        let second = parts.next()?;
        if second.starts_with('.') || second.is_empty() {
            return None;
        }
        Path::new(first).join(second)
    } else {
        PathBuf::from(first)
    };
    roots.iter().find_map(|root| {
        let rel = root.join(&package);
        let src = workspace.join(&rel);
        (fs::symlink_metadata(&src).is_ok_and(|m| m.is_symlink())
            && fs::symlink_metadata(snapshot.join(&rel))
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            && olem_proto::try_normalize_canon_path(&src)
                .is_ok_and(|real| !real.starts_with(workspace)))
        .then(|| slash_path(&rel))
    })
}

fn discover_node_module_roots(root: &Path) -> Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    let has_root_gi = olem_proto::root_has_gitignore_coverage(root);
    let extra_ignore = olem_proto::load_workspace_ignore_config(root);
    let mut queue = vec![root.to_path_buf()];
    while let Some(dir) = queue.pop() {
        for entry in
            fs::read_dir(&dir).with_context(|| format!("stage=dependency_search path={dir:?}"))?
        {
            let entry = entry.with_context(|| format!("stage=dependency_search path={dir:?}"))?;
            let ty = entry.file_type()?;
            if !ty.is_dir() && !ty.is_symlink() {
                continue;
            }
            let name = entry.file_name();
            let entry_path = entry.path();
            if name == "node_modules" {
                if ty.is_dir()
                    || entry_path.try_exists().with_context(|| {
                        format!("stage=snapshot_dependencies path={entry_path:?}")
                    })?
                {
                    found.push(entry_path.strip_prefix(root)?.to_owned());
                }
                continue;
            }
            if !ty.is_dir() {
                continue;
            }
            let name_s = name.to_string_lossy();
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
            queue.push(entry_path);
        }
    }
    found.sort_unstable();
    Ok(found)
}

#[derive(Clone, Copy)]
enum DepSource {
    Node { deadline: Instant },
    Composer,
    Snapshot { now: (i64, i64), settled: bool },
}

#[derive(Debug)]
struct DependencyLimit(&'static str);

impl std::fmt::Display for DependencyLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

struct DepSubtree {
    digest: blake3::Hash,
    records: Vec<DepEntryRecord>,
    wait_ns: u64,
}

// All parallel branches share one budget. Charge paths before allocating
// records, including the children of directories waiting to be visited.
struct DependencyScan<'a> {
    root: &'a Path,
    source: DepSource,
    collect: bool,
    entries: AtomicUsize,
    files: AtomicUsize,
    bytes: AtomicU64,
}

impl<'a> DependencyScan<'a> {
    fn new(root: &'a Path, source: DepSource, collect: bool) -> Self {
        Self {
            root,
            source,
            collect,
            entries: AtomicUsize::new(0),
            files: AtomicUsize::new(0),
            bytes: AtomicU64::new(0),
        }
    }

    fn children(&self, dir: &Path) -> Result<Vec<PathBuf>> {
        let limit = match self.source {
            DepSource::Composer => MAX_PHP_VENDOR_COPY_ENTRIES,
            _ => NODE_DEPS_MAX_ENTRIES,
        };
        let mut children = Vec::new();
        for entry in
            fs::read_dir(dir).with_context(|| format!("stage=dependency_list path={dir:?}"))?
        {
            if self.entries.fetch_add(1, Relaxed) >= limit {
                anyhow::bail!(DependencyLimit("entry limit"));
            }
            children.push(entry?.path());
        }
        children.sort_unstable();
        Ok(children)
    }

    fn subtrees(&self, dir: &Path) -> Result<Vec<DepSubtree>> {
        use rayon::prelude::*;
        let children = self.children(dir)?;
        if children.len() >= 4 {
            children
                .into_par_iter()
                .map(|path| self.subtree(path))
                .collect()
        } else {
            children
                .into_iter()
                .map(|path| self.subtree(path))
                .collect()
        }
    }

    fn subtree(&self, start: PathBuf) -> Result<DepSubtree> {
        let mut hasher = blake3::Hasher::new();
        let mut records = Vec::new();
        let mut wait_ns = 0;
        let composer = matches!(self.source, DepSource::Composer);
        let mut pending = VecDeque::from([start]);
        let mut follow_root = composer;
        while let Some(path) = pending.pop_front() {
            if let DepSource::Node { deadline } = self.source
                && Instant::now() >= deadline
            {
                anyhow::bail!(DependencyLimit("scan timeout"));
            }
            let meta = if std::mem::take(&mut follow_root) {
                fs::metadata(&path)
            } else {
                fs::symlink_metadata(&path)
            }
            .with_context(|| format!("stage=dependency_stat path={path:?}"))?;
            let ty = meta.file_type();
            if ty.is_dir() {
                pending.extend(self.children(&path)?);
            } else if ty.is_file() {
                if composer && is_sensitive_path(&path) {
                    continue;
                }
                if matches!(self.source, DepSource::Node { .. }) {
                    self.files.fetch_add(1, Relaxed);
                    let prior = self.bytes.fetch_add(meta.len(), Relaxed);
                    if prior.saturating_add(meta.len()) > NODE_DEPS_MAX_BYTES {
                        anyhow::bail!(DependencyLimit("byte limit"));
                    }
                }
            } else if !ty.is_symlink() {
                continue;
            }

            let rel = path.strip_prefix(self.root)?;
            let id = file_stamp_from_meta(&path, &meta);
            hasher
                .update(rel.as_os_str().as_encoded_bytes())
                .update(&[0]);
            if let DepSource::Snapshot { now, settled } = self.source {
                if id.ino == 0 || (settled && !identity_settled_before_now(&id, now)) {
                    anyhow::bail!("snapshot identity is not stable at {rel:?}");
                }
                if !settled {
                    wait_ns = wait_ns.max(identity_wait_ns_until_settled(&id, now));
                }
                hasher.update(&[u8::from(ty.is_dir()) + 2 * u8::from(ty.is_symlink())]);
            }
            hasher.update(&id.mtime_secs.to_le_bytes());
            hasher.update(&id.mtime_nanos.to_le_bytes());
            hasher.update(&id.ctime_secs.to_le_bytes());
            hasher.update(&id.ctime_nanos.to_le_bytes());
            hasher.update(&id.dev.to_le_bytes());
            hasher.update(&id.ino.to_le_bytes());
            hasher.update(&id.len.to_le_bytes());
            hasher.update(&id.mode.to_le_bytes());
            let kind = if ty.is_symlink() {
                let mut target = fs::read_link(&path)?;
                if matches!(self.source, DepSource::Node { .. }) {
                    target = node_link_target(self.root, rel, target);
                }
                hasher
                    .update(target.as_os_str().as_encoded_bytes())
                    .update(&[0]);
                DepEntryKind::Symlink(target)
            } else if ty.is_dir() {
                DepEntryKind::Dir
            } else {
                DepEntryKind::File(id)
            };
            if self.collect {
                records.push(DepEntryRecord {
                    rel: rel.to_owned(),
                    kind,
                });
            }
        }
        Ok(DepSubtree {
            digest: hasher.finalize(),
            records,
            wait_ns,
        })
    }
}

fn inspect_node_dependencies(
    root: &Path,
    mut files: Option<&mut Vec<DepRoot>>,
) -> Result<NodeDependencies> {
    let roots = discover_node_module_roots(root)?;
    if roots.is_empty() {
        return Ok(NodeDependencies::Absent);
    }
    let scan = DependencyScan::new(
        root,
        DepSource::Node {
            deadline: Instant::now() + NODE_DEPS_SEED_TIMEOUT,
        },
        files.is_some(),
    );
    let mut stamp = blake3::Hasher::new();
    for rel in &roots {
        let subtrees = match scan.subtrees(&root.join(rel)) {
            Ok(scanned) => scanned,
            Err(error) => {
                let Some(limit) = error.downcast_ref::<DependencyLimit>() else {
                    return Err(error);
                };
                if let Some(files) = files {
                    files.clear();
                }
                return Ok(NodeDependencies::Shared {
                    reason: limit.0,
                    roots,
                    scanned_files: scan.files.load(Relaxed),
                });
            }
        };
        let mut root_hasher = blake3::Hasher::new();
        for hasher in [&mut stamp, &mut root_hasher] {
            hasher
                .update(rel.as_os_str().as_encoded_bytes())
                .update(&[0]);
        }
        for subtree in &subtrees {
            stamp.update(subtree.digest.as_bytes());
            if files.is_some() {
                root_hasher.update(subtree.digest.as_bytes());
            }
        }
        if let Some(files) = &mut files {
            files.push(DepRoot {
                rel: rel.clone(),
                stamp: root_hasher.finalize().to_hex().to_string(),
                entries: subtrees.into_iter().flat_map(|sub| sub.records).collect(),
            });
        }
    }
    Ok(NodeDependencies::Local {
        stamp: stamp.finalize(),
        roots,
        file_count: scan.files.load(Relaxed),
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

fn metadata_if_present(path: &Path) -> std::io::Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn remove_snapshot_path(dst: &Path, slot_meta_dir: Option<&Path>) -> Result<()> {
    let Some(meta) =
        metadata_if_present(dst).with_context(|| format!("stage=dependency_clear path={dst:?}"))?
    else {
        return Ok(());
    };
    if !meta.file_type().is_dir() {
        remove_file_or_symlink(dst, &meta)?;
        return Ok(());
    }
    if let Some(slot_dir) = slot_meta_dir {
        static TRASH_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let trash_root = slot_dir.join(".trash-deps");
        if fs::create_dir_all(&trash_root).is_ok() && fs::symlink_metadata(&trash_root)?.is_dir() {
            let seq = TRASH_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let target = trash_root.join(format!("nm-{}-{seq}", std::process::id()));
            if fs::rename(dst, &target).is_ok() {
                let _ = std::thread::Builder::new()
                    .name("olem-dep-trash".into())
                    .spawn(move || {
                        let _ = remove_snapshot_tree(&target);
                    });
                return Ok(());
            }
        }
    }
    remove_snapshot_tree(dst)?;
    Ok(())
}

fn sweep_slot_trash_deps_async(slot_root: &Path) {
    let trash_root = slot_root.join(".trash-deps");
    if !fs::symlink_metadata(&trash_root).is_ok_and(|m| m.is_dir()) {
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
                let _ = remove_snapshot_path(&p, None);
            }
        });
}

#[derive(Default)]
struct DepSyncOutcome {
    shared_reason: Option<&'static str>,
    dep_scanned_files: usize,
    dep_reused_files: usize,
    snap_dep_stamps: BTreeMap<String, SnapDepRootManifest>,
    fresh_cloned_roots: Vec<(PathBuf, String)>,
    max_fresh_wait_ns: u64,
}

const PHP_VENDOR_DIR: &str = "vendor";
const MAX_PHP_VENDOR_COPY_ENTRIES: usize = 250_000;
const MAX_PHP_VENDOR_ROOT_DEPTH: usize = 4;

fn php_vendor_mirror_stamps<'a>(
    root: &Path,
    paths: impl Iterator<Item = &'a str>,
    mut copies: Option<&mut Vec<DepRoot>>,
) -> Result<BTreeMap<String, String>> {
    let mut projects = BTreeSet::from([""]);
    let mut walked = HashSet::new();
    for path in paths {
        if let Some(dir) = path.strip_suffix("/composer.json")
            && dir.split('/').count() <= MAX_PHP_VENDOR_ROOT_DEPTH
            && !dir.split('/').any(|seg| seg == PHP_VENDOR_DIR)
        {
            projects.insert(dir);
        }
        if let Some(dir) = path.strip_suffix("/autoload.php") {
            walked.insert(dir);
        }
    }

    let mut out = BTreeMap::new();
    for dir in projects {
        let rel = Path::new(dir).join(PHP_VENDOR_DIR);
        let vendor = root.join(&rel);
        let key = slash_path(&rel);
        let project = root.join(dir);
        if walked.contains(key.as_str())
            || !project.join("composer.json").is_file()
            || !vendor.join("autoload.php").is_file()
        {
            continue;
        }
        let mut h = blake3::Hasher::new();
        for name in ["composer.json", "composer.lock"] {
            let path = project.join(name);
            match fs::read(&path) {
                Ok(bytes) => {
                    h.update(name.as_bytes());
                    h.update(&bytes);
                }
                Err(e) if name == "composer.lock" && e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(e).with_context(|| format!("stage=composer_read path={path:?}"));
                }
            }
        }
        let scan = DependencyScan::new(root, DepSource::Composer, copies.is_some());
        let DepSubtree {
            digest, records, ..
        } = scan
            .subtree(vendor.clone())
            .with_context(|| format!("stage=composer_scan path={vendor:?}"))?;
        let stamp = h.update(digest.as_bytes()).finalize().to_hex().to_string();
        if let Some(copies) = &mut copies {
            copies.push(DepRoot {
                rel,
                stamp: stamp.clone(),
                entries: records,
            });
        }
        out.insert(key, stamp);
    }
    Ok(out)
}

// Only paths inside the workspace can appear in the mirror. Composer allows
// absolute targets and needs them re-rooted to avoid loading live sources.
fn sync_dependency_link(workspace: &Path, mirror: &Path, rel: &Path, composer: bool) -> Result<()> {
    let src = workspace.join(rel);
    let dst = mirror.join(rel);
    let mut target = fs::read_link(&src)?;
    if !composer {
        target = node_link_target(workspace, rel, target);
    }
    let resolved = lexical_normalize_path(
        &src.parent()
            .context("missing dependency parent")?
            .join(&target),
    );
    let actual = olem_proto::try_normalize_canon_path(&src).ok();
    let relative = olem_proto::strip_prefix_platform(&resolved, workspace).or_else(|| {
        if target.is_absolute() {
            actual
                .as_deref()
                .and_then(|path| olem_proto::strip_prefix_platform(path, workspace))
        } else {
            None
        }
    });
    let allowed = !is_sensitive_path(&resolved)
        && !actual.as_ref().is_some_and(|path| {
            is_sensitive_path(path) || olem_proto::strip_prefix_platform(path, workspace).is_none()
        });
    let desired = relative.filter(|_| allowed).and_then(|path| {
        if target.is_relative() {
            Some(target)
        } else if composer {
            Some(mirror.join(path))
        } else {
            None
        }
    });
    if desired.is_some() && fs::read_link(&dst).ok() == desired {
        return Ok(());
    }
    remove_snapshot_path(&dst, None)?;
    let Some(target) = desired else { return Ok(()) };
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, dst)?;
    #[cfg(windows)]
    if src.is_dir() {
        if std::os::windows::fs::symlink_dir(&target, &dst).is_err() {
            let dir = if target.is_absolute() {
                target
            } else {
                lexical_normalize_path(&dst.parent().unwrap().join(target))
            };
            create_windows_dir_link_or_copy(&dir, &dst, true)?;
        }
    } else if std::os::windows::fs::symlink_file(&target, &dst).is_err() {
        clone_or_copy_file(&olem_proto::try_normalize_canon_path(&src)?, &dst)?;
    }
    Ok(())
}

enum FileOrigin {
    Workspace,
    Composer { cloned: bool },
}

struct SnapshotFile {
    src: PathBuf,
    dst: PathBuf,
    rel: String,
    origin: FileOrigin,
}

// Composer resolves its autoload paths through the physical vendor directory.
// Mirror it under the snapshot and sync its files alongside regular sources.
fn queue_php_vendor_files(
    workspace: &Path,
    snapshot: &Path,
    previous: &BTreeMap<String, String>,
    files: &mut Vec<SnapshotFile>,
) -> Result<BTreeMap<String, String>> {
    let mut copies = Vec::new();
    let stamps = php_vendor_mirror_stamps(
        workspace,
        files.iter().map(|file| file.rel.as_str()),
        Some(&mut copies),
    )?;
    if copies.is_empty() {
        return Ok(stamps);
    }
    let walked: HashSet<_> = files
        .iter()
        .filter(|file| file.rel.starts_with("vendor/") || file.rel.contains("/vendor/"))
        .map(|file| file.rel.clone())
        .collect();
    for vendor in copies {
        prepare_snapshot_parents(snapshot, &vendor.rel)?;
        let dir = snapshot.join(&vendor.rel);
        let source = workspace.join(&vendor.rel);
        let cloned = !dir.try_exists()?
            && fs::symlink_metadata(&source)?.is_dir()
            && try_clone_dir_cow(&source, &dir);
        // A directory clone can contain excluded files and links. Sanitize its
        // actual contents before publishing it, including on the very first run.
        let prune = cloned
            || (previous.get(&slash_path(&vendor.rel)) != Some(&vendor.stamp) && dir.is_dir());
        let mut live = HashSet::new();
        for entry in vendor.entries {
            let from = workspace.join(&entry.rel);
            let dst = snapshot.join(&entry.rel);
            if prune {
                live.insert(slash_path(entry.rel.strip_prefix(&vendor.rel)?));
            }
            match entry.kind {
                DepEntryKind::Dir => {
                    prepare_snapshot_dir(&dst)?;
                }
                DepEntryKind::Symlink(_) => {
                    sync_dependency_link(workspace, snapshot, &entry.rel, true)
                        .with_context(|| format!("stage=composer_link path={from:?}"))?;
                }
                DepEntryKind::File(_) => {
                    let rel = slash_path(&entry.rel);
                    if !walked.contains(&rel) {
                        files.push(SnapshotFile {
                            src: from,
                            dst,
                            rel,
                            origin: FileOrigin::Composer { cloned },
                        });
                    }
                }
            }
        }
        if prune {
            prune_snapshot_tree(&dir, |_| false, |rel, _| live.contains(rel))?;
        }
    }
    Ok(stamps)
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
    std::os::windows::fs::symlink_dir(target_abs, dst).with_context(|| {
        format!(
            "failed to link directory {} -> {}",
            dst.display(),
            target_abs.display()
        )
    })
}

fn capture_snap_dep_root_manifest(
    snap_root: &Path,
    nm_rel: &Path,
    baseline_stamp: &str,
    now: (i64, i64),
    settled: bool,
) -> Option<(SnapDepRootManifest, u64)> {
    let dir = snap_root.join(nm_rel);
    let meta = fs::symlink_metadata(&dir).ok()?;
    if !meta.is_dir() {
        return None;
    }
    let id = extract_file_meta_identity(&dir, &meta)?;
    if settled && !identity_settled_before_now(&id, now) {
        return None;
    }
    let mut wait_ns = if settled {
        0
    } else {
        identity_wait_ns_until_settled(&id, now)
    };
    let scan = DependencyScan::new(snap_root, DepSource::Snapshot { now, settled }, false);
    let mut tree = blake3::Hasher::new();
    // A changed, unreadable or still-settling tree cannot establish reuse.
    for subtree in scan.subtrees(&dir).ok()? {
        wait_ns = wait_ns.max(subtree.wait_ns);
        tree.update(subtree.digest.as_bytes());
    }
    Some((
        SnapDepRootManifest {
            baseline_stamp: baseline_stamp.to_owned(),
            root_dir_identity: id,
            tree_digest: tree.finalize().to_hex().to_string(),
            entry_count: scan.entries.load(Relaxed),
        },
        wait_ns,
    ))
}

fn read_manifest<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("stage=manifest_read path={path:?}")),
    };
    match serde_json::from_slice(&bytes) {
        Ok(parsed) => Ok(Some(parsed)),
        Err(err) => {
            olem_proto::log_daemon_event(
                "warn",
                "verify_manifest_rebuild",
                &format!("path={path:?} error={err}"),
            );
            Ok(None)
        }
    }
}

fn copy_dependency_root(
    workspace: &Path,
    source: &Path,
    destination: &Path,
    root: &DepRoot,
    previous: Option<&DepBaselineManifest>,
    deadline: Option<Instant>,
) -> Result<Option<usize>> {
    let mut reused = 0;
    prepare_snapshot_parents(destination, &root.rel)?;
    let dir = destination.join(&root.rel);
    let src = source.join(&root.rel);
    // Seed a clean tree in one CoW operation where supported. A workspace
    // clone still needs the same link checks and exclusions as a file copy.
    let cloned = previous.is_none()
        && source == workspace
        && fs::symlink_metadata(&src)?.is_dir()
        && try_clone_dir_cow(&src, &dir);
    prepare_snapshot_dir(&dir)?;
    for entry in &root.entries {
        if deadline.is_some_and(|end| Instant::now() >= end) {
            return Ok(None);
        }
        let dst = destination.join(&entry.rel);
        if let Some(old) = previous
            && old.entries.get(&slash_path(&entry.rel)) == Some(&entry.kind)
            && let Ok(meta) = fs::symlink_metadata(&dst)
            && entry.kind.matches(meta.file_type())
        {
            reused += usize::from(meta.is_file());
            continue;
        }
        match entry.kind {
            DepEntryKind::Dir => {
                prepare_snapshot_dir(&dst)?;
            }
            DepEntryKind::File(_) if cloned => {
                anyhow::ensure!(
                    fs::symlink_metadata(&dst)
                        .with_context(|| format!("stage=dependency_clone path={dst:?}"))?
                        .is_file(),
                    "stage=dependency_clone expected a file at {dst:?}"
                );
            }
            DepEntryKind::File(_) => {
                let src = source.join(&entry.rel);
                clone_or_copy_with_meta(&src, &dst, None, previous.is_some())
                    .with_context(|| format!("stage=dependency_copy src={src:?} dst={dst:?}"))?;
            }
            DepEntryKind::Symlink(_) => {
                sync_dependency_link(workspace, destination, &entry.rel, false)
                    .with_context(|| format!("stage=dependency_link dst={dst:?}"))?;
            }
        }
    }
    if cloned {
        let live: HashSet<_> = root
            .entries
            .iter()
            .map(|entry| slash_path(entry.rel.strip_prefix(&root.rel).unwrap()))
            .collect();
        prune_snapshot_tree(&dir, |_| false, |rel, _| live.contains(rel))?;
    }
    Ok(Some(reused))
}

impl DepEntryKind {
    fn matches(&self, ty: fs::FileType) -> bool {
        match self {
            Self::Dir => ty.is_dir(),
            Self::File(_) => ty.is_file(),
            Self::Symlink(_) => ty.is_symlink(),
        }
    }
}

fn invalidate_baseline(dir: &Path) -> Result<()> {
    let path = dir.join(".dep-roots.json");
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("stage=dependency_invalidate path={path:?}")),
    }
}

fn update_dependency_baseline(
    workspace: &Path,
    slot: &CacheSlot,
    roots: &[DepRoot],
    file_count: usize,
    deadline: Instant,
) -> Result<Option<usize>> {
    let marker = slot.meta_dir.join(".dep-roots.json");
    let manifest = slot.meta_dir.join(".dep-baseline.json");
    let base = &slot.work_dir;
    let current = DepBaselineRootsMeta {
        version: DEP_BASELINE_VERSION,
        root_stamps: roots
            .iter()
            .map(|r| (slash_path(&r.rel), r.stamp.clone()))
            .collect(),
    };
    let committed = read_manifest::<DepBaselineRootsMeta>(&marker)?
        .filter(|m| m.version == DEP_BASELINE_VERSION);
    let unchanged = |root: &DepRoot| {
        committed.as_ref().is_some_and(|old| {
            old.root_stamps.get(&slash_path(&root.rel)) == Some(&root.stamp)
                && fs::symlink_metadata(base.join(&root.rel)).is_ok_and(|m| m.is_dir())
        })
    };
    if committed
        .as_ref()
        .is_some_and(|m| m.root_stamps.len() == roots.len())
        && roots.iter().all(unchanged)
    {
        return Ok(Some(file_count));
    }

    // Only the small roots file commits the baseline. A failed copy, timeout, or
    // process exit must force a clean rebuild on the next acquisition.
    let previous = if let Some(meta) = &committed {
        read_manifest::<DepBaselineManifest>(&manifest)?.filter(|m| &m.roots == meta)
    } else {
        None
    };
    invalidate_baseline(&slot.meta_dir)?;
    let entries: BTreeMap<_, _> = roots
        .iter()
        .flat_map(|r| &r.entries)
        .map(|entry| (slash_path(&entry.rel), entry.kind.clone()))
        .collect();
    let mut retained = HashSet::new();
    if let Some(old) = &previous {
        retained.extend(
            roots
                .iter()
                .filter(|r| unchanged(r))
                .map(|r| slash_path(&r.rel)),
        );
        let removed = old
            .roots
            .root_stamps
            .keys()
            .any(|k| !current.root_stamps.contains_key(k))
            || old.entries.iter().any(|(path, kind)| {
                entries
                    .get(path)
                    .is_none_or(|curr| std::mem::discriminant(curr) != std::mem::discriminant(kind))
            });
        if removed {
            let dirs: HashSet<_> = roots
                .iter()
                .flat_map(|r| r.rel.ancestors())
                .map(slash_path)
                .collect();
            prune_snapshot_tree(
                base,
                |rel| retained.contains(rel),
                |rel, ty| {
                    (ty.is_dir() && dirs.contains(rel))
                        || entries.get(rel).is_some_and(|k| k.matches(ty))
                },
            )?;
        }
    } else {
        remove_snapshot_path(base, None)?;
        fs::create_dir(base)?;
    }
    let mut reused = 0;
    for root in roots {
        if Instant::now() >= deadline {
            return Ok(None);
        }
        if retained.contains(&slash_path(&root.rel)) {
            reused += root
                .entries
                .iter()
                .filter(|e| matches!(e.kind, DepEntryKind::File(_)))
                .count();
        } else if let Some(count) = copy_dependency_root(
            workspace,
            workspace,
            base,
            root,
            previous.as_ref(),
            Some(deadline),
        )? {
            reused += count;
        } else {
            return Ok(None);
        }
    }
    let baseline = DepBaselineManifest {
        roots: current,
        entries,
    };
    write_json_atomic(&manifest, &baseline)
        .with_context(|| format!("stage=dependency_publish path={manifest:?}"))?;
    write_json_atomic(&marker, &baseline.roots)
        .with_context(|| format!("stage=dependency_publish path={marker:?}"))?;
    Ok(Some(reused))
}

// pnpm compares these absolute paths before running scripts. Only rewrite the
// private copy, so the baseline can still seed snapshots at different paths.
fn rebase_pnpm_state(workspace: &Path, snapshot: &Path, modules: &Path) -> Result<()> {
    let path = modules.join(".pnpm-workspace-state-v1.json");
    if !metadata_if_present(&path)?.is_some_and(|meta| meta.is_file()) {
        return Ok(());
    }
    let mut state: Value = match serde_json::from_slice(&fs::read(&path)?) {
        Ok(state) => state,
        Err(err) => {
            // pnpm treats an invalid cache as absent. Preserve the bytes so the
            // package manager decides how to handle it, even in a mixed project.
            olem_proto::log_daemon_event(
                "warn",
                "verify_pnpm_state_invalid",
                &format!("path={path:?} error={err}"),
            );
            return Ok(());
        }
    };
    let snapshot = olem_proto::try_normalize_canon_path(snapshot)?;
    let mut changed = false;
    let mut rebase = |value: &mut String| {
        let source = lexical_normalize_path(Path::new(value));
        if let Some(rel) = olem_proto::strip_prefix_platform(&source, workspace) {
            let dest = if rel.as_os_str().is_empty() {
                snapshot.clone()
            } else {
                snapshot.join(rel)
            };
            *value = dest.to_string_lossy().into_owned();
            changed = true;
        }
    };
    if let Some(projects) = state.get_mut("projects").and_then(Value::as_object_mut) {
        for (mut dir, project) in std::mem::take(projects) {
            rebase(&mut dir);
            anyhow::ensure!(
                projects.insert(dir, project).is_none(),
                "duplicate project after rebasing pnpm workspace state at {path:?}"
            );
        }
    }
    if let Some(patches) = state
        .pointer_mut("/settings/patchedDependencies")
        .and_then(Value::as_object_mut)
    {
        for patch in patches.values_mut() {
            if let Value::String(file) = patch {
                rebase(file);
            }
        }
    }
    if let Some(hooks) = state.get_mut("pnpmfiles").and_then(Value::as_array_mut) {
        for hook in hooks {
            if let Value::String(file) = hook {
                rebase(file);
            }
        }
    }
    if changed {
        write_json_atomic(&path, &state)?;
    }
    Ok(())
}

fn sync_node_dependencies_isolated(
    workspace: &Path,
    repo: &olem_proto::RepoIdentity,
    snapshot: &Path,
    slot_meta_dir: Option<&Path>,
    previous: &BTreeMap<String, SnapDepRootManifest>,
    dependencies: &NodeDependencies,
    roots: &[DepRoot],
) -> Result<DepSyncOutcome> {
    let share = |reason, dep_scanned_files| -> Result<_> {
        for rel in dependencies.roots() {
            let src = workspace.join(rel);
            let dst = snapshot.join(rel);
            prepare_snapshot_parents(snapshot, rel)?;
            remove_snapshot_path(&dst, slot_meta_dir)?;
            #[cfg(unix)]
            std::os::unix::fs::symlink(&src, &dst)?;
            #[cfg(windows)]
            create_windows_dir_link_or_copy(&olem_proto::normalize_canon_path(&src), &dst, false)?;
        }
        Ok(DepSyncOutcome {
            shared_reason: Some(reason),
            dep_scanned_files,
            ..Default::default()
        })
    };
    let file_count = match dependencies {
        NodeDependencies::Shared {
            reason,
            scanned_files,
            ..
        } => return share(*reason, *scanned_files),
        NodeDependencies::Absent => {
            let dir = CacheArea::NodeDeps.entry(repo);
            if dir.is_dir()
                && let Some(lease) = try_cache_lease(&dir, CacheArea::NodeDeps, true)?
            {
                invalidate_baseline(&dir)?;
                if !remove_leased_dir(&dir, lease) {
                    olem_proto::log_daemon_event(
                        "warn",
                        "verify_dependency_cleanup_failed",
                        &format!("path={dir:?}"),
                    );
                }
            }
            return Ok(DepSyncOutcome::default());
        }
        NodeDependencies::Local { file_count, .. } => *file_count,
    };

    let deadline = Instant::now() + NODE_DEPS_SEED_TIMEOUT;
    let baseline = CacheArea::NodeDeps.for_copy(repo);
    let mut outcome = DepSyncOutcome {
        dep_scanned_files: file_count,
        ..Default::default()
    };
    if let Some(slot) = &baseline {
        let Some(count) = update_dependency_baseline(workspace, slot, roots, file_count, deadline)?
        else {
            return share("copy timeout", file_count);
        };
        outcome.dep_reused_files = count;
    }

    let now = current_epoch_timestamp();
    for root in roots {
        let rel = slash_path(&root.rel);
        prepare_snapshot_parents(snapshot, &root.rel)?;
        if let Some(expected) = previous.get(&rel)
            && expected.baseline_stamp == root.stamp
            && capture_snap_dep_root_manifest(snapshot, &root.rel, &root.stamp, now, true)
                .is_some_and(|(actual, _)| &actual == expected)
        {
            outcome.snap_dep_stamps.insert(rel, expected.clone());
            continue;
        }

        let dst = snapshot.join(&root.rel);
        remove_snapshot_path(&dst, slot_meta_dir)?;
        if let Some(slot) = &baseline {
            let base = &slot.work_dir;
            if !try_clone_dir_cow(&base.join(&root.rel), &dst) {
                copy_dependency_root(workspace, base, snapshot, root, None, None)?;
            }
        } else if copy_dependency_root(workspace, workspace, snapshot, root, None, Some(deadline))?
            .is_none()
        {
            return share("copy timeout", file_count);
        }
        rebase_pnpm_state(workspace, snapshot, &dst)
            .with_context(|| format!("stage=pnpm_workspace_state path={dst:?}"))?;
        if slot_meta_dir.is_some()
            && let Some((stamp, wait_ns)) = capture_snap_dep_root_manifest(
                snapshot,
                &root.rel,
                &root.stamp,
                current_epoch_timestamp(),
                false,
            )
        {
            if wait_ns > 0 {
                outcome.max_fresh_wait_ns = outcome.max_fresh_wait_ns.max(wait_ns);
                outcome
                    .fresh_cloned_roots
                    .push((root.rel.clone(), root.stamp.clone()));
            } else {
                outcome.snap_dep_stamps.insert(rel, stamp);
            }
        }
    }
    Ok(outcome)
}

// Walk only actual directories. Stored paths may be stale or malformed and
// must never be used as deletion targets.
fn prune_snapshot_tree(
    root: &Path,
    skip: impl Fn(&str) -> bool,
    keep: impl Fn(&str, fs::FileType) -> bool,
) -> Result<()> {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for item in
            fs::read_dir(&dir).with_context(|| format!("stage=snapshot_prune dir={dir:?}"))?
        {
            let entry = item.with_context(|| format!("stage=snapshot_prune dir={dir:?}"))?;
            let path = entry.path();
            let rel = slash_path(path.strip_prefix(root)?);
            if skip(&rel) {
                continue;
            }
            let ty = entry
                .file_type()
                .with_context(|| format!("stage=snapshot_prune path={path:?}"))?;
            if !keep(&rel, ty) {
                remove_snapshot_path(&path, None)
                    .with_context(|| format!("stage=snapshot_prune path={path:?}"))?;
            } else if ty.is_dir() {
                stack.push(path);
            }
        }
    }
    Ok(())
}

fn prune_stale_snapshot_entries(
    work_dir: &Path,
    index: &SnapshotIndex,
    active_nm_roots: &[PathBuf],
) -> Result<()> {
    let protected: HashSet<_> = active_nm_roots.iter().map(|p| slash_path(p)).collect();
    prune_snapshot_tree(
        work_dir,
        |rel| protected.contains(rel) || index.links.contains_key(rel),
        |rel, ty| {
            if !ty.is_dir() {
                return !ty.is_symlink() && index.files.contains_key(rel);
            }
            // All parents, including those of supplemental files, are in dirs.
            index.dirs.contains_key(rel)
                || protected
                    .iter()
                    .any(|root| strip_subproject(root, rel).is_some())
        },
    )
}

struct SyncedSnapshotFile {
    reused: bool,
    manifest_unchanged: bool,
    rehashed_bytes: u64,
    hash_ns: u64,
    names: mutation::NameFilter,
    entry: ManifestFileEntry,
}

fn remove_path_with_meta(path: &Path, meta: &fs::Metadata) -> std::io::Result<()> {
    if meta.is_dir() {
        remove_snapshot_tree(path)
    } else {
        remove_file_or_symlink(path, meta)
    }
}

fn prepare_snapshot_dir(path: &Path) -> Result<u32> {
    if let Some(meta) = metadata_if_present(path)? {
        if meta.is_dir() {
            let mode = file_mode_from_meta(&meta);
            if !cfg!(unix) || mode & 0o700 == 0o700 {
                return Ok(mode);
            }
        } else {
            remove_file_or_symlink(path, &meta)?;
            fs::create_dir(path)?;
        }
    } else {
        fs::create_dir(path)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(0o700)
}

// The regular walker prepares parents in order. Supplemental inputs and
// dependency roots can instead start below a directory skipped by the walker.
fn prepare_snapshot_parents(root: &Path, rel: &Path) -> Result<()> {
    let mut dst = root.to_path_buf();
    if let Some(parent) = rel.parent() {
        for component in parent.components() {
            let std::path::Component::Normal(name) = component else {
                anyhow::bail!(
                    "stage=snapshot_parent expected a workspace-relative path, got {rel:?}"
                );
            };
            dst.push(name);
            prepare_snapshot_dir(&dst)
                .with_context(|| format!("stage=snapshot_parent path={dst:?}"))?;
        }
    }
    Ok(())
}

fn set_file_modified_preserving_readonly(
    dst: &Path,
    mtime: std::time::SystemTime,
    permissions: fs::Permissions,
) -> Result<()> {
    #[cfg(windows)]
    if permissions.readonly() {
        let mut writable = permissions.clone();
        // This block only clears the Windows read-only attribute.
        #[allow(clippy::permissions_set_readonly_false)]
        writable.set_readonly(false);
        fs::set_permissions(dst, writable)?;
    }
    let file = if cfg!(windows) {
        fs::OpenOptions::new().write(true).open(dst)
    } else {
        fs::File::open(dst)
    };
    let changed = file.and_then(|f| f.set_modified(mtime));
    fs::set_permissions(dst, permissions)
        .with_context(|| format!("stage=snapshot_permissions path={dst:?}"))?;
    changed.with_context(|| format!("stage=snapshot_mtime path={dst:?}"))
}

fn sync_one_snapshot_file(
    input: &SnapshotFile,
    now: (i64, i64),
    previous: Option<&ManifestFileEntry>,
    persistent: bool,
    collect_names: bool,
) -> Result<SyncedSnapshotFile> {
    let (src, dst) = (&input.src, &input.dst);
    let needs_names = || {
        collect_names
            && matches!(input.origin, FileOrigin::Workspace)
            && mutation::is_automatic_source(&input.rel)
    };
    let cloned = matches!(input.origin, FileOrigin::Composer { cloned: true });
    let src_meta = fs::symlink_metadata(src)?;
    let source = file_stamp_from_meta(src, &src_meta);
    let existing = if persistent && !cloned {
        metadata_if_present(dst)?
    } else {
        None
    };
    let mut hash_ns = 0;
    let mut rehashed_bytes = 0;
    let mut hash = |path: &Path| {
        let started = Instant::now();
        let digest = hash_file_streaming(path);
        hash_ns += started.elapsed().as_nanos() as u64;
        rehashed_bytes += source.len;
        digest
    };
    // A changed identity needs a content check even if length and mtime match.
    if let Some(prev) = previous
        && let Some(meta) = existing.as_ref().filter(|m| m.is_file())
        && source.len == prev.src.len
        && source.mode == prev.src.mode
        && meta.len() == source.len
        && file_mode_from_meta(meta) == source.mode
    {
        let target = file_stamp_from_meta(dst, meta);
        let same_source = source == prev.src && identity_settled_before_now(&source, now);
        let same_target = target == prev.dst && identity_settled_before_now(&target, now);
        if (same_source || hash(src)? == prev.blake3_hash)
            && (same_target || hash(dst).is_ok_and(|digest| digest == prev.blake3_hash))
        {
            return Ok(SyncedSnapshotFile {
                reused: true,
                manifest_unchanged: source == prev.src && target == prev.dst,
                rehashed_bytes,
                hash_ns,
                names: Default::default(),
                entry: ManifestFileEntry {
                    src: source,
                    dst: target,
                    ..prev.clone()
                },
            });
        }
    }

    let was_cow = if cloned {
        true
    } else {
        if let Some(meta) = existing {
            remove_path_with_meta(dst, &meta)?;
        }
        clone_or_copy_with_meta(src, dst, Some(&src_meta), false)?
    };
    // Only the bytes that made it into the snapshot can certify a fresh copy.
    let (blake3_hash, names) = if needs_names() {
        let started = Instant::now();
        let result = fs::File::open(dst)
            .and_then(|file| mutation::NameFilter::read(file, source.len))
            .with_context(|| format!("hashing snapshot source {dst:?}"))?;
        hash_ns += started.elapsed().as_nanos() as u64;
        result
    } else {
        (hash(dst)?, mutation::NameFilter::default())
    };
    let mut target = file_stamp_from_meta(dst, &fs::symlink_metadata(dst)?);
    if target.ino == 0
        && let Some(prev) = previous
        && (target.mtime_secs, target.mtime_nanos) <= (prev.dst.mtime_secs, prev.dst.mtime_nanos)
    {
        // On filesystems without stable file IDs, advance mtime for build tools.
        let secs = now.0.max(prev.dst.mtime_secs).saturating_add(1);
        let mt = std::time::UNIX_EPOCH
            .checked_add(Duration::from_secs(secs as u64))
            .context("snapshot modification time out of range")?;
        set_file_modified_preserving_readonly(dst, mt, src_meta.permissions())?;
        target = file_stamp_from_meta(dst, &fs::symlink_metadata(dst)?);
    }
    Ok(SyncedSnapshotFile {
        reused: false,
        manifest_unchanged: false,
        rehashed_bytes: source.len,
        hash_ns,
        names,
        entry: ManifestFileEntry {
            src: source,
            dst: target,
            blake3_hash,
            was_cow,
        },
    })
}

fn create_frozen_snapshot_for_repo(
    source_root: &Path,
    repo: &olem_proto::RepoIdentity,
    expected: &[String],
    use_persistent_slot: bool,
    dependencies: &NodeDependencies,
    dependency_files: &[DepRoot],
    collect_names: bool,
) -> Result<FrozenSnapshot> {
    let reg_t0 = Instant::now();
    let canon_root = olem_proto::normalize_canon_path(source_root);
    let backing = if use_persistent_slot && let Some(slot) = CacheArea::Snapshot.for_copy(repo) {
        SnapshotBacking::Persistent(slot)
    } else {
        SnapshotBacking::Ephemeral(
            TempDirGuard::new("olem-verify-snap")
                .context("failed to create temporary verification snapshot dir")?,
        )
    };
    let (snap_root, slot_meta_dir) = match &backing {
        SnapshotBacking::Ephemeral(t) => (t.path(), None),
        SnapshotBacking::Persistent(slot) => {
            (slot.work_dir.as_path(), Some(slot.meta_dir.as_path()))
        }
    };
    let is_persistent = slot_meta_dir.is_some();
    let manifest_save_path = slot_meta_dir.map(|dir| dir.join(".snap-manifest.json"));
    let prev_manifest = match &manifest_save_path {
        Some(path) => read_manifest::<PersistentSnapshotManifest>(path)?
            .filter(|m| m.version == SNAPSHOT_MANIFEST_VERSION)
            .unwrap_or_default(),
        None => PersistentSnapshotManifest::default(),
    };
    let now_ts = current_epoch_timestamp();
    let mut index = SnapshotIndex::default();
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
    let mut items = Vec::new();
    let mut dep_paths = Vec::new();
    let mut has_out_of_walk_files = false;
    #[cfg(unix)]
    let mut dir_dst_modes: HashMap<String, u32> = HashMap::new();

    visit_snapshot_inputs(&canon_root, expected, |src, rel, kind, extra| {
        if extra {
            has_out_of_walk_files = true;
            if in_node_modules(&rel) {
                // Only explicit file hashes reach this branch. A replacement link
                // must fail the expected hash check without opening its target.
                if matches!(kind, SnapshotInput::File) {
                    dep_paths.push((rel, source_stamp(src)?));
                }
                return Ok(());
            }
            if rel
                .rsplit_once('/')
                .is_some_and(|(dir, _)| !index.dirs.contains_key(dir))
            {
                prepare_snapshot_parents(snap_root, Path::new(&rel))?;
                record_ancestor_dir_modes(&canon_root, &rel, &mut index.dirs)?;
            }
        }
        let dst = snap_root.join(&rel);
        match kind {
            SnapshotInput::Directory => {
                let _current_mode = prepare_snapshot_dir(&dst)
                    .with_context(|| format!("stage=snapshot_replace path={rel:?}"))?;
                #[cfg(unix)]
                dir_dst_modes.insert(rel.clone(), _current_mode);
                index.dirs.insert(rel, file_mode_fingerprint(src)?);
            }
            SnapshotInput::Symlink(link_target) => {
                if is_persistent {
                    remove_snapshot_path(&dst, None)?;
                }
                #[cfg(unix)]
                std::os::unix::fs::symlink(&link_target, &dst)
                    .with_context(|| format!("stage=snapshot_symlink path={rel:?}"))?;
                #[cfg(windows)]
                {
                    let sym_res = if src.is_dir() {
                        std::os::windows::fs::symlink_dir(&link_target, &dst)
                    } else {
                        std::os::windows::fs::symlink_file(&link_target, &dst)
                    };
                    if let Err(err) = sym_res {
                        let ct = olem_proto::try_normalize_canon_path(src)?;
                        if olem_proto::strip_prefix_platform(&ct, &canon_root).is_none()
                            || is_sensitive_path(&ct)
                        {
                            return Err(err)
                                .with_context(|| format!("stage=snapshot_symlink path={rel:?}"));
                        }
                        if ct.is_file() {
                            clone_or_copy_file(&ct, &dst)?;
                        } else {
                            create_windows_dir_link_or_copy(&ct, &dst, true)?;
                        }
                    }
                }
                index.links.insert(rel, link_target);
            }
            SnapshotInput::File => {
                items.push(SnapshotFile {
                    src: src.to_owned(),
                    dst,
                    rel,
                    origin: FileOrigin::Workspace,
                });
            }
        }
        Ok(())
    })?;
    let php_vendor_stamps = queue_php_vendor_files(
        &canon_root,
        snap_root,
        &prev_manifest.php_vendor_stamps,
        &mut items,
    )?;
    use rayon::prelude::*;
    let io_bucket = olem_proto::current_disk_io_bucket();
    let synced: Vec<_> = items
        .into_par_iter()
        .map(|file| {
            let _io_guard = olem_proto::attach_disk_io_bucket(io_bucket.clone());
            let sf = sync_one_snapshot_file(
                &file,
                now_ts,
                prev_manifest.files.get(&file.rel),
                is_persistent,
                collect_names,
            )
            .with_context(|| format!("stage=snapshot_sync path={:?}", file.rel))?;
            anyhow::Ok((file, sf))
        })
        .collect::<Result<_>>()?;
    for (
        SnapshotFile {
            src,
            dst,
            rel: rel_norm,
            origin,
        },
        sf,
    ) in synced
    {
        scanned_files += 1;
        reused_files += usize::from(sf.reused);
        any_manifest_entry_changed |= !sf.manifest_unchanged;
        rehashed_bytes = rehashed_bytes.saturating_add(sf.rehashed_bytes);
        total_hash_ns = total_hash_ns.saturating_add(sf.hash_ns);
        if sf.entry.was_cow {
            cow_count += 1;
        } else {
            regular_count += 1;
        }
        // Composer dependencies already contribute their tree digest to the input ID.
        if matches!(origin, FileOrigin::Workspace) {
            index.files.insert(
                rel_norm.clone(),
                FileHash {
                    hash: sf.entry.blake3_hash.clone(),
                    identity: sf.entry.src,
                    names: sf.names,
                },
            );
        }
        if is_persistent {
            if !sf.manifest_unchanged
                && [sf.entry.src, sf.entry.dst]
                    .iter()
                    .any(|id| id.ino != 0 && !identity_settled_before_now(id, now_ts))
            {
                unsettled_manifest_paths.push((rel_norm.clone(), src, dst));
            }
            next_manifest_files.insert(rel_norm, sf.entry);
        }
    }
    let mut reg_sync_ms = reg_t0.elapsed().as_millis() as u64;
    let dep_t0 = Instant::now();
    let mut dep_outcome = sync_node_dependencies_isolated(
        &canon_root,
        repo,
        snap_root,
        slot_meta_dir,
        &prev_manifest.snap_dep_stamps,
        dependencies,
        dependency_files,
    )
    .context("preparing verification snapshot node_modules")?;
    let dep_sync_ms = dep_t0.elapsed().as_millis() as u64;
    let shared_dependencies = dep_outcome.shared_reason;
    let tail_reg_t0 = Instant::now();
    for (norm, identity) in dep_paths {
        if !dependencies
            .roots()
            .iter()
            .any(|root| Path::new(&norm).starts_with(root))
        {
            continue;
        }
        let target = snap_root.join(&norm);
        if target.is_file() && !is_sensitive_path(&target) {
            record_ancestor_dir_modes(&canon_root, &norm, &mut index.dirs)?;
            let h_t0 = Instant::now();
            let hash = hash_file_streaming(&target)?;
            index.files.insert(
                norm,
                FileHash {
                    hash,
                    identity,
                    names: Default::default(),
                },
            );
            total_hash_ns = total_hash_ns.saturating_add(h_t0.elapsed().as_nanos() as u64);
            rehashed_bytes = rehashed_bytes.saturating_add(identity.len);
        }
    }
    if is_persistent {
        let mut protected_dep_roots = dependencies.roots().to_vec();
        protected_dep_roots.extend(php_vendor_stamps.keys().map(PathBuf::from));
        prune_stale_snapshot_entries(snap_root, &index, &protected_dep_roots)?;
    }
    let (mut restricted_dirs, mut restricted_rel_dirs) = (Vec::new(), Vec::new());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut sorted: Vec<(&str, u32)> = index
            .dirs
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
            let entry = &next_manifest_files[rel_norm];
            for id in [&entry.src, &entry.dst] {
                wait_ns = wait_ns.max(identity_wait_ns_until_settled(id, cur_ts));
            }
        }
        if wait_ns > 0 {
            std::thread::sleep(Duration::from_nanos(wait_ns + 1_000_000));
        }
        let fence_ts = current_epoch_timestamp();
        for (rel_norm, src_p, dst_p) in unsettled_manifest_paths {
            let entry = next_manifest_files.get_mut(&rel_norm).unwrap();
            for (id, path, source) in [
                (&mut entry.src, src_p, true),
                (&mut entry.dst, dst_p, false),
            ] {
                if id.ino == 0 || identity_settled_before_now(id, now_ts) {
                    continue;
                }
                let unchanged = identity_settled_before_now(id, fence_ts)
                    && fs::symlink_metadata(&path)
                        .is_ok_and(|m| file_stamp_from_meta(&path, &m) == *id)
                    && (!source
                        || hash_file_streaming(&path).is_ok_and(|hash| hash == entry.blake3_hash));
                if !unchanged {
                    // Without a stable file ID the next verification must compare bytes.
                    id.ino = 0;
                }
            }
        }
        for (nm_rel, cur_stamp) in &dep_outcome.fresh_cloned_roots {
            if let Some((settled_manifest, _)) =
                capture_snap_dep_root_manifest(snap_root, nm_rel, cur_stamp, fence_ts, true)
            {
                dep_outcome
                    .snap_dep_stamps
                    .insert(slash_path(nm_rel), settled_manifest);
            }
        }
    }

    if let Some(mpath) = manifest_save_path {
        let nm_roots: Vec<_> = dependencies
            .roots()
            .iter()
            .map(|root| slash_path(root))
            .collect();
        let manifest_dirty = prev_manifest.version != SNAPSHOT_MANIFEST_VERSION
            || any_manifest_entry_changed
            || nm_roots != prev_manifest.nm_roots
            || dep_outcome.snap_dep_stamps != prev_manifest.snap_dep_stamps
            || php_vendor_stamps != prev_manifest.php_vendor_stamps
            || next_manifest_files.len() != prev_manifest.files.len()
            || restricted_rel_dirs != prev_manifest.restricted_dirs;
        if manifest_dirty {
            write_json_atomic(
                &mpath,
                &PersistentSnapshotManifest {
                    version: SNAPSHOT_MANIFEST_VERSION,
                    files: next_manifest_files,
                    restricted_dirs: restricted_rel_dirs,
                    nm_roots,
                    snap_dep_stamps: dep_outcome.snap_dep_stamps,
                    php_vendor_stamps: php_vendor_stamps.clone(),
                },
            )
            .with_context(|| format!("stage=snapshot_publish path={mpath:?}"))?;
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
        input_snapshot_id: index.id(dependencies, &php_vendor_stamps),
        shared_dependencies,
        file_hashes: Arc::new(index.files),
        links: index.links,
        cow_backend,
        timings: VerifyPhaseTimings {
            scanned_files,
            reused_files,
            dep_scanned_files: dep_outcome.dep_scanned_files,
            dep_reused_files: dep_outcome.dep_reused_files,
            rehashed_bytes,
            snapshot_sync_ms: reg_sync_ms,
            dep_sync_ms,
            hash_ms: total_hash_ns / 1_000_000,
            ..Default::default()
        },
        has_out_of_walk_files,
        php_vendor_stamps,
    })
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
    let path = entry_dir.join(".olem-cache-meta.json");
    if let Err(err) = write_json_atomic(&path, meta) {
        olem_proto::log_daemon_event(
            "warn",
            "verify_cache_meta_write_failed",
            &format!("path={} error={err}", path.display()),
        );
    }
}

pub fn olem_cache_root() -> PathBuf {
    olem_proto::olem_cache_root()
}

struct CacheLease {
    stable: fs::File,
    legacy_snapshot: Option<olem_proto::LeaderLock>,
}

impl Drop for CacheLease {
    fn drop(&mut self) {
        // Closing just our descriptor can leave the lock held across a concurrent fork.
        self.legacy_snapshot = None;
        if let Err(error) = self.stable.unlock() {
            olem_proto::log_daemon_event("warn", "verify_cache_unlock", &error.to_string());
        }
    }
}

fn remove_leased_dir(path: &Path, mut lease: CacheLease) -> bool {
    lease.legacy_snapshot = None;
    remove_snapshot_tree(path).is_ok()
}

fn try_cache_lease(entry: &Path, area: CacheArea, pruning: bool) -> Result<Option<CacheLease>> {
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
    match if area == CacheArea::Target && !pruning {
        stable.try_lock_shared()
    } else {
        stable.try_lock()
    } {
        Ok(()) => {}
        Err(fs::TryLockError::WouldBlock) => return Ok(None),
        Err(fs::TryLockError::Error(e)) => return Err(e.into()),
    }
    let mut lease = CacheLease {
        stable,
        legacy_snapshot: None,
    };
    if pruning && !entry.try_exists()? {
        return Ok(None);
    }
    if !pruning {
        fs::create_dir_all(entry)?;
    }
    anyhow::ensure!(
        fs::symlink_metadata(entry)?.is_dir(),
        "stage=cache_open expected a directory at {entry:?}"
    );
    if area == CacheArea::Snapshot {
        lease.legacy_snapshot = olem_proto::LeaderLock::try_acquire(entry.join(".snap.lock"))?;
        if lease.legacy_snapshot.is_none() {
            return Ok(None);
        }
    }
    Ok(Some(lease))
}

fn prune_dead_worktree_entries(root: &Path, keep: &Path, area: CacheArea) {
    let Ok(rd) = fs::read_dir(root) else { return };
    for item in rd.flatten() {
        let p = item.path();
        if item.file_name() == ".leases" || p == keep || !p.is_dir() {
            continue;
        }
        let dead = || {
            read_cache_entry_meta(&p)
                .is_some_and(|m| matches!(m.worktree_root.try_exists(), Ok(false)))
        };
        if dead()
            && let Ok(Some(lease)) = try_cache_lease(&p, area, true)
            && dead()
        {
            let _ = remove_leased_dir(&p, lease);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CacheArea {
    Snapshot,
    NodeDeps,
    Target,
}

struct CacheSlot {
    meta_dir: PathBuf,
    work_dir: PathBuf,
    _lease: CacheLease,
}

impl CacheArea {
    fn pool(self) -> &'static str {
        match self {
            Self::Snapshot => "snapshots",
            Self::NodeDeps => "node_deps",
            Self::Target => "verify",
        }
    }

    fn entry(self, repo: &olem_proto::RepoIdentity) -> PathBuf {
        olem_cache_root().join(self.pool()).join(format!(
            "{}-{}",
            &repo.repo_id[..12],
            &repo.worktree_id[..8]
        ))
    }

    fn acquire(self, repo: &olem_proto::RepoIdentity) -> Result<Option<CacheSlot>> {
        let meta_dir = self.entry(repo);
        let Some(lease) = try_cache_lease(&meta_dir, self, false)? else {
            return Ok(None);
        };
        let work_dir = match self {
            Self::Snapshot => {
                sweep_slot_trash_deps_async(&meta_dir);
                meta_dir.join("worktree")
            }
            Self::NodeDeps => meta_dir.join("baseline"),
            Self::Target => meta_dir.clone(),
        };
        if self != Self::Target {
            fs::create_dir_all(&work_dir)?;
            anyhow::ensure!(
                fs::symlink_metadata(&work_dir)?.is_dir(),
                "stage=cache_open expected a directory at {work_dir:?}"
            );
        }
        write_cache_entry_meta(
            &meta_dir,
            &VerifyCacheEntryMeta {
                worktree_root: repo.worktree_root.clone(),
                repo_id: repo.repo_id.clone(),
                worktree_id: repo.worktree_id.clone(),
                last_used_epoch_secs: current_epoch_secs(),
            },
        );
        prune_dead_worktree_entries(meta_dir.parent().unwrap(), &meta_dir, self);
        Ok(Some(CacheSlot {
            meta_dir,
            work_dir,
            _lease: lease,
        }))
    }

    fn for_copy(self, repo: &olem_proto::RepoIdentity) -> Option<CacheSlot> {
        self.acquire(repo).unwrap_or_else(|err| {
            olem_proto::log_daemon_event(
                "warn",
                "verify_cache_unavailable",
                &format!("path={} error={err:#}", self.entry(repo).display()),
            );
            None
        })
    }
}

fn prepare_verify_target_cache_dir(repo: &olem_proto::RepoIdentity) -> Result<SnapshotTempDir> {
    let backing = match CacheArea::Target.acquire(repo)? {
        Some(slot) => SnapshotBacking::Persistent(slot),
        None => SnapshotBacking::Ephemeral(TempDirGuard::new("olem-private-target")?),
    };
    Ok(SnapshotTempDir {
        backing,
        restricted_dirs: Vec::new(),
    })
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
        remove_path_with_meta(dst, &dm)?;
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
    let owned;
    let meta = match known_src_meta {
        Some(meta) => meta,
        None => {
            owned = fs::metadata(src)?;
            &owned
        }
    };
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        if let (Ok(input), Ok(output)) = (fs::File::open(src), fs::File::create(dst)) {
            if unsafe { libc::ioctl(output.as_raw_fd(), libc::FICLONE, input.as_raw_fd()) } == 0 {
                if let Ok(mt) = meta.modified() {
                    output.set_modified(mt)?;
                }
                output.set_permissions(meta.permissions())?;
                return Ok(true);
            }
            drop(output);
            fs::remove_file(dst)?;
        }
    }
    let copied = fs::copy(src, dst)
        .with_context(|| format!("failed to copy {} -> {}", src.display(), dst.display()))?;
    olem_proto::record_disk_read(copied);
    olem_proto::record_disk_write(copied);
    if let Ok(mt) = meta.modified() {
        set_file_modified_preserving_readonly(dst, mt, meta.permissions())?;
    } else {
        fs::set_permissions(dst, meta.permissions())?;
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn verification_keeps_credentials_out_of_command_metadata_without_changing_execution() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir(root.join(".git")).unwrap();
        let first = "sample_value_for_explicit_check";
        let second = "sample_value_for_rule_check";
        let rules = serde_json::json!({"rules":[{"name":"check","kind":"unit",
            "commands":[format!("echo password={second} > rule.txt")]
        }]});
        fs::write(root.join("olem.verify.json"), rules.to_string()).unwrap();
        let request = VerifyRequest {
            commands: vec![format!("echo password={first} > explicit.txt")],
            rules: true,
            ..Default::default()
        };
        let result = run_local_verify(root, &request).await.unwrap();
        assert!(result.passed);
        assert!(
            fs::read_to_string(root.join("explicit.txt"))
                .unwrap()
                .contains(first)
        );
        assert!(
            fs::read_to_string(root.join("rule.txt"))
                .unwrap()
                .contains(second)
        );
        let encoded = serde_json::to_string(&result).unwrap();
        assert!(!encoded.contains(first) && !encoded.contains(second));
        assert!(
            result
                .executed_targets
                .iter()
                .all(|cmd| cmd.contains(olem_firewall::REDACTED_MARKER))
        );
        assert!(
            result.rule_results[0].executed_commands[0].contains(olem_firewall::REDACTED_MARKER)
        );
        let invalid = run_local_verify(
            root,
            &VerifyRequest {
                commands: vec![format!("echo password={first} \0")],
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(invalid.exit_code, 2);
        assert!(!serde_json::to_string(&invalid).unwrap().contains(first));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn verify_preserves_the_shell_status_for_signalled_commands() {
        let dir = tempfile::tempdir().unwrap();
        let response = run_local_verify(
            dir.path(),
            &VerifyRequest {
                commands: vec!["kill -TERM $$".into()],
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(response.exit_code, 128 + libc::SIGTERM);
        assert!(!response.passed && !response.commands_succeeded);
    }

    #[tokio::test]
    async fn local_verification_explicitly_persists_writes_and_never_mutates_on_its_own() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir(root.join("app")).unwrap();
        std::fs::write(root.join("app/test.js"), "// test").unwrap();
        std::fs::write(
            root.join("olem.verify.json"),
            r#"{"rules":[{
            "name":"project","kind":"unit","paths":["app/**"],"cwd":"app","tests":["*.js"],
            "commands":["echo {tests} > ran.txt"]
        }]}"#,
        )
        .unwrap();
        let req = VerifyRequest {
            changed_files: vec!["app/test.js".into()],
            commands: vec!["echo ok > base.txt".into()],
            rules: true,
            ..Default::default()
        };
        let frozen = run_verify(root, &req, None).await.unwrap();
        assert!(
            frozen.passed && frozen.workspace_cloned && frozen.snapshot_isolated,
            "{:?}",
            frozen
        );
        assert!(!root.join("base.txt").exists() && !root.join("app/ran.txt").exists());
        let result = run_local_verify(root, &req).await.unwrap();
        assert!(
            result.passed
                && !result.workspace_cloned
                && !result.snapshot_isolated
                && !result.write_fenced,
            "{:?}",
            result
        );
        assert!(result.input_snapshot_id.is_empty() && result.mutation_report.is_none());
        assert_eq!(result.rule_results[0].tests, ["test.js"]);
        assert_eq!(
            std::fs::read_to_string(root.join("app/ran.txt"))
                .unwrap()
                .trim(),
            "test.js"
        );
        let failed = run_local_verify(
            root,
            &VerifyRequest {
                commands: vec!["echo failed > base.txt".into(), "exit 7".into()],
                ..req
            },
        )
        .await
        .unwrap();
        assert!(!failed.passed && failed.diagnostic_snapshot.is_none());
        let repo = discover_repo(root);
        let store = StoreHandle::open(repo.db_path()).unwrap();
        let events = store
            .load_telemetry_events(Some(repo.worktree_id), 10)
            .await
            .unwrap();
        assert_eq!(events.len(), 2, "{events:?}");
        assert!(events.iter().all(|e| e.tool == "olem_verify"));
        assert_eq!(
            events.iter().map(|e| e.raw_bytes).sum::<u64>(),
            (result.raw_bytes + failed.raw_bytes) as u64
        );
        store.shutdown().await;
        assert_eq!(
            std::fs::read_to_string(root.join("base.txt"))
                .unwrap()
                .trim(),
            "failed"
        );
    }
    use super::*;
    use olem_proto::file_meta::metadata_mtime_tuple;
    use tempfile::tempdir;

    const TEST_PY_BIN: &str = if cfg!(windows) { "python" } else { "python3" };

    mod caller_selection;

    fn write_project_files(root: &Path, files: &[(&str, &str)]) {
        for &(name, source) in files {
            let path = root.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, source)
                .unwrap_or_else(|err| panic!("writing {}: {err}", path.display()));
        }
    }

    async fn run_full(root: &Path, commands: Vec<String>) -> Result<VerifyResponse> {
        run_verify(
            root,
            &VerifyRequest {
                scope: VerifyScope::Full,
                commands,
                ..Default::default()
            },
            None,
        )
        .await
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unreadable_fixture_cannot_turn_a_failing_check_into_a_pass() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().unwrap();
        let root = dir.path();
        let fixtures = root.join("fixtures");
        fs::create_dir(&fixtures).unwrap();
        let file = fixtures.join("case.js");
        fs::write(&file, "failing input").unwrap();
        let request = VerifyRequest {
            commands: vec!["if test -f fixtures/case.js; then exit 23; fi; echo clean".into()],
            ..Default::default()
        };
        assert_eq!(
            run_verify(root, &request, None).await.unwrap().exit_code,
            23
        );
        for path in [&file, &fixtures] {
            let original = fs::metadata(path).unwrap().permissions();
            fs::set_permissions(path, fs::Permissions::from_mode(0o000)).unwrap();
            // Privileged CI users can still read mode 000. Only assert EACCES when
            // the filesystem actually enforces it.
            if fs::read(&file).is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied) {
                let id = compute_input_snapshot_id(root, &[]).unwrap_err();
                let verify = run_verify(root, &request, None).await.unwrap_err();
                for err in [id, verify] {
                    let message = format!("{err:#}");
                    assert!(
                        message.contains("stage=snapshot_") && message.contains("fixtures"),
                        "{message}"
                    );
                }
            }
            fs::set_permissions(path, original).unwrap();
        }
        fs::remove_file(file).unwrap();
        assert!(run_verify(root, &request, None).await.unwrap().passed);
    }

    #[cfg(unix)]
    async fn test_run(root: &Path, command: &str, timeout: Duration) -> CommandRunResult {
        let spec = SandboxSpec {
            label: "test".into(),
            ..Default::default()
        };
        execute_command_unqueued(&spec, command, root, root, timeout)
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
    async fn command_leader_exit_and_cancellation_reap_descendants() {
        let dir = tempdir().unwrap();
        let started = Instant::now();
        let out = test_run(
            dir.path(),
            "sleep 30 & printf '%s' \"$!\" > pid1; printf leader-finished; exit 0",
            Duration::from_millis(250),
        )
        .await;
        assert!(
            started.elapsed() < Duration::from_secs(2)
                && !out.timed_out
                && out.passed
                && out.exit_code == 0
                && String::from_utf8_lossy(&out.stdout).contains("leader-finished"),
            "leader exit 0 must not be reported as timeout: exit={} timed_out={} stdout={:?}",
            out.exit_code,
            out.timed_out,
            String::from_utf8_lossy(&out.stdout)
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
    fn offline_cargo_fallback_keeps_hash_in_lib_path_and_runs_doctests() {
        let dir = tempdir().unwrap();
        write_project_files(
            dir.path(),
            &[
                (
                    "Cargo.toml",
                    "[lib]\npath = 'lib#entry.rs' # custom source\n",
                ),
                ("lib#entry.rs", "//! ```\n//! assert!(false);\n//! ```\n"),
            ],
        );
        let packages = fallback_single_pkg_meta(dir.path());
        assert_eq!(packages[0].lib_src_rel.as_deref(), Some("lib#entry.rs"));
        assert!(
            workspace_full_cargo_commands(&packages)
                .iter()
                .any(|cmd| cmd == "cargo test --doc")
        );
    }

    #[test]
    fn cargo_change_detection_keeps_renames_and_untracked_files_relative_to_the_project() {
        let work = tempdir().unwrap();
        let root = work.path();
        let project = root.join("services/billing");
        let git = |args: &[&str]| {
            let status = crate::test_git::run(root, args);
            assert!(status.success(), "git {args:?}");
        };
        write_project_files(
            root,
            &[("services/billing/src/before.rs", "fn before() {}\n")],
        );
        git(&["init", "-q"]);
        git(&["add", "."]);
        git(&[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            "base",
        ]);
        git(&[
            "mv",
            "services/billing/src/before.rs",
            "services/billing/src/账 单.rs",
        ]);
        write_project_files(
            root,
            &[
                ("services/billing/new package/src/mod.rs", "fn added() {}\n"),
                (
                    "services/billing/new package/tests/name.rs",
                    "fn check() {}\n",
                ),
                ("services/unrelated/src/main.rs", "fn main() {}\n"),
            ],
        );

        let mut paths = detect_changed_files(&project).unwrap();
        paths.sort();
        assert_eq!(
            paths,
            [
                "new package/src/mod.rs",
                "new package/tests/name.rs",
                "src/before.rs",
                "src/账 单.rs",
            ]
        );
    }

    #[test]
    fn shell_precheck_and_cargo_selection_work() {
        assert!(check_shell_syntax("cargo test --lib").valid);
        assert!(
            !check_shell_syntax_for_platform("if true; then echo hi", false).valid
                && !check_shell_syntax("   ").valid
        );
        assert!(
            check_shell_syntax_for_platform(
                r#"if exist src (echo it's ok) && .\mvnw.cmd -B test"#,
                true
            )
            .valid
        );
        let commands = cargo_target_commands(
            " -p store",
            &minimal_cargo_filters(
                ["billing", "billing::tests", "other"]
                    .map(str::to_string)
                    .into(),
                4,
            ),
            &["worker", "server"].map(str::to_string).into(),
            &["checkout"].map(str::to_string).into(),
        );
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
        assert!(crate::test_git::run(&root, &["init", "-q"]).success());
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
        let sb_resp = run_full(&canon_root, vec![rogue_cmd]).await.unwrap();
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
        write_project_files(
            root,
            &[
                ("src/lib.rs", "pub fn ok() -> i32 { 1 }\n"),
                (
                    "src/.olem-tmp-00000000000000000000000000000000",
                    "tracked fixture\n",
                ),
            ],
        );
        assert!(crate::test_git::run(root, &["init", "-q"]).success());
        assert!(crate::test_git::run(root, &["add", "--", "."]).success());
        assert!(
            crate::test_git::run(
                root,
                &[
                    "-c",
                    "user.name=T",
                    "-c",
                    "user.email=t@t",
                    "commit",
                    "-qm",
                    "init"
                ]
            )
            .success()
        );
        let base_id = compute_input_snapshot_id(root, &[]).unwrap();
        write_project_files(
            root,
            &[
                ("src/.olem-atomic-stage-42-9.tmp", "in-flight atomic write"),
                (
                    "src/.olem-tmp-11111111111111111111111111111111",
                    "untracked transient",
                ),
            ],
        );
        assert_eq!(compute_input_snapshot_id(root, &[]).unwrap(), base_id);
        let snap = create_frozen_snapshot_for_repo(
            root,
            &discover_repo(root),
            &[],
            false,
            &NodeDependencies::Absent,
            &[],
            false,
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
        // Both sides can access the build target even when Landlock fences off /tmp.
        let target = CacheArea::Target.entry(&discover_repo(&root));
        let started_flag = target.join("test-started.flag");
        let proceed_flag = target.join("host-mutated.flag");

        write_project_files(
            &root,
            &[
                (
                    "node_modules/.package-lock.json",
                    r#"{"lockfileVersion":3}"#,
                ),
                (
                    "package.json",
                    r#"{"name":"isolated-nm-e2e","version":"1.0.0","scripts":{"test":"node --test"}}"#,
                ),
                (
                    "node_modules/tiny-calc/package.json",
                    r#"{"name":"tiny-calc","version":"1.0.0","main":"index.js"}"#,
                ),
                (
                    "node_modules/tiny-calc/index.js",
                    "module.exports.version = 'v1'; module.exports.triple = (n) => n * 3;\n",
                ),
            ],
        );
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
        let verify_task = tokio::spawn(async move { run_full(&root_for_verify, Vec::new()).await });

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
        write_project_files(
            &root,
            &[
                (
                    "node_modules/tiny-calc/package.json",
                    r#"{"name":"tiny-calc","version":"2.0.0","main":"index.js"}"#,
                ),
                (
                    "node_modules/tiny-calc/index.js",
                    "module.exports.version = 'v2'; module.exports.triple = (n) => n * 999;\n",
                ),
            ],
        );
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
        let resp2 = run_full(&root, Vec::new()).await.unwrap();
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

        // A limit reached after one complete dependency root must discard the
        // earlier copy plan, even when sibling packages are scanned in parallel.
        write_project_files(
            &root,
            &[
                ("a/node_modules/ready.js", "ok"),
                ("node_modules/x/a", "a"),
                ("node_modules/y/b", "b"),
                ("node_modules/z/c", "c"),
            ],
        );
        let oversized = root.join("node_modules/large-fixture");
        fs::File::create(&oversized)
            .unwrap()
            .set_len(NODE_DEPS_MAX_BYTES + 1)
            .unwrap();
        let mut pending = Vec::new();
        let live = inspect_node_dependencies(&root, Some(&mut pending)).unwrap();
        assert_eq!(live.roots().len(), 2);
        assert!(pending.is_empty());
        assert!(live.same_inputs(&inspect_node_dependencies(&root, None).unwrap()));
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
        assert!(
            go_plan.toolchain == "go" && go_plan.subplans[0].commands[0].contains("./pkg/util")
        );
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
        let mplan = resolve_verify_plan(
            mdir.path(),
            mdir.path(),
            &VerifyRequest {
                scope: VerifyScope::Affected,
                changed_files: vec!["src/main/java/com/acme/OrderServiceImpl.java".into()],
                ..Default::default()
            },
        )
        .unwrap();
        assert!(
            mplan.toolchain == "maven" && mplan.subplans[0].commands[0].contains("mvn -B -o test")
        );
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
            py_plan.subplans[0].commands[0].contains("unittest")
                && py_plan.subplans[0].commands[0].contains("test_paging.py")
        );
        let py_full =
            resolve_verify_plan(py_dir.path(), py_dir.path(), &VerifyRequest::default()).unwrap();
        assert_eq!(py_full.toolchain, "unittest");
        assert!(
            py_full.subplans[0].commands[0].contains("unittest")
                && py_full.subplans[0].commands[0].contains("test_paging.py")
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

    #[test]
    fn ctest_excludes_skipped_cases_without_subtracting_disabled_cases_twice() {
        for (total, executed) in [(1, 0), (2, 1)] {
            let report = format!(
                "100% tests passed out of {total}\n\nThe following tests did not run:\n\
                1 - optional (Skipped)\n3 - other (Disabled)\n"
            );
            assert_eq!(parse_executed_test_count("ctest", &report), Some(executed));
        }
    }

    #[test]
    fn color_and_tool_output_do_not_change_the_final_test_count() {
        for (runner, line, expected) in [
            (
                "maven",
                "[INFO] Tests run: \x1b[34m3\x1b[m, Skipped: \x1b[33m3\x1b[m",
                0,
            ),
            (
                "cargo",
                "\x1b[32mSummary [  0.1s]\x1b[m 1 test run: 1 passed",
                1,
            ),
            ("pytest", "child: 7 passed in 1.0s\n1 skipped in 0.03s", 0),
        ] {
            assert_eq!(
                parse_executed_test_count(runner, line),
                Some(expected),
                "{runner}"
            );
        }
    }

    #[tokio::test]
    async fn diagnostic_uses_only_the_failed_commands_output() {
        let root = tempdir().unwrap();
        let report = run_full(
            root.path(),
            vec![
                "echo lint: 0 errors, 12 warnings".into(),
                "echo [warn] page.tsx && echo [warn] Code style issues found && exit 1".into(),
            ],
        )
        .await
        .unwrap();
        assert_eq!(report.exit_code, 1);
        assert!(report.output.contains("0 errors, 12 warnings"));
        let reason = report.diagnostic_snapshot.unwrap().reason;
        assert!(reason.contains("Code style issues found"), "{reason}");
    }

    #[tokio::test]
    async fn an_empty_suite_does_not_hide_another_projects_failing_test() {
        let root = tempdir().unwrap();
        write_project_files(
            root.path(),
            &[
                ("package.json", "{}"),
                (
                    "empty.test.js",
                    "require('node:test').skip('unfinished', () => {});\n",
                ),
                (
                    "test_check.py",
                    "import unittest\nclass Case(unittest.TestCase):\n def test_diff(self): self.assertEqual(4, 5)\n",
                ),
            ],
        );
        let report = run_full(root.path(), vec![]).await.unwrap();
        assert_eq!(report.toolchain, "node+unittest", "{}", report.output);
        assert!(
            report
                .uncovered_scope
                .iter()
                .any(|s| s.contains("0 test cases executed in node"))
        );
        assert_eq!(
            report.status(),
            olem_proto::VerifyStatus::Failed,
            "{}",
            report.output
        );
        assert!(report.diagnostic_snapshot.is_some());
        assert!(!report.commands_succeeded);
        assert_eq!(report.executed_test_count, Some(1));
    }

    #[tokio::test]
    async fn skipped_cases_and_unrelated_passing_suites_do_not_certify_an_empty_target() {
        for (runner, summary) in [
            ("node", "# tests 2\n# pass 0\n# skipped 1\n# todo 1"),
            ("node", "Tests: 2 skipped, 2 total"),
            ("node", "Tests  3 skipped (3)"),
            ("unittest", "Ran 1 test in 0.01s\n\nOK (skipped=1)"),
            ("maven", "Tests run: 3, Failures: 0, Errors: 0, Skipped: 3"),
            ("gradle", "2 tests completed, 2 skipped"),
            ("phpunit", "Tests: 8, Assertions: 0, Skipped: 8."),
        ] {
            assert_eq!(
                parse_executed_test_count(runner, summary),
                Some(0),
                "{runner} {summary}"
            );
        }
        let dir = tempdir().unwrap();
        let root = dir.path();
        let package = root.join("package.json");
        fs::write(&package, r#"{"scripts":{"test":"exit 0"}}"#).unwrap();
        assert!(!node_package_has_test_script(root));
        fs::write(
            package,
            r#"{"scripts":{"pretest":"node --test","test":"true"}}"#,
        )
        .unwrap();
        assert!(node_package_has_test_script(root));
        fs::write(root.join("test_example.py"),
            "import unittest\nclass Case(unittest.TestCase):\n @unittest.skip('pending')\n def test_pending(self): pass\n def test_active(self): pass\n"
        ).unwrap();
        let request = VerifyRequest {
            commands: vec![
                format!("{TEST_PY_BIN} -m unittest test_example.Case.test_pending"),
                format!("{TEST_PY_BIN} -m unittest test_example"),
            ],
            ..Default::default()
        };
        let resp = run_verify(root, &request, None).await.unwrap();
        assert!(
            resp.commands_succeeded && !resp.passed && resp.zero_tests_executed,
            "{}",
            resp.output
        );
        assert_eq!(resp.executed_test_count, Some(1));
        assert!(
            resp.uncovered_scope
                .iter()
                .any(|s| s.contains("commands[0]"))
        );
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
        let spec = build_sandbox_spec_with_network(
            root,
            root,
            &root.join("snap"),
            &root.join("target"),
            "apfs",
            false,
            Some(fake_home.to_str().unwrap()),
        )
        .unwrap();
        let profile = spec
            .seatbelt_profile
            .as_ref()
            .expect("macOS seatbelt profile");
        for needle in [
            "/.m2/repository\")",
            "/.gradle/caches\")",
            "/.git-credentials\"))",
            "/.m2/settings.xml\"))",
        ] {
            assert!(profile.contains(needle), "missing {needle}");
        }

        let scratch = spec.isolated_tmpdir.as_ref().unwrap().path().to_owned();
        assert!(scratch.starts_with(root.join("target")) && scratch.is_dir());
        fs::write(scratch.join("temporary"), "remove me").unwrap();
        drop(spec);
        assert!(!scratch.exists());
    }

    #[cfg(unix)]
    #[test]
    fn closing_a_lease_unlocks_it_even_if_another_process_inherited_the_descriptor() {
        let tmp = tempdir().unwrap();
        let entry = tmp.path().join("snapshots/demo");
        let acquire = || try_cache_lease(&entry, CacheArea::Snapshot, false).unwrap();
        let first = acquire().unwrap();
        // A fork before exec leaves another reference to this open file description.
        let inherited = first.stable.try_clone().unwrap();
        assert!(acquire().is_none());
        drop(first);
        let second = acquire().expect("a completed verification must release the snapshot");
        drop(inherited);
        assert!(acquire().is_none());
        drop(second);
        assert!(acquire().is_some());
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
        assert!(crate::test_git::run(&root, &["init", "-q"]).success());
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
        assert!(crate::test_git::run(&root, &["init", "-q"]).success());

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
        write_project_files(
            &root,
            &[
                (
                    "Cargo.toml",
                    "[package]\nname = \"explicit_scope_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
                ),
                (
                    "src/lib.rs",
                    "pub fn broken() -> i32 { 1 }\n#[cfg(test)] mod tests { #[test] fn always_fails() { assert_eq!(super::broken(), 2); } }\n",
                ),
            ],
        );

        // 1. Explicit `cargo check` with scope=full -> passes as ExplicitCommands, never claims full test coverage
        let check_resp = run_full(&root, vec!["cargo check".into()]).await.unwrap();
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
        let zero_resp = run_full(&root, vec!["cargo test no_such_case".into()])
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
        let full_fail = run_full(&root, Vec::new()).await.unwrap();
        assert!(!full_fail.passed && full_fail.exit_code == 101);
        assert_eq!(
            full_fail.verified_scope,
            olem_proto::VerifiedCoverage::Uncovered
        );
    }

    #[tokio::test]
    async fn full_uses_unchanged_callers_from_reused_snapshots_without_an_index() {
        let ws = tempdir().unwrap();
        let root = ws.path();
        let caller = "from calc import shared as compute\ndef f(x): return compute(x)\n";
        write_project_files(
            root,
            &[
                (
                    "calc.py",
                    "def shared(x): return x + 1\ndef local(x): return x - 1\n",
                ),
                ("other.py", "def shared(x): return x + 2\n"),
                ("test_calc.py", caller),
                ("a_wrong.py", "from other import shared\nshared(2)\n"),
                (
                    "b_notes.py",
                    "from calc import shared\n# shared(4)\ns = 'shared(1)'\n",
                ),
                (
                    "z_first.py",
                    "import calc\ncalc.shared(3)\ncalc.shared(4)\n",
                ),
                ("z_second.py", caller),
                ("z_third.py", "from calc import shared\nshared(1)\n"),
            ],
        );
        for i in 0..96 {
            fs::write(
                root.join(format!("m{i}.py")),
                format!("def independent{i}(): return {i}\n"),
            )
            .unwrap();
        }
        let mut req = VerifyRequest {
            mode: Some(olem_proto::OlemMode::Lite),
            commands: vec!["echo baseline".into()],
            changed_files: vec!["calc.py".into()],
            ..Default::default()
        };
        let lite = run_verify(root, &req, None).await.unwrap();
        assert!(lite.passed && lite.mutation_report.is_none());
        let slot =
            CacheArea::Snapshot.entry(&discover_repo(&olem_proto::normalize_canon_path(root)));
        let filters = slot.join(".caller-names.json");
        let manifest = slot.join(".snap-manifest.json");
        let original = fs::read(&manifest).unwrap();
        assert!(!filters.exists());
        req.mode = Some(olem_proto::OlemMode::Full);
        let first = run_verify(root, &req, None).await.unwrap();
        assert_eq!(first.input_snapshot_id, lite.input_snapshot_id);
        assert_eq!(fs::read(&manifest).unwrap(), original);
        assert!(filters.is_file());
        let report = first
            .mutation_report
            .as_ref()
            .expect("missing call graph must not hide callers");
        assert_eq!(
            (report.triggered_by.as_str(), report.total_mutants),
            ("high_impact", 1)
        );
        fs::write(
            root.join("calc.py"),
            "def shared(x): return x + 3\ndef local(x): return x - 1\n",
        )
        .unwrap();
        let io = Arc::new(olem_proto::DiskIoBucket::default());
        let reused = olem_proto::with_request_disk_io(io.clone(), run_verify(root, &req, None))
            .await
            .unwrap();
        let timings = reused.phase_timings.as_ref().unwrap();
        assert!(timings.reused_files >= 103, "{timings:?}");
        // None of the 96 unrelated files needs to be reopened to find the callers.
        assert!(io.snapshot().read_files < 20, "{:?}", io.snapshot());
        assert_eq!(reused.mutation_report.unwrap().total_mutants, 1);
        let mut batch = req.clone();
        batch.changed_files = (0..96).map(|i| format!("m{i}.py")).collect();
        batch.changed_files.push("calc.py".into());
        let ranked = run_verify(root, &batch, None).await.unwrap();
        assert_eq!(ranked.mutation_report.unwrap().results[0].path, "calc.py");
        fs::write(
            root.join("z_third.py"),
            "from calc import shared\n# shared(1)\n",
        )
        .unwrap();
        let two = run_verify(root, &req, None).await.unwrap();
        assert!(two.passed && two.mutation_report.is_none(), "{two:?}");
        fs::write(root.join("z_new.py"), caller).unwrap();
        fs::write(&filters, "truncated").unwrap();
        let three = run_verify(root, &req, None).await.unwrap();
        assert!(serde_json::from_slice::<serde_json::Value>(&fs::read(filters).unwrap()).is_ok());
        assert_eq!(three.mutation_report.unwrap().total_mutants, 1);
        fs::remove_file(root.join("z_second.py")).unwrap();
        let removed = run_verify(root, &req, None).await.unwrap();
        assert!(removed.passed && removed.mutation_report.is_none());
    }

    #[tokio::test]
    async fn full_counts_typescript_export_aliases_against_the_local_function() {
        let ws = tempdir().unwrap();
        let root = ws.path();
        write_project_files(
            root,
            &[
                (
                    "calc.ts",
                    "export /* public */ default function shared(x: number) { return x + 1; }\nfunction local(x: number) { return x - 1; }\nexport { shared as price };\n",
                ),
                ("one.tsx", "import run from './calc'; run(1);"),
                ("two.ts", "import { price } from './calc'; price(2);"),
                (
                    "three.js",
                    "import { price as cost } from './calc'; cost(3);",
                ),
            ],
        );
        let req = VerifyRequest {
            mode: Some(olem_proto::OlemMode::Full),
            changed_files: vec!["calc.ts".into()],
            commands: vec!["echo baseline".into()],
            ..Default::default()
        };
        let result = run_verify(root, &req, None).await.unwrap();
        let report = result.mutation_report.unwrap();
        assert_eq!(report.total_mutants, 1);
        assert_eq!(report.results[0].line, 1);
        fs::write(
            root.join("one.tsx"),
            "import run from './calc'; const reference = run;",
        )
        .unwrap();
        let dropped = run_verify(root, &req, None).await.unwrap();
        assert!(dropped.mutation_report.is_none());
        let split = "export\ndefault function shared(x: number) { return x + 1; }\n";
        let user = "import run from './calc'; run(2);";
        write_project_files(
            root,
            &[
                ("calc.ts", split),
                ("one.tsx", user),
                ("two.ts", user),
                ("three.js", user),
            ],
        );
        let report = run_verify(root, &req, None)
            .await
            .unwrap()
            .mutation_report
            .unwrap();
        assert_eq!(report.results[0].line, 2);
        assert!(
            report.results[0]
                .diff
                .contains("+default function shared(x: number) { return x - 1; }")
        );
        assert_eq!(fs::read_to_string(root.join("calc.ts")).unwrap(), split);
        write_project_files(
            root,
            &[
                (
                    "calc.ts",
                    "function shared(x: number) { return x + 1; }\nfunction price(x: number) { return x - 1; }\nexport { shared as price, price as shared };\n",
                ),
                ("one.tsx", "import { price } from './calc'; price(2);"),
                ("two.ts", "import { price } from './calc'; price(2);"),
                (
                    "three.js",
                    "import { price as cost } from './calc'; cost(3);",
                ),
            ],
        );
        let shadowed = run_verify(root, &req, None)
            .await
            .unwrap()
            .mutation_report
            .unwrap();
        assert_eq!(shadowed.total_mutants, 1);
        assert_eq!(shadowed.results[0].line, 1);
    }

    #[tokio::test]
    async fn full_prioritizes_real_callers_among_many_imports_and_comments() {
        let ws = tempdir().unwrap();
        let root = ws.path();
        let alias = "from calc import shared as compute\ndef apply(x): return compute(x)\n";
        write_project_files(
            root,
            &[
                ("calc.py", "def shared(x): return x + 1\n"),
                ("z_first.py", alias),
                ("z_second.py", alias),
                ("z_third.py", alias),
            ],
        );
        for i in 0..96 {
            fs::write(
                root.join(format!("a{i}.py")),
                format!("from calc import shared\ndef other{i}(): return shared\n"),
            )
            .unwrap();
            fs::write(
                root.join(format!("b{i}.py")),
                format!("# calc.shared({i})\n"),
            )
            .unwrap();
        }
        let req = VerifyRequest {
            mode: Some(olem_proto::OlemMode::Full),
            changed_files: vec!["calc.py".into()],
            commands: vec!["echo baseline".into()],
            ..Default::default()
        };
        let hit = run_verify(root, &req, None).await.unwrap();
        assert_eq!(hit.mutation_report.unwrap().total_mutants, 1);
        fs::remove_file(root.join("z_third.py")).unwrap();
        let miss = run_verify(root, &req, None).await.unwrap();
        assert!(miss.passed && miss.mutation_report.is_none());
    }

    #[tokio::test]
    async fn full_python_replays_each_mutation_with_fresh_bytecode() {
        let ws = tempdir().unwrap();
        let root = ws.path();
        let original = "def shared(x):\n    value = x + 1\n    unused = x + 2\n    return value\n";
        let caller = "from calc import shared\nshared(2)\n";
        write_project_files(
            root,
            &[
                ("calc.py", original),
                ("one.py", caller),
                ("two.py", caller),
                ("three.py", caller),
                (
                    "test_calc.py",
                    "import unittest\nfrom calc import shared\nclass Test(unittest.TestCase):\n    def test_increase(self): self.assertEqual(shared(2), 3)\n",
                ),
            ],
        );
        let request = VerifyRequest {
            mode: Some(olem_proto::OlemMode::Full),
            changed_files: vec!["calc.py".into()],
            commands: vec![format!("{TEST_PY_BIN} -m unittest")],
            ..Default::default()
        };
        let response = run_verify(root, &request, None).await.unwrap();
        assert!(response.passed, "{response:?}");
        let report = response.mutation_report.unwrap();
        assert_eq!(
            (report.total_mutants, report.killed, report.survived),
            (2, 1, 1),
            "{report:?}"
        );
        assert_eq!(report.results[0].outcome, olem_proto::MutantOutcome::Killed);
        assert_eq!(
            report.results[1].outcome,
            olem_proto::MutantOutcome::Survived
        );
        assert_eq!(fs::read_to_string(root.join("calc.py")).unwrap(), original);
    }

    #[tokio::test]
    async fn full_uses_stored_callers_after_restart_without_loading_the_graph() {
        let ws = tempdir().unwrap();
        let root = &fs::canonicalize(ws.path()).unwrap();
        let caller = "from calc import shared\nshared(2)\n";
        write_project_files(
            root,
            &[
                (
                    "calc.py",
                    "def shared(x): return x + 1\ndef local(x): return x - 1\n",
                ),
                ("one.py", caller),
                ("two.py", caller),
                ("three.py", caller),
                ("test_calc.py", caller),
                ("unrelated.py", "pass\n"),
            ],
        );
        let repo = discover_repo(root);
        let db = tempdir().unwrap();
        let path = db.path().join("cold.sqlite");
        let writer = StoreHandle::open(&path).unwrap();
        let graph = olem_graph::index_python_worktree(root, &repo.worktree_id).unwrap();
        writer.save_semantic_index(graph).await.unwrap();
        writer.shutdown().await;
        let reader = StoreHandle::open(&path).unwrap();
        let req = VerifyRequest {
            mode: Some(olem_proto::OlemMode::Full),
            changed_files: vec!["calc.py".into()],
            commands: vec!["echo baseline".into()],
            ..Default::default()
        };
        let filters = CacheArea::Snapshot.entry(&repo).join(".caller-names.json");
        let result = run_verify(root, &req, Some(&reader)).await.unwrap();
        assert_eq!(result.mutation_report.unwrap().total_mutants, 1);
        assert!(
            !filters.exists(),
            "stored callers should avoid a source search"
        );
        assert!(reader.cached_call_graphs(&repo.worktree_id).is_empty());
        let perf = reader.performance_snapshot();
        assert_eq!(
            perf.csr_cache_hits + perf.csr_cache_misses + perf.csr_decode_us,
            0
        );
        fs::remove_file(root.join("three.py")).unwrap();
        let removed = run_verify(root, &req, Some(&reader)).await.unwrap();
        assert!(
            removed.passed && removed.mutation_report.is_none(),
            "{removed:?}"
        );
        reader.shutdown().await;
    }

    #[tokio::test]
    async fn full_refreshes_changed_symbols_and_callers_in_memory_and_after_restart() {
        let ws = tempdir().unwrap();
        let root = &fs::canonicalize(ws.path()).unwrap();
        let old = "from calc import old\nold(2)\n";
        let new = "from calc import new\nnew(2)\n";
        write_project_files(
            root,
            &[
                ("calc.py", "def old(x): return x + 1\n"),
                ("one.py", old),
                ("two.py", old),
                ("three.py", old),
            ],
        );
        let repo = discover_repo(root);
        let db = tempdir().unwrap();
        let path = db.path().join("changes.sqlite");
        let writer = StoreHandle::open(&path).unwrap();
        let graph = olem_graph::index_python_worktree(root, &repo.worktree_id).unwrap();
        writer.save_semantic_index(graph).await.unwrap();
        write_project_files(
            root,
            &[
                (
                    "calc.py",
                    "def old(x): return x + 1\ndef new(x): return x * 2\n",
                ),
                ("four.py", new),
                ("five.py", new),
                ("six.py", new),
            ],
        );
        let req = VerifyRequest {
            mode: Some(olem_proto::OlemMode::Full),
            changed_files: vec!["calc.py".into()],
            commands: vec!["echo baseline".into()],
            ..Default::default()
        };
        let reader = StoreHandle::open(&path).unwrap();
        for store in [&writer, &reader] {
            let response = run_verify(root, &req, Some(store)).await.unwrap();
            let report = response.mutation_report.unwrap();
            assert_eq!(report.total_mutants, 2, "{report:?}");
        }
        fs::write(root.join("one.py"), "from calc import old\n# old(2)\n").unwrap();
        for store in [&writer, &reader] {
            let response = run_verify(root, &req, Some(store)).await.unwrap();
            let report = response.mutation_report.unwrap();
            assert_eq!(report.total_mutants, 1, "{report:?}");
            assert_eq!(report.results[0].line, 2);
        }
        reader.shutdown().await;
        writer.shutdown().await;
    }

    #[tokio::test]
    async fn full_without_graph_limits_large_sources_to_changed_production_functions() {
        let ws = tempdir().unwrap();
        let root = ws.path();
        let caller = "from calc import shared\nshared(2)\n";
        let base = format!(
            "def shared(x): return x + 1\ndef local(x): return x - 1\n# {}\n",
            "notes ".repeat(500)
        );
        write_project_files(
            root,
            &[
                ("calc.py", &base),
                ("a.py", caller),
                ("b.py", caller),
                ("c.py", caller),
            ],
        );
        for args in [
            &["init", "-q"][..],
            &["add", "."],
            &[
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.com",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-qm",
                "base",
            ],
        ] {
            assert!(crate::test_git::run(root, args).success());
        }
        let req = VerifyRequest {
            mode: Some(olem_proto::OlemMode::Full),
            commands: vec!["echo baseline".into()],
            ..Default::default()
        };
        let path = root.join("calc.py");
        fs::write(&path, format!("{base}# shared(x) + 1\n")).unwrap();
        let comments = run_verify(root, &req, None).await.unwrap();
        assert!(comments.passed && comments.mutation_report.is_none());
        fs::write(&path, base.replace("x - 1", "x - 3")).unwrap();
        let local = run_verify(root, &req, None).await.unwrap();
        assert!(local.passed && local.mutation_report.is_none(), "{local:?}");
        fs::write(&path, base.replace("x + 1", "x + 3")).unwrap();
        let hot = run_verify(root, &req, None).await.unwrap();
        let report = hot.mutation_report.unwrap();
        assert_eq!(
            (report.triggered_by.as_str(), report.total_mutants),
            ("high_impact", 1)
        );
        assert_eq!(report.results[0].line, 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn automatic_mutation_skips_a_source_redirected_by_the_baseline() {
        let ws = tempdir().unwrap();
        let root = ws.path();
        let original = "def calc(a): return a + 1\n";
        write_project_files(
            root,
            &[
                ("core/calc.py", original),
                ("other.py", "def other(a): return a - 2\n"),
            ],
        );
        let request = VerifyRequest {
            mode: Some(olem_proto::OlemMode::Full),
            mutation_core_dirs: vec!["core".into()],
            changed_files: vec!["core/calc.py".into()],
            commands: vec!["rm core/calc.py && ln -s ../other.py core/calc.py".into()],
            ..Default::default()
        };
        let result = run_verify(root, &request, None).await.unwrap();
        assert!(result.passed, "{result:?}");
        let report = result.mutation_report.unwrap();
        assert_eq!(report.total_mutants, 0);
        assert_eq!(
            report.skipped_reason.as_deref(),
            Some("selected source path changed during verification: core/calc.py")
        );
        assert_eq!(
            fs::read_to_string(root.join("core/calc.py")).unwrap(),
            original
        );
    }

    #[test]
    fn mutation_replays_only_effective_python_commands_for_the_selected_project() {
        let mut steps = Vec::new();
        for (dir, tc) in [
            ("a", "cargo"),
            ("a", "unittest"),
            ("a", "pytest"),
            ("b", "pytest"),
        ] {
            let mut step = VerifySubPlan::simple(tc, vec![tc.into()], "test");
            step.work_subdir = Some(PathBuf::from(dir));
            steps.push(step);
        }
        let plan = VerifyPlan::from_subplans(steps, vec![]).unwrap();
        let targets = [
            "cargo test",
            "suite",
            "empty filter",
            "full pytest",
            "other project",
        ]
        .map(String::from);
        let (toolchain, selected, dir) = select_mutation_subplan(
            &plan,
            &targets,
            &[0..1, 1..2, 3..4, 4..5],
            &["a/module.py".into()],
        );
        assert_eq!(toolchain, "unittest");
        assert_eq!(dir, Some(Path::new("a")));
        assert_eq!(&*selected, ["suite", "full pytest"]);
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
        // Re-imports the same GoodTest class, which must only run once.
        fs::write(
            root.join("pkg/reimport_test.py"),
            "from test_good import GoodTest\n",
        )
        .unwrap();
        // Non-package directory (no __init__.py) importing sibling helper
        write_project_files(
            &root,
            &[
                ("sub_no_init/helper.py", "def triple(x): return x * 3\n"),
                (
                    "sub_no_init/helper_test.py",
                    "import unittest\nfrom helper import triple\nclass SubTest(unittest.TestCase):\n    def test_triple(self): self.assertEqual(triple(3), 9)\n",
                ),
            ],
        );

        let full_fail = run_full(&root, Vec::new()).await.unwrap();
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
        let full_pass = run_full(&root, Vec::new()).await.unwrap();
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
        let zero_py = run_full(empty_py.path(), Vec::new()).await.unwrap();
        assert!(!zero_py.passed && zero_py.zero_tests_executed);
        assert_eq!(zero_py.executed_test_count, Some(0));
    }

    #[tokio::test]
    async fn rust_full_verify_executes_include_str_readme_doctests_and_respects_doctest_false() {
        let ws = tempdir().unwrap();
        let root = fs::canonicalize(ws.path()).unwrap();
        write_project_files(
            &root,
            &[
                (
                    "Cargo.toml",
                    "[package]\nname = \"readme_doc_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
                ),
                (
                    "README.md",
                    "# Demo\n\n```rust\nassert_eq!(readme_doc_demo::add_one(1), 99);\n```\n",
                ),
                (
                    "src/lib.rs",
                    "#![doc = include_str!(\"../README.md\")]\npub fn add_one(x: i32) -> i32 { x + 1 }\n#[cfg(test)] mod tests { #[test] fn unit_ok() { assert_eq!(super::add_one(1), 2); } }\n",
                ),
            ],
        );

        let fail_doc = run_full(&root, Vec::new()).await.unwrap();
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
        let disabled_doc = run_full(&root, Vec::new()).await.unwrap();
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

    #[test]
    fn unreadable_index_cannot_hide_a_force_tracked_snapshot_input() {
        let ws = tempdir().unwrap();
        let root = fs::canonicalize(ws.path()).unwrap();
        fs::write(root.join(".gitignore"), "*.log\n").unwrap();
        fs::write(root.join("fixture.log"), "v1").unwrap();
        for args in [&["init", "-q"][..], &["add", "-f", "fixture.log"]] {
            assert!(crate::test_git::run(&root, args).success());
        }
        let index = root.join(".git/index");
        let saved = fs::read(&index).unwrap();
        let before = compute_input_snapshot_id(&root, &[]).unwrap();
        fs::write(&index, b"DIRC").unwrap();
        fs::write(root.join("fixture.log"), "v2").unwrap();
        let error = compute_input_snapshot_id(&root, &[]).unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("stage=git_index") && message.contains("index"),
            "{message}"
        );
        fs::write(index, saved).unwrap();
        assert_ne!(before, compute_input_snapshot_id(&root, &[]).unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn git_tracked_links_are_not_copied_a_second_time_as_regular_files() {
        let ws = tempdir().unwrap();
        let root = fs::canonicalize(ws.path()).unwrap();
        fs::write(root.join("actual"), "value").unwrap();
        std::os::unix::fs::symlink("actual", root.join("alias")).unwrap();
        for args in [["init", "-q"], ["add", "."]] {
            assert!(crate::test_git::run(&root, &args).success());
        }
        let repo = discover_repo(&root);
        let id = compute_input_snapshot_id(&root, &[]).unwrap();
        for persistent in [true, true, false] {
            let snap = create_frozen_snapshot_for_repo(
                &root,
                &repo,
                &[],
                persistent,
                &NodeDependencies::Absent,
                &[],
                false,
            )
            .unwrap();
            assert_eq!(
                fs::read_link(snap.temp_dir.path().join("alias")).unwrap(),
                Path::new("actual")
            );
            assert!(!snap.file_hashes.contains_key("alias"));
            assert_eq!(snap.input_snapshot_id, id);
        }
    }

    #[cfg(unix)]
    #[test]
    fn snapshot_keeps_a_literal_backslash_distinct_from_a_directory() {
        let ws = tempdir().unwrap();
        let root = fs::canonicalize(ws.path()).unwrap();
        let literal = r"src\file.txt";
        write_project_files(
            &root,
            &[
                ("src/file.txt", "nested"),
                (literal, "literal"),
                ("src/other.txt", "other"),
            ],
        );
        let expected = [literal.to_owned(), r"src\other.txt".to_owned()];
        let paths = snapshot_paths(&root, expected.iter(), "changed_files").unwrap();
        assert_eq!(paths, [literal, "src/other.txt"]);
        let repo = discover_repo(&root);
        let freeze = || {
            create_frozen_snapshot_for_repo(
                &root,
                &repo,
                &paths,
                true,
                &NodeDependencies::Absent,
                &[],
                false,
            )
            .unwrap()
        };
        let first = freeze();
        assert_eq!(first.file_hashes.len(), 3);
        assert!(first.file_hashes.contains_key(literal));
        assert_eq!(
            first.input_snapshot_id,
            compute_input_snapshot_id(&root, &expected).unwrap()
        );
        let before = first.input_snapshot_id.clone();
        drop(first);

        fs::write(root.join(literal), "updated").unwrap();
        let second = freeze();
        assert_ne!(before, second.input_snapshot_id);
        assert_eq!(
            second.input_snapshot_id,
            compute_input_snapshot_id(&root, &expected).unwrap()
        );
        assert_eq!(
            fs::read_to_string(second.temp_dir.path().join(literal)).unwrap(),
            "updated"
        );
        assert_eq!(
            fs::read_to_string(second.temp_dir.path().join("src/file.txt")).unwrap(),
            "nested"
        );
    }

    #[cfg(unix)]
    #[test]
    fn supplemental_snapshot_file_never_follows_a_replaced_parent() {
        let ws = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let root = ws.path();
        let repo = discover_repo(root);
        fs::write(root.join(".gitignore"), "/ignored/\n").unwrap();
        fs::create_dir_all(root.join("ignored/fixtures")).unwrap();
        fs::write(root.join("ignored/fixtures/data"), "fixture").unwrap();
        fs::create_dir(outside.path().join("fixtures")).unwrap();
        fs::write(outside.path().join("fixtures/data"), "unrelated").unwrap();
        let freeze = || {
            create_frozen_snapshot_for_repo(
                root,
                &repo,
                &["ignored/fixtures/data".into()],
                true,
                &NodeDependencies::Absent,
                &[],
                false,
            )
            .unwrap()
        };
        let first = freeze();
        let ignored = first.temp_dir.path().join("ignored");
        drop(first);
        fs::remove_dir_all(&ignored).unwrap();
        std::os::unix::fs::symlink(outside.path(), &ignored).unwrap();
        let second = freeze();
        assert_eq!(
            fs::read_to_string(outside.path().join("fixtures/data")).unwrap(),
            "unrelated"
        );
        assert_eq!(
            fs::read_to_string(second.temp_dir.path().join("ignored/fixtures/data")).unwrap(),
            "fixture"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn missing_external_package_reports_the_skipped_workspace_link() {
        let project = tempdir().unwrap();
        let other = tempdir().unwrap();
        let modules = project.path().join("node_modules");
        fs::create_dir(&modules).unwrap();
        std::os::unix::fs::symlink(other.path(), modules.join("qrcode")).unwrap();
        fs::write(other.path().join("index.js"), "module.exports = true").unwrap();
        let req = VerifyRequest {
            commands: vec![r#"test -e node_modules/qrcode || { echo "Error: Cannot find module 'qrcode'" >&2; exit 1; }"#.to_owned()],
            ..Default::default()
        };
        let report = run_verify(project.path(), &req, None).await.unwrap();
        assert!(!report.passed);
        assert!(
            report.output.contains("stage=dependency_link")
                && report.output.contains("node_modules/qrcode"),
            "{}",
            report.output
        );
        assert!(!report.output.contains(other.path().to_str().unwrap()));
    }

    #[test]
    fn dependencies_below_four_levels_are_in_the_isolated_snapshot() {
        let ws = tempdir().unwrap();
        let root = fs::canonicalize(ws.path()).unwrap();
        let project = "apps/team/console/platform/web";
        let package = "node_modules/qrcode/index.js";
        let dir = root.join(project);
        write_project_files(
            &dir,
            &[
                ("package.json", r#"{"scripts":{"test":"node --test"}}"#),
                ("qr.test.js", "require('qrcode');"),
                (package, "module.exports = 'local';"),
            ],
        );
        let mut files = Vec::new();
        let scanned = inspect_node_dependencies(&root, Some(&mut files)).unwrap();
        let copy = create_frozen_snapshot_for_repo(
            &root,
            &discover_repo(&root),
            &[],
            true,
            &scanned,
            &files,
            false,
        )
        .unwrap();
        let snap = copy.temp_dir.path();
        assert_eq!(copy.timings.dep_scanned_files, 1);
        assert!(copy.shared_dependencies.is_none());
        let target = snap.join(project).join(package);
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "module.exports = 'local';"
        );
        fs::write(target, "modified by a test").unwrap();
        assert_eq!(
            fs::read_to_string(dir.join(package)).unwrap(),
            "module.exports = 'local';"
        );
        let req = VerifyRequest {
            scope: VerifyScope::Full,
            ..Default::default()
        };
        let plan = resolve_verify_plan(&root, snap, &req).expect("nested test script");
        assert_eq!(plan.work_subdir.as_deref(), Some(Path::new(project)));
        assert_eq!(plan.commands().collect::<Vec<_>>(), ["npm test"]);
    }

    #[cfg(unix)]
    #[test]
    fn absolute_workspace_package_links_are_rebased_without_importing_external_files() {
        let ws = tempdir().unwrap();
        let root = fs::canonicalize(ws.path()).unwrap();
        let outside = tempdir().unwrap();
        let module = root.join("packages/qrcode");
        let nm = root.join("node_modules");
        fs::create_dir_all(&module).unwrap();
        fs::create_dir(&nm).unwrap();
        fs::write(module.join("index.js"), "local").unwrap();
        fs::write(outside.path().join("index.js"), "external").unwrap();
        std::os::unix::fs::symlink(&module, nm.join("qrcode")).unwrap();
        std::os::unix::fs::symlink(outside.path(), nm.join("external")).unwrap();
        std::os::unix::fs::symlink("../packages/qrcode", nm.join("relative")).unwrap();
        for _ in 0..2 {
            let mut files = Vec::new();
            let scanned = inspect_node_dependencies(&root, Some(&mut files)).unwrap();
            let copy = create_frozen_snapshot_for_repo(
                &root,
                &discover_repo(&root),
                &[],
                true,
                &scanned,
                &files,
                false,
            )
            .unwrap();
            let snap = copy.temp_dir.path();
            for name in ["qrcode", "relative"] {
                let path = snap.join("node_modules").join(name);
                assert_eq!(
                    fs::canonicalize(path).unwrap(),
                    fs::canonicalize(snap.join("packages/qrcode")).unwrap()
                );
            }
            assert!(fs::symlink_metadata(snap.join("node_modules/external")).is_err());
            fs::write(
                snap.join("node_modules/qrcode/index.js"),
                "modified by a test",
            )
            .unwrap();
            assert_eq!(
                fs::read_to_string(module.join("index.js")).unwrap(),
                "local"
            );
        }
    }

    #[test]
    fn invalid_pnpm_cache_does_not_block_unrelated_snapshot_commands() {
        let ws = tempdir().unwrap();
        let root = olem_proto::normalize_canon_path(ws.path());
        let path = "node_modules/.pnpm-workspace-state-v1.json";
        let partial = r#"{"projects": {"#;
        write_project_files(&root, &[(path, partial)]);
        let mut files = Vec::new();
        let scanned = inspect_node_dependencies(&root, Some(&mut files)).unwrap();
        let copy = create_frozen_snapshot_for_repo(
            &root,
            &discover_repo(&root),
            &[],
            false,
            &scanned,
            &files,
            false,
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(copy.temp_dir.path().join(path)).unwrap(),
            partial
        );
    }

    #[test]
    fn pnpm_state_tracks_each_snapshot_without_changing_shared_inputs() {
        let ws = tempdir().unwrap();
        let root = olem_proto::normalize_canon_path(ws.path());
        let repo = discover_repo(&root);
        let main = "node_modules/.pnpm-workspace-state-v1.json";
        let root_state = |path: &Path| serde_json::json!({"projects": {(path.to_str().unwrap()): {"name": "main"}}});
        write_project_files(&root, &[(main, &root_state(&root).to_string())]);
        let state = Path::new("web/node_modules/.pnpm-workspace-state-v1.json");
        let outside = root.with_extension("sibling").join("shared.patch");
        let expected = |base: &Path| {
            let web = base.join("web");
            serde_json::json!({
                "projects": {
                    (web.to_str().unwrap()): {"name": "root"},
                    (web.join("packages").join("a").to_str().unwrap()): {"name": "a"},
                },
                "settings": {"patchedDependencies": {
                    "a": web.join("patches").join("a.patch"),
                    "b": "patches/relative.patch",
                    "c": outside,
                }},
                "pnpmfiles": [web.join(".pnpmfile.cjs")],
                "lastValidatedTimestamp": 123,
                "other": root,
            })
        };
        let bytes = serde_json::to_vec_pretty(&expected(&root)).unwrap();
        fs::create_dir_all(root.join(state.parent().unwrap())).unwrap();
        fs::write(root.join(state), &bytes).unwrap();
        let mut files = Vec::new();
        let scanned = inspect_node_dependencies(&root, Some(&mut files)).unwrap();
        for persistent in [true, true, false] {
            let copy = create_frozen_snapshot_for_repo(
                &root,
                &repo,
                &[],
                persistent,
                &scanned,
                &files,
                false,
            )
            .unwrap();
            let snap = olem_proto::normalize_canon_path(copy.temp_dir.path());
            let actual: Value =
                serde_json::from_slice(&fs::read(snap.join(state)).unwrap()).unwrap();
            assert_eq!(actual, expected(&snap));
            let main_state: Value =
                serde_json::from_slice(&fs::read(snap.join(main)).unwrap()).unwrap();
            assert_eq!(main_state, root_state(&snap));
            assert_eq!(fs::read(root.join(state)).unwrap(), bytes);
        }
        let baseline = CacheArea::NodeDeps.acquire(&repo).unwrap().unwrap();
        assert_eq!(fs::read(baseline.work_dir.join(state)).unwrap(), bytes);
    }

    #[test]
    fn concurrent_dependency_sync_uses_an_isolated_copy_while_the_baseline_is_busy() {
        let ws = tempdir().unwrap();
        let root = fs::canonicalize(ws.path()).unwrap();
        let repo = discover_repo(&root);
        let occupied = CacheArea::NodeDeps.acquire(&repo).unwrap().unwrap();
        for dir in ["node_modules", "web/node_modules"] {
            fs::create_dir_all(root.join(dir)).unwrap();
            fs::write(root.join(dir).join("package.js"), dir).unwrap();
        }
        let mut files = Vec::new();
        let scanned = inspect_node_dependencies(&root, Some(&mut files)).unwrap();
        let copy =
            create_frozen_snapshot_for_repo(&root, &repo, &[], false, &scanned, &files, false)
                .unwrap();
        assert_eq!(copy.timings.dep_scanned_files, 2);
        assert!(copy.shared_dependencies.is_none());
        for dir in ["node_modules", "web/node_modules"] {
            let path = Path::new(dir).join("package.js");
            assert_eq!(
                fs::read_to_string(copy.temp_dir.path().join(&path)).unwrap(),
                dir
            );
            fs::write(copy.temp_dir.path().join(&path), "modified by a test").unwrap();
            assert_eq!(fs::read_to_string(root.join(path)).unwrap(), dir);
        }
        assert!(fs::read_dir(&occupied.work_dir).unwrap().next().is_none());
    }

    #[test]
    fn interrupted_dependency_copy_cannot_publish_half_updated_packages() {
        let ws = tempdir().unwrap();
        let root = fs::canonicalize(ws.path()).unwrap();
        let repo = discover_repo(&root);
        let deps = root.join("node_modules");
        fs::create_dir(&deps).unwrap();
        fs::write(deps.join("stable.js"), "stable").unwrap();
        let freeze = |interrupt: bool| {
            let mut files = Vec::new();
            let scanned = inspect_node_dependencies(&root, Some(&mut files)).unwrap();
            if interrupt {
                fs::remove_file(deps.join("z.js")).unwrap();
            }
            create_frozen_snapshot_for_repo(&root, &repo, &[], true, &scanned, &files, false)
        };
        drop(freeze(false).unwrap());
        fs::write(deps.join("a.js"), "partial").unwrap();
        fs::write(deps.join("z.js"), "removed during copy").unwrap();
        assert!(freeze(true).is_err());
        fs::remove_file(deps.join("a.js")).unwrap();
        let retry = freeze(false).unwrap();
        let snap = retry.temp_dir.path().join("node_modules");
        assert_eq!(
            fs::read_to_string(snap.join("stable.js")).unwrap(),
            "stable"
        );
        assert!(
            !snap.join("a.js").exists(),
            "partial package leaked into snapshot"
        );
        let CacheSlot {
            meta_dir: slot,
            work_dir: baseline,
            _lease,
        } = CacheArea::NodeDeps.acquire(&repo).unwrap().unwrap();
        assert!(!baseline.join("node_modules/a.js").exists());
        fs::remove_dir_all(slot).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn stale_snapshot_paths_cannot_change_files_outside_the_snapshot() {
        use std::os::unix::fs::PermissionsExt;
        let ws = tempdir().unwrap();
        let root = fs::canonicalize(ws.path()).unwrap();
        let repo = discover_repo(&root);
        let outside = tempdir().unwrap();
        let other = outside.path().join("node_modules");
        fs::create_dir(&other).unwrap();
        fs::set_permissions(outside.path(), fs::Permissions::from_mode(0o750)).unwrap();
        let CacheSlot {
            meta_dir: slot,
            _lease: lease,
            ..
        } = CacheArea::Snapshot.acquire(&repo).unwrap().unwrap();
        let manifest = PersistentSnapshotManifest {
            version: SNAPSHOT_MANIFEST_VERSION,
            restricted_dirs: vec![outside.path().to_str().unwrap().into()],
            nm_roots: vec![other.to_str().unwrap().into()],
            ..Default::default()
        };
        write_json_atomic(&slot.join(".snap-manifest.json"), &manifest).unwrap();
        drop(lease);
        drop(
            create_frozen_snapshot_for_repo(
                &root,
                &repo,
                &[],
                true,
                &NodeDependencies::Absent,
                &[],
                false,
            )
            .unwrap(),
        );
        assert!(
            other.is_dir(),
            "stale dependency path removed the original directory"
        );
        assert_eq!(
            fs::metadata(outside.path()).unwrap().permissions().mode() & 0o777,
            0o750
        );
        fs::remove_dir_all(slot).unwrap();
    }

    #[tokio::test]
    async fn dependency_baseline_isolates_test_tampering_version_switches_and_subproject_removal() {
        let ws = tempdir().unwrap();
        let root = fs::canonicalize(ws.path()).unwrap();
        assert!(crate::test_git::run(&root, &["init", "-q"]).success());
        let dep_dir = root.join("web/node_modules/example");
        fs::create_dir_all(&dep_dir).unwrap();
        let dep_file = dep_dir.join("index.js");
        fs::write(&dep_file, "v1\n").unwrap();

        // Test verifies `web/node_modules/example/index.js` content AND then tampers with its own snapshot copy
        write_project_files(
            &root,
            &[
                (
                    "test_dep_isolation.py",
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
                ),
                ("expected_dep.txt", "v1\n"),
            ],
        );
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
        let r_zero = run_full(
            &root,
            vec![
                format!("{TEST_PY_BIN} -c \"print('Checking app v0.1.0'); 'cargo check'\""),
                format!("{TEST_PY_BIN} -c \"print('No test files found, exiting with code 0'); 'npx vitest run --passWithNoTests'\""),
            ],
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
        let r_pytest_zero = run_full(
            &root,
            vec![
                format!("{TEST_PY_BIN} -c \"print('Checking app v0.1.0'); 'cargo check'\""),
                format!("{TEST_PY_BIN} -c \"import sys; print('collected 0 items'); 'pytest -k no_such_case'; sys.exit(5)\""),
            ],
        )
        .await
        .unwrap();
        assert!(!r_pytest_zero.passed && r_pytest_zero.zero_tests_executed);
        assert_eq!(r_pytest_zero.executed_test_count, Some(0));

        // 3. Multi-toolchain explicit test sequence sums counts across spans
        let r_multi = run_full(
            &root,
            vec![
                format!("{TEST_PY_BIN} -c \"print('test result: ok. 4 passed; 0 failed; 0 ignored'); 'cargo test --lib'\""),
                format!("{TEST_PY_BIN} -c \"print('Ran 3 tests in 0.001s'); print(''); print('OK'); 'unittest'\""),
            ],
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
    async fn cargo_redirects_custom_build_dir_into_the_verification_target() {
        let ws = tempdir().unwrap();
        let external = tempdir().unwrap();
        let config = format!("[build]\nbuild-dir = '{}'\n", external.path().display());
        write_project_files(
            ws.path(),
            &[
                (
                    "Cargo.toml",
                    "[package]\nname='build_dir_probe'\nversion='0.1.0'\nedition='2024'\n",
                ),
                (".cargo/config.toml", &config),
                ("build.rs", "fn main() {}\n"),
                (
                    "src/lib.rs",
                    r#"
                    #[test]
                    fn intermediate_artifacts_are_isolated() {
                        assert!(std::path::Path::new(env!("OUT_DIR")).starts_with(env!("CARGO_TARGET_DIR")));
                    }
                "#,
                ),
            ],
        );
        let run = run_full(ws.path(), vec!["cargo test --offline --lib".into()])
            .await
            .unwrap();
        assert!(run.passed, "{}", run.output);
        assert_eq!(run.executed_test_count, Some(1));
        assert!(fs::read_dir(external.path()).unwrap().next().is_none());
    }

    #[tokio::test]
    async fn multi_crate_cargo_affected_and_escalation_never_overclaim_full_suite() {
        let ws = tempdir().unwrap();
        let root = fs::canonicalize(ws.path()).unwrap();
        assert!(crate::test_git::run(&root, &["init", "-q"]).success());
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
        write_project_files(
            &root,
            &[
                ("crates/pkg_a/src/sub.rs", "pub fn helper() -> i32 { 7 }\n"),
                (
                    "crates/pkg_b/Cargo.toml",
                    "[package]\nname = \"pkg_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
                ),
            ],
        );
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
        assert_eq!(
            go_full.commands().collect::<Vec<_>>(),
            vec!["go test ./..."]
        );
        assert!(go_full.uncovered_scope().is_empty());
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
            plan.subplans[0].commands[0].contains("--targets-file"),
            "expected --targets-file for >64 files: {}",
            plan.subplans[0].commands[0]
        );
        let resp = run_full(&root, Vec::new()).await.unwrap();
        assert!(
            resp.passed,
            "70-file targets-file run failed: {}",
            resp.output
        );
        assert_eq!(resp.executed_test_count, Some(70));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn landlock_keeps_temporary_projects_read_only_while_builds_can_write() {
        let base = tempdir().unwrap();
        let [repo, git, snap, target] =
            ["repo", "git", "snap", "target"].map(|p| base.path().join(p));
        for dir in [&repo, &git, &snap, &target] {
            fs::create_dir(dir).unwrap();
        }
        let spec = build_sandbox_spec(&repo, &git, &snap, &target, "test").unwrap();
        if !spec.write_fenced {
            if std::env::var("OLEM_REQUIRE_SYSTEM_SANDBOX")
                .ok()
                .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            {
                panic!(
                    "OLEM_REQUIRE_SYSTEM_SANDBOX is set, but Landlock write fence is unavailable on this host"
                );
            }
            eprintln!("skipping Landlock regression: write fence is unavailable on this host");
            return;
        }
        let run = async |cmd: &str| {
            execute_command_unqueued(&spec, cmd, &snap, &target, Duration::from_secs(5))
                .await
                .unwrap()
        };
        let result = run(r#"echo built > result && echo artifact > "$CARGO_TARGET_DIR/out" && tmp=$(mktemp) && rm "$tmp""#).await;
        assert!(result.passed, "{}", String::from_utf8_lossy(&result.stderr));
        assert!(snap.join("result").is_file() && target.join("out").is_file());
        for path in ["../repo/forbidden", "../git/forbidden"] {
            let cmd = format!("echo change > {path}");
            let result = run(&cmd).await;
            assert!(
                !result.passed && !snap.join(path).exists(),
                "unexpected write to {path}"
            );
        }
    }

    #[tokio::test]
    async fn sandbox_denies_writes_to_olem_cache_root_and_snapshot_manifests() {
        #[cfg(target_os = "macos")]
        {
            let available = Path::new("/usr/bin/sandbox-exec").exists()
                && std::process::Command::new("/usr/bin/sandbox-exec")
                    .args(["-p", "(version 1) (allow default)", "/usr/bin/true"])
                    .status()
                    .is_ok_and(|status| status.success());
            if !available {
                if std::env::var("OLEM_REQUIRE_SYSTEM_SANDBOX")
                    .ok()
                    .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                {
                    panic!(
                        "OLEM_REQUIRE_SYSTEM_SANDBOX is set, but sandbox-exec is unavailable on this host"
                    );
                }
                eprintln!("skipping Seatbelt regression: sandbox-exec is unavailable on this host");
                return;
            }
        }

        let ws = tempdir().unwrap();
        let root = fs::canonicalize(ws.path()).unwrap();
        assert!(crate::test_git::run(&root, &["init", "-q"]).success());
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

    #[tokio::test]
    async fn direct_argv_preserves_shell_metacharacters_without_interpretation() {
        if !Command::new(TEST_PY_BIN)
            .arg("--version")
            .output()
            .is_ok_and(|output| output.status.success())
        {
            return;
        }
        let workspace = tempdir().unwrap();
        let root = fs::canonicalize(workspace.path()).unwrap();
        let target = root.join("target");
        fs::create_dir(&target).unwrap();
        // Use the default process spec here so the argv contract test also runs on hosts
        // that prohibit nested macOS sandbox-exec. OS-level isolation is covered separately.
        let spec = SandboxSpec::default();
        let argument = "literal;$(echo shell-injected)";
        let args = vec![
            "-c".to_owned(),
            "import sys; print(sys.argv[1])".to_owned(),
            argument.to_owned(),
        ];
        let result = execute_argv_with_deadline(
            &spec,
            OsStr::new(TEST_PY_BIN),
            &args,
            &root,
            &target,
            Instant::now() + Duration::from_secs(10),
        )
        .await
        .unwrap();
        assert!(result.passed, "{}", String::from_utf8_lossy(&result.stderr));
        assert_eq!(String::from_utf8_lossy(&result.stdout).trim(), argument);
    }

    #[tokio::test]
    async fn spawn_failure_preserves_shell_infrastructure_errors_and_redacts_argv_labels() {
        let workspace = tempdir().unwrap();
        let root = fs::canonicalize(workspace.path()).unwrap();
        let spec = SandboxSpec::default();
        let label = "echo password=spawn-test-secret";
        let shell_error = execute_process_without_queue(
            &spec,
            ProcessInvocation::Shell(label),
            label,
            &root.join("missing"),
            &root,
            tokio::time::Instant::now() + Duration::from_secs(5),
        )
        .await
        .err()
        .expect("shell startup failure must remain an infrastructure error");
        assert!(
            shell_error
                .downcast_ref::<olem_proto::CommandSpawnError>()
                .is_some()
        );
        let shell_report = shell_error.to_string();
        assert!(shell_report.contains("failed to execute verification command"));
        assert!(!shell_report.contains("spawn-test-secret"));

        let result = execute_process_without_queue(
            &spec,
            ProcessInvocation::Argv {
                program: OsStr::new("/nonexistent-olem-spawn-test"),
                args: &[],
            },
            label,
            &root,
            &root,
            tokio::time::Instant::now() + Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert!(!result.passed && !result.timed_out);
        assert_eq!(result.exit_code, 127);
        let stderr = String::from_utf8(result.stderr).unwrap();
        assert!(stderr.starts_with("[olem_exec] failed to spawn command"));
        assert!(!stderr.contains("spawn-test-secret"), "{stderr}");
    }

    #[test]
    fn direct_argv_workdir_rejects_escape_and_resolves_inside_snapshot() {
        let workspace = tempdir().unwrap();
        let snapshot = fs::canonicalize(workspace.path()).unwrap();
        fs::create_dir(snapshot.join("pkg")).unwrap();
        assert_eq!(
            resolve_direct_argv_workdir(&snapshot, "pkg").unwrap(),
            olem_proto::normalize_canon_path(&snapshot).join("pkg")
        );
        let err = resolve_direct_argv_workdir(&snapshot, "../outside")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("escapes") || err.contains("cannot be resolved"),
            "{err}"
        );
        #[cfg(unix)]
        {
            let outside = tempdir().unwrap();
            std::os::unix::fs::symlink(outside.path(), snapshot.join("link")).unwrap();
            let err = resolve_direct_argv_workdir(&snapshot, "link")
                .unwrap_err()
                .to_string();
            assert!(err.contains("escapes"), "{err}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn direct_argv_timeout_and_output_capture_remain_bounded() {
        if !Command::new(TEST_PY_BIN)
            .arg("--version")
            .output()
            .is_ok_and(|output| output.status.success())
        {
            return;
        }
        let workspace = tempdir().unwrap();
        let root = fs::canonicalize(workspace.path()).unwrap();
        let target = root.join("target");
        fs::create_dir(&target).unwrap();
        let spec = SandboxSpec::default();
        let args = vec![
            "-c".to_owned(),
            "import sys,time; sys.stdout.write('x'*4000000); sys.stdout.flush(); time.sleep(2)"
                .to_owned(),
        ];
        let result = execute_argv_with_deadline(
            &spec,
            OsStr::new(TEST_PY_BIN),
            &args,
            &root,
            &target,
            Instant::now() + Duration::from_millis(250),
        )
        .await
        .unwrap();
        assert!(
            result.timed_out,
            "expected timeout, got {:?}",
            result.exit_code
        );
        assert!(result.stdout.len() <= MAX_STREAM_CAPTURE_BYTES);
        assert!(result.stderr.len() <= MAX_STREAM_CAPTURE_BYTES + 256);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn direct_argv_startup_overhead_stays_bounded_without_shell_wrapper() {
        let workspace = tempdir().unwrap();
        let root = fs::canonicalize(workspace.path()).unwrap();
        let target = root.join("target");
        fs::create_dir(&target).unwrap();
        let spec = SandboxSpec::default();
        let started = Instant::now();
        for _ in 0..5 {
            let result = execute_argv_with_deadline(
                &spec,
                OsStr::new("true"),
                &[],
                &target,
                &root,
                Instant::now() + Duration::from_secs(2),
            )
            .await
            .unwrap();
            assert!(result.passed, "{}", String::from_utf8_lossy(&result.stderr));
        }
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "direct argv startup overhead took {:?}",
            started.elapsed()
        );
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

        let quoted_fail = run_full(root, vec![r#"node -e "process.exit(7)""#.into()])
            .await
            .unwrap();
        assert!(
            !quoted_fail.passed && quoted_fail.exit_code == 7,
            "quoted node -e exit(7) must fail with exit 7, got: {quoted_fail:?}"
        );

        let quoted_argv = run_full(
            root,
            vec![r#"node args.cjs "one two" "process.exit(7)""#.into()],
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

        let quoted_ok = run_full(root, vec![r#"node -e "console.log('compile ok')""#.into()])
            .await
            .unwrap();
        assert!(
            quoted_ok.passed && quoted_ok.exit_code == 0 && quoted_ok.output.contains("compile ok"),
            "quoted node -e print must actually execute JS, got: {}",
            quoted_ok.output
        );
    }

    #[test]
    fn full_verification_includes_projects_with_just_a_phpunit_manifest() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_project_files(
            root,
            &[
                ("client/go.mod", "module client"),
                ("api/phpunit.xml", "<phpunit/>"),
                ("native/CMakeLists.txt", "project(native)"),
            ],
        );
        let request = VerifyRequest {
            scope: VerifyScope::Full,
            ..Default::default()
        };
        let plan = resolve_verify_plan(root, root, &request).unwrap();
        assert_eq!(plan.toolchain, "phpunit+go");
        assert!(
            plan.uncovered_scope()
                .iter()
                .any(|message| message.contains("native/"))
        );
        assert_eq!(
            plan.subplans[0].work_subdir.as_deref(),
            Some(Path::new("api"))
        );
    }

    #[test]
    fn full_verification_does_not_drop_late_direct_projects() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        for i in 0..270 {
            write_project_files(root, &[(&format!("pkg{i:03}/go.mod"), "module demo\n")]);
        }
        let request = VerifyRequest {
            scope: VerifyScope::Full,
            ..Default::default()
        };
        let plan = resolve_verify_plan(root, root, &request).unwrap();
        let projects: Vec<_> = plan
            .subplans
            .iter()
            .map(|p| p.work_subdir.clone().unwrap())
            .collect();
        assert_eq!(projects.len(), 270);
        for (i, path) in projects.iter().enumerate() {
            assert_eq!(path, &PathBuf::from(format!("pkg{i:03}")));
        }
    }

    #[test]
    fn uncovered_suites_use_directory_boundaries_and_ignore_fixtures() {
        let tmp = tempfile::tempdir().unwrap();
        let files = [
            "app-ext/src/a_test.go",
            "app/go.mod",
            "examples/lib/go.mod",
            "examples/lib/main_test.go",
            "java/pom.xml",
            "java/test/Main.java",
            "kotlin/build.gradle.kts",
            "kotlin/src/test/Test.kt",
            "web/a.test.ts",
            "web/package.json",
        ]
        .map(Cow::Borrowed);
        let skipped = detect_unexecuted_subprojects(tmp.path(), &files);
        assert_eq!(
            skipped,
            [
                "java/pom.xml",
                "kotlin/build.gradle.kts",
                "web/package.json"
            ]
            .map(|path| format!("subproject '{path}' test suite was not executed by root runner"))
        );
    }

    fn snapshot_files(root: &Path, global_ignore: Option<PathBuf>) -> Vec<String> {
        verification_walker(root, VerifyWalk::Snapshot, global_ignore)
            .build()
            .map(Result::unwrap)
            .filter(|e| e.file_type().is_some_and(|ft| ft.is_file()))
            .map(|e| slash_path(e.path().strip_prefix(root).unwrap()))
            .collect()
    }

    #[test]
    fn verify_plan_drills_into_nested_subproject_and_snapshot_walker_prunes_svn_and_venv() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();

        // Multi-subproject non-git container + stray python test script in misc/
        write_project_files(
            root,
            &[
                (
                    "backend/Cargo.toml",
                    "[package]\nname = \"backend\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
                ),
                ("backend/src/lib.rs", "pub fn ok() -> i32 { 1 }\n"),
                (
                    "frontend/package.json",
                    r#"{"name":"fe","scripts":{"test":"node -e \"console.log('ok')\""}}"#,
                ),
                ("frontend/src/app.js", "export const x = 1;\n"),
                ("misc/test_helper.py", "import unittest\n"),
            ],
        );

        // 1. Single subproject changed_files drills into backend/ (does NOT fall back to root unittest)
        let req_backend = VerifyRequest {
            scope: VerifyScope::Affected,
            changed_files: vec!["backend/src/lib.rs".into()],
            ..Default::default()
        };
        let plan =
            resolve_verify_plan(root, root, &req_backend).expect("expected nested cargo plan");
        assert_eq!(plan.toolchain, "cargo");
        assert_eq!(plan.work_subdir.as_deref(), Some(Path::new("backend")));
        assert!(
            plan.selection_rationale()
                .contains("[subproject: backend/]")
        );
        assert!(plan.uncovered_scope().is_empty());

        let with_loose_file = VerifyRequest {
            changed_files: vec!["backend/src/lib.rs".into(), "misc/test_helper.py".into()],
            ..req_backend.clone()
        };
        let mixed = resolve_verify_plan(root, root, &with_loose_file).unwrap();
        assert!(mixed.uncovered_scope().iter().any(|reason| {
            reason.contains("outside any detected subproject") && reason.contains("backend/")
        }));

        // 2. Multi-subproject changed_files plans primary subproject and discloses sibling in uncovered_scope
        let req_multi = VerifyRequest {
            scope: VerifyScope::Affected,
            changed_files: vec!["backend/src/lib.rs".into(), "frontend/src/app.js".into()],
            ..Default::default()
        };
        let plan_multi = resolve_verify_plan(root, root, &req_multi)
            .expect("expected multi-subproject primary plan");
        assert_eq!(
            plan_multi.work_subdir.as_deref(),
            Some(Path::new("backend"))
        );
        assert!(
            plan_multi
                .uncovered_scope()
                .iter()
                .any(|u| u.contains("frontend/")),
            "sibling subproject must be disclosed in uncovered_scope: {:?}",
            plan_multi.uncovered_scope()
        );

        // 3. Snapshot walker prunes SVN pristine & python venv while keeping legit build/ scripts
        let svn_root = tempfile::tempdir().unwrap();
        write_project_files(
            svn_root.path(),
            &[
                (".svn/pristine/aa/blob.svn-base", "x"),
                (".venv/pyvenv.cfg", "home = /usr/bin\n"),
                (".venv/lib/site.py", "x"),
                ("build/scripts/ci.sh", "echo ok\n"),
                ("app.py", "print(1)\n"),
            ],
        );

        let walked = snapshot_files(svn_root.path(), olem_proto::resolve_global_gitignore());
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
        write_project_files(
            tooling_dir.path(),
            &[
                (
                    "package.json",
                    r#"{"name":"prettier-config","private":true,"devDependencies":{"prettier":"^3.0.0"}}"#,
                ),
                (
                    "test_calc.py",
                    "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self): self.assertEqual(2 + 2, 4)\n",
                ),
            ],
        );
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
            tooling_plan.toolchain,
            "unittest",
            "tooling-only package.json must not hijack Python test suite: {:?}",
            tooling_plan.commands().collect::<Vec<_>>()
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
        write_project_files(
            root,
            &[
                (
                    "package.json",
                    r#"{"name":"mixed-node-py","version":"1.0.0"}"#,
                ),
                (
                    "math.test.js",
                    "const test = require('node:test');\nconst assert = require('node:assert');\ntest('js add', () => { assert.strictEqual(1 + 2, 3); });\n",
                ),
                ("calc.py", "def mul(a, b):\n    return a * b\n"),
                (
                    "test_calc.py",
                    concat!(
                        "import unittest\n",
                        "from calc import mul\n",
                        "class CalcTest(unittest.TestCase):\n",
                        "    def test_pass(self):\n",
                        "        self.assertEqual(mul(2, 2), 4)\n",
                        "    def test_fail(self):\n",
                        "        self.assertEqual(mul(2, 3), 4)\n",
                    ),
                ),
            ],
        );

        let full_fail = run_full(root, Vec::new()).await.unwrap();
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
        let full_pass = run_full(root, Vec::new()).await.unwrap();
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
            (
                "any_cache/CACHEDIR.TAG",
                "Signature: 8a477f597d28d172789f06886806bc55\n",
            ),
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

        let walked = snapshot_files(root, Some(global_ignore));

        assert!(
            walked.contains(&"src/lib.rs".to_string()),
            "walked={walked:?}"
        );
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

        write_project_files(
            root,
            &[
                (
                    "svc-a/package.json",
                    r#"{"name":"svc-a","scripts":{"test":"node -e \"console.log('1 passing')\""}}"#,
                ),
                ("svc-a/index.js", "export const a = 1;\n"),
                (
                    "svc-b/package.json",
                    r#"{"name":"svc-b","scripts":{"test":"node -e \"console.error('svc-b failed'); process.exit(1)\""}}"#,
                ),
                ("svc-b/index.js", "export const b = 2;\n"),
            ],
        );

        let req = VerifyRequest {
            scope: VerifyScope::Full,
            changed_files: vec!["svc-a/index.js".into(), "svc-b/index.js".into()],
            ..Default::default()
        };

        let plan =
            resolve_verify_plan(root, root, &req).expect("expected multi-subproject full plan");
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
            plan.selection_rationale()
        );

        let resp = run_verify_with_hook(root, &req, None, None).await.unwrap();
        assert!(
            !resp.passed,
            "full scope must execute svc-b and fail when svc-b tests fail, got resp={resp:?}"
        );
    }

    #[tokio::test]
    async fn nested_git_changes_drive_both_affected_cargo_and_automatic_mutation() {
        let tmp = tempdir().unwrap();
        let root = tmp.path();
        let project = root.join("orders");
        write_project_files(
            &project,
            &[
                (
                    "Cargo.toml",
                    "[package]\nname='orders'\nversion='0.1.0'\nedition='2021'\n",
                ),
                (
                    ".olem/config.toml",
                    "[verify.mutation]\ncore_dirs = ['src']\n",
                ),
                (
                    "src/lib.rs",
                    "pub fn total(a:i32) -> i32 { a + 1 }\n#[test] fn check() { assert!(total(4)>4); }\n",
                ),
            ],
        );
        assert!(crate::test_git::run(root, &["init", "-q"]).success());
        assert!(crate::test_git::run(&project, &["init", "-q"]).success());
        assert!(crate::test_git::run(&project, &["add", "."]).success());
        assert!(
            crate::test_git::run(
                &project,
                &[
                    "-c",
                    "user.name=test",
                    "-c",
                    "user.email=test@example.com",
                    "-c",
                    "commit.gpgsign=false",
                    "commit",
                    "-qm",
                    "base"
                ]
            )
            .success()
        );
        fs::write(
            project.join("src/lib.rs"),
            "pub fn total(a:i32) -> i32 { a + 2 }\n#[test] fn check() { assert!(total(4)>4); }\n",
        )
        .unwrap();
        let req = VerifyRequest {
            mode: Some(olem_proto::OlemMode::Full),
            ..Default::default()
        };
        let result = run_verify(root, &req, None).await.unwrap();
        assert!(
            result.passed && result.selection_rationale.contains("src/lib.rs"),
            "{result:?}"
        );
        assert!(
            result
                .executed_targets
                .iter()
                .all(|cmd| !cmd.contains("--workspace"))
        );
        let report = result.mutation_report.unwrap();
        assert_eq!(report.triggered_by, "core_dir:orders/src");
        assert_eq!((report.total_mutants, report.killed), (1, 1), "{report:?}");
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
            mutate: Some(true),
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
        let spec = build_sandbox_spec(&root, &root, &root, &root.join("target"), "none").unwrap();
        let cmds: Vec<String> = (1..=9)
            .map(|i| format!("sleep 0.2 && echo cmd-{i}"))
            .collect();
        let started = Instant::now();
        let mut run = VerifyRun {
            sandbox: &spec,
            snapshot: &root,
            target_dir: &root.join("target"),
            deadline: started + Duration::from_millis(450),
            output: String::new(),
            commands: Vec::new(),
            clean_ns: 0,
            direct_argv: None,
            direct_argv_workdir: None,
        };
        let mut plan = VerifySubPlan::simple("custom-shell", cmds.clone(), "deadline");
        let exit_code = run.execute(&mut plan, None).await.unwrap().exit;
        let passed = exit_code == 0;
        let actual_targets = run.commands;
        let combined_raw = run.output;
        let elapsed = started.elapsed();

        assert!(!passed, "expired deadline must fail verification");
        assert_eq!(
            exit_code, 124,
            "expired deadline must return timeout exit 124"
        );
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

    #[cfg(unix)]
    #[tokio::test]
    async fn retargeting_a_symlink_during_freeze_aborts_verification() {
        use std::os::unix::fs::symlink;
        let tmp = tempdir().unwrap();
        let root = tmp.path();
        for name in ["one", "two"] {
            fs::write(root.join(name), "same content").unwrap();
        }
        symlink("one", root.join("current")).unwrap();
        let req = VerifyRequest {
            commands: vec!["echo ok".into()],
            ..Default::default()
        };
        // The second change turns a file link into a dangling link. Path equality
        // alone would ignore the trailing separator.
        for target in ["two", "two/"] {
            let result = run_verify_with_hook(
                root,
                &req,
                None,
                Some(&|dir| {
                    fs::remove_file(dir.join("current")).unwrap();
                    symlink(target, dir.join("current")).unwrap();
                }),
            )
            .await
            .unwrap();
            assert!(
                result.tainted_by_concurrent_edit && !result.passed,
                "{target}: {}",
                result.output
            );
            assert!(result.output.contains("current"));
        }
    }

    #[tokio::test]
    async fn verify_snapshot_preserves_git_force_tracked_fixtures_despite_ignore_rules() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let git = |args: &[&str]| {
            assert!(
                crate::test_git::run(root, args).success(),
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
        write_project_files(
            root,
            &[
                (".gitignore", "/vendor/\n"),
                (
                    "composer.json",
                    r#"{"autoload":{"psr-4":{"App\\":"src/"}}}"#,
                ),
                (
                    "phpunit.xml.dist",
                    "<phpunit bootstrap=\"vendor/autoload.php\"/>",
                ),
                ("src/Calc.php", "<?php\nnamespace App;\nclass Calc {}\n"),
                ("tests/CalcTest.php", "<?php\nclass CalcTest {}\n"),
                (
                    "vendor/autoload.php",
                    "<?php\nreturn require __DIR__ . '/composer/autoload_real.php';\n",
                ),
                (
                    "vendor/composer/autoload_real.php",
                    "<?php\n$baseDir = dirname(dirname(__DIR__));\n",
                ),
                ("vendor/composer/installed.json", "{\"packages\":[]}"),
                ("vendor/bin/phpunit", "#!/usr/bin/env php\n<?php\n"),
            ],
        );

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
            false,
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
            snap_plan.subplans[0].commands[0].contains("vendor/bin/phpunit")
                || snap_plan.subplans[0].commands[0].contains("vendor\\bin\\phpunit"),
            "snapshot plan must use the mirrored local runner: {:?}",
            snap_plan.commands().collect::<Vec<_>>()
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
            false,
        )
        .unwrap();
        assert!(
            snap.temp_dir
                .path()
                .join("services/api/vendor/autoload.php")
                .is_file(),
            "nested subproject vendor/ must be mirrored"
        );
        let stamps =
            php_vendor_mirror_stamps(root, snap.file_hashes.keys().map(String::as_str), None)
                .unwrap();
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
                false,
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
                false,
            )
            .unwrap()
        };
        let git = |args: &[&str]| {
            assert!(crate::test_git::run(root, args).success());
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
        write_project_files(
            root,
            &[
                (
                    "composer.json",
                    r#"{"require-dev":{"friendsofphp/php-cs-fixer":"*"}}"#,
                ),
                (
                    "svc/Cargo.toml",
                    "[package]\nname = \"svc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
                ),
                ("svc/src/lib.rs", "pub fn ok() {}\n"),
            ],
        );
        assert!(!has_supported_verify_manifest(root));
        let plan = resolve_verify_plan(root, root, &VerifyRequest::default())
            .expect("nested cargo subproject plan");
        assert_eq!(plan.toolchain, "cargo");
    }

    #[test]
    fn php_vendor_same_size_rewrites_cannot_hide_behind_restored_mtime() {
        let ws = tempdir().unwrap();
        let root = ws.path();
        fs::create_dir(root.join("vendor")).unwrap();
        fs::write(root.join(".gitignore"), "/vendor/\n").unwrap();
        fs::write(root.join("composer.json"), "{}").unwrap();
        fs::write(root.join("vendor/autoload.php"), "<?php\n").unwrap();
        let rel = "vendor/dep.php";
        fs::write(root.join(rel), "original").unwrap();
        let repo = discover_repo(root);
        let freeze = || {
            create_frozen_snapshot_for_repo(
                root,
                &repo,
                &[],
                true,
                &NodeDependencies::Absent,
                &[],
                false,
            )
            .unwrap()
        };
        let overwrite = |path: PathBuf, data: &str| {
            let time = fs::metadata(&path).unwrap().modified().unwrap();
            fs::write(&path, data).unwrap();
            fs::File::options()
                .write(true)
                .open(path)
                .unwrap()
                .set_modified(time)
                .unwrap();
        };
        let first = freeze();
        let id = first.input_snapshot_id.clone();
        let mirror = first.temp_dir.path().join(rel);
        drop(first);
        overwrite(root.join(rel), "modified");
        let second = freeze();
        assert_ne!(second.input_snapshot_id, id);
        assert_eq!(
            second.input_snapshot_id,
            compute_input_snapshot_id(root, &[]).unwrap()
        );
        assert_eq!(fs::read_to_string(&mirror).unwrap(), "modified");
        drop(second);
        overwrite(mirror.clone(), "tampered");
        let third = freeze();
        assert_eq!(fs::read_to_string(&mirror).unwrap(), "modified");
        assert_eq!(fs::read_to_string(root.join(rel)).unwrap(), "modified");
        drop(third);
    }

    #[cfg(unix)]
    #[test]
    fn dropping_a_snapshot_never_chmods_a_replacement_symlink_target() {
        use std::os::unix::fs::PermissionsExt;
        let outside = tempdir().unwrap();
        fs::set_permissions(outside.path(), fs::Permissions::from_mode(0o750)).unwrap();
        let temp = TempDirGuard::new("olem-replaced-dir").unwrap();
        let entry = temp.path().join("protected");
        std::os::unix::fs::symlink(outside.path(), &entry).unwrap();
        drop(SnapshotTempDir {
            backing: SnapshotBacking::Ephemeral(temp),
            restricted_dirs: vec![entry],
        });
        assert_eq!(
            fs::metadata(outside.path()).unwrap().permissions().mode() & 0o777,
            0o750
        );
    }

    #[test]
    fn persistent_snapshot_reuses_php_vendor_mirror_until_dependency_set_changes() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_project_files(
            root,
            &[
                (".gitignore", "/vendor/\n"),
                ("composer.json", "{}"),
                ("src/A.php", "<?php class A {}\n"),
                ("vendor/autoload.php", "<?php\n"),
                ("vendor/composer/installed.json", "{}"),
                ("vendor/acme/keep.php", "<?php // keep\n"),
                ("vendor/acme/changed.php", "<?php // v1\n"),
                ("vendor/acme/gone.php", "<?php // gone\n"),
            ],
        );
        let repo = discover_repo(root);
        let snapshot = || {
            create_frozen_snapshot_for_repo(
                root,
                &repo,
                &[],
                true,
                &NodeDependencies::Absent,
                &[],
                false,
            )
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
        write_project_files(
            root,
            &[
                ("composer.json", r#"{"name":"demo/app"}"#),
                ("phpunit.xml.dist", "<phpunit/>"),
                ("src/OrderService.php", "<?php class OrderService {}"),
                (
                    "tests/OrderServiceTest.php",
                    "<?php class OrderServiceTest {}",
                ),
                ("tests/BillingTest.php", "<?php class BillingTest {}"),
            ],
        );

        let req = VerifyRequest {
            scope: VerifyScope::Affected,
            changed_files: vec!["src/OrderService.php".into()],
            ..Default::default()
        };
        let plan = resolve_verify_plan_direct(root, root, &req, false, None)
            .unwrap()
            .expect("expected PHP verify plan");
        assert_eq!(plan.toolchain, "phpunit");
        assert_eq!(plan.commands().count(), 1);
        assert!(
            plan.subplans[0].commands[0].contains("tests/OrderServiceTest.php"),
            "expected targeted OrderServiceTest.php, got {:?}",
            plan.commands().collect::<Vec<_>>()
        );
        assert_eq!(
            plan.fallback_commands().collect::<Vec<_>>(),
            vec!["phpunit".to_string()]
        );

        // 2. Pest project detected via vendor/bin/pest
        let pest_tmp = tempfile::tempdir().unwrap();
        let pest_root = pest_tmp.path();
        fs::create_dir_all(pest_root.join("vendor/bin")).unwrap();
        fs::write(
            pest_root.join("composer.json"),
            r#"{"require-dev":{"pestphp/pest":"^3.0"}}"#,
        )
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
        .unwrap()
        .expect("expected Pest verify plan");
        assert_eq!(pest_plan.toolchain, "pest");
        assert!(
            pest_plan.subplans[0].commands[0].contains("pest"),
            "expected pest command, got {:?}",
            pest_plan.commands().collect::<Vec<_>>()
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
        .unwrap()
        .expect("expected composer test plan");
        assert_eq!(comp_plan.toolchain, "composer");
        assert_eq!(
            comp_plan.commands().collect::<Vec<_>>(),
            vec!["composer test".to_string()]
        );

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

    #[tokio::test]
    async fn duplicate_rule_commands_wait_for_prerequisites_without_starting_an_auto_plan() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        write_project_files(
            root,
            &[
                ("package.json", r#"{"scripts":{"test":"exit 31"}}"#),
                (
                    "olem.verify.json",
                    r#"{"rules":[{"name":"db","kind":"integration","paths":["backend/**"],
                        "requires_files":["db.ini"],"requires_env":["OLEM_TEST_MISSING_DB_ENV"],
                        "commands":["exit 23"]}]}"#,
                ),
            ],
        );
        let request = VerifyRequest {
            rules: true,
            scope: VerifyScope::Full,
            commands: vec!["exit 23".into()],
            ..Default::default()
        };
        let result = run_verify(root, &request, None).await.unwrap();
        assert!(result.executed_targets.is_empty(), "{}", result.output);
        assert!(!result.passed && result.blocked_by_requirements());
        let skipped = &result.rule_results[0];
        assert_eq!(skipped.status, VerifyRuleStatus::Skipped);
        assert_eq!(skipped.missing_files[0].path, "db.ini");
        assert_eq!(skipped.missing_env, ["OLEM_TEST_MISSING_DB_ENV"]);
    }

    #[tokio::test]
    async fn duplicate_rule_commands_run_once_only_for_matching_paths_and_working_directory() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        write_project_files(
            root,
            &[
                ("app/input.txt", "ok"),
                (
                    "olem.verify.json",
                    r#"{"rules":[
                        {"name":"db","kind":"unit","paths":["app/**"],"requires_files":["app/input.txt"],"commands":["echo db"]},
                        {"name":"other","kind":"unit","paths":["other/**"],"commands":["echo other"]},
                        {"name":"app","kind":"unit","cwd":"app","commands":["echo app"]}
                    ]}"#,
                ),
            ],
        );
        let request = VerifyRequest {
            rules: true,
            changed_files: vec!["app/input.txt".into()],
            commands: vec!["echo db".into(), "echo other".into(), "echo app".into()],
            ..Default::default()
        };
        let result = run_verify(root, &request, None).await.unwrap();
        assert!(result.passed, "{}", result.output);
        assert_eq!(
            result.executed_targets,
            ["echo other", "echo app", "echo db", "echo app"]
        );
        assert_eq!(result.rule_results[0].executed_commands, ["echo db"]);
        assert_eq!(result.rule_results[1].status, VerifyRuleStatus::Skipped);
        assert_eq!(result.rule_results[2].executed_commands, ["echo app"]);
    }

    #[tokio::test]
    async fn rules_disabled_does_not_read_or_run_repository_rules() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join("olem.verify.json"), "not valid json").unwrap();
        let response = run_verify(
            dir.path(),
            &VerifyRequest {
                commands: vec!["echo original-command".into()],
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert!(response.passed, "{}", response.output);
        assert!(response.rule_results.is_empty());
        assert!(
            response
                .executed_targets
                .iter()
                .any(|cmd| cmd == "echo original-command")
        );
    }

    #[tokio::test]
    async fn configured_rules_run_for_matching_subprojects_in_the_frozen_snapshot() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        // Compare each subproject's value with its mapped fixture without relying
        // on shell-specific line matching or a trailing newline.
        let rules = ["api", "web"].map(|app| {
            serde_json::json!({
                "name": format!("{app}-unit"), "kind": "unit",
                "paths": [format!("apps/{app}/src/**")], "cwd": format!("apps/{app}"),
                "commands": ["git diff --no-index -- src/value.txt {tests}"],
                "tests": [format!("tests/{app}.test")]
            })
        });
        write_project_files(
            root,
            &[
                ("apps/api/src/value.txt", "api"),
                ("apps/api/tests/api.test", "api"),
                ("apps/web/src/value.txt", "web"),
                ("apps/web/tests/web.test", "web"),
                (
                    "olem.verify.json",
                    &serde_json::json!({"rules": rules}).to_string(),
                ),
            ],
        );
        let response = run_verify(
            root,
            &VerifyRequest {
                scope: VerifyScope::Affected,
                changed_files: vec![
                    "apps/api/src/value.txt".into(),
                    "apps/web/src/value.txt".into(),
                ],
                commands: vec!["echo original-command".into()],
                rules: true,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();

        assert!(response.passed, "{}", response.output);
        assert_eq!(response.rule_results.len(), 2);
        for result in &response.rule_results {
            assert_eq!(result.status, VerifyRuleStatus::Passed, "{result:?}");
            assert_eq!(result.tests.len(), 1);
            assert_eq!(result.executed_commands.len(), 1);
            assert!(result.executed_commands[0].contains(&result.tests[0]));
        }
        assert!(
            response
                .executed_targets
                .iter()
                .any(|cmd| cmd == "echo original-command")
        );
        assert!(
            response
                .executed_targets
                .iter()
                .any(|cmd| cmd.contains("tests/api.test"))
        );
        assert!(
            response
                .executed_targets
                .iter()
                .any(|cmd| cmd.contains("tests/web.test"))
        );
    }

    #[tokio::test]
    async fn issue5_rules_use_snapshot_and_report_missing_env_and_command_failure() {
        let dir = tempdir().unwrap();
        write_project_files(
            dir.path(),
            &[
                ("input.txt", "original"),
                (
                    "olem.verify.json",
                    r#"{"rules":[
            {"name":"write","kind":"lint","commands":["echo changed > input.txt"]},
            {"name":"needs-env","kind":"integration","requires_env":["OLEM_ISSUE5_MISSING_TEST_ENV_1"],"commands":["echo never"]},
            {"name":"failure","kind":"unit","commands":["exit 7","echo never"]}
        ]}"#,
                ),
            ],
        );
        let response = run_verify(
            dir.path(),
            &VerifyRequest {
                rules: true,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            fs::read_to_string(dir.path().join("input.txt")).unwrap(),
            "original"
        );
        assert!(!response.passed);
        assert_eq!(response.rule_results[0].status, VerifyRuleStatus::Passed);
        assert_eq!(response.rule_results[1].status, VerifyRuleStatus::Skipped);
        assert!(
            response.rule_results[1]
                .reason
                .as_ref()
                .unwrap()
                .contains("OLEM_ISSUE5_MISSING_TEST_ENV_1")
        );
        assert!(!response.blocked_by_requirements());
        assert_eq!(response.rule_results[2].status, VerifyRuleStatus::Failed);
        assert_eq!(response.rule_results[2].exit_code, Some(7));
        assert_eq!(response.rule_results[2].executed_commands, ["exit 7"]);
    }

    #[tokio::test]
    async fn requires_files_reports_git_ignored_input_without_local_retry() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        assert!(crate::test_git::run(root, &["init", "-q"]).success());
        write_project_files(
            root,
            &[
                (".gitignore", "/backend/.env\n"),
                ("backend/.env", "DO_NOT_REPORT_TEST_VALUE"),
                ("backend/test.ini", ""),
                (
                    "olem.verify.json",
                    r#"{"rules":[
                {"name":"db","kind":"integration","cwd":"backend","requires_files":["test.ini",".env"],"commands":["echo ran > ran.txt"]},
                {"name":"unit","kind":"unit","requires_files":["backend/test.ini"],"commands":["echo independent"]}
            ]}"#,
                ),
            ],
        );
        let request = VerifyRequest {
            rules: true,
            ..Default::default()
        };
        let isolated = run_verify(root, &request, None).await.unwrap();
        assert!(!isolated.passed && isolated.snapshot_isolated && isolated.workspace_cloned);
        assert!(isolated.blocked_by_requirements());
        assert_eq!(isolated.exit_code, 68, "{}", isolated.output);
        assert_eq!(
            isolated.verified_scope,
            olem_proto::VerifiedCoverage::Uncovered
        );
        assert_eq!(isolated.executed_targets, ["echo independent"]);
        assert_eq!(isolated.rule_results[1].status, VerifyRuleStatus::Passed);
        let skipped = &isolated.rule_results[0];
        assert_eq!(skipped.status, VerifyRuleStatus::Skipped);
        assert!(skipped.executed_commands.is_empty() && skipped.exit_code.is_none());
        assert_eq!(
            skipped.missing_files,
            [olem_proto::MissingRequiredFile {
                path: "backend/.env".into(),
                workspace: olem_proto::VerifyFileState::Present,
                snapshot: Some(olem_proto::VerifyFileState::Missing),
                git_ignored: Some(true),
            }]
        );
        let reason = skipped.reason.as_deref().unwrap();
        for text in [
            "backend/.env",
            "git-ignored",
            "explicit user approval",
            "olem verify --local",
        ] {
            assert!(reason.contains(text), "{reason}");
        }
        assert!(!root.join("backend/ran.txt").exists());
        assert!(
            !serde_json::to_string(&isolated)
                .unwrap()
                .contains("DO_NOT_REPORT_TEST_VALUE")
        );

        let local = run_local_verify(root, &request).await.unwrap();
        assert!(local.passed && !local.workspace_cloned, "{}", local.output);
        assert!(local.rule_results[0].missing_files.is_empty());
        assert!(root.join("backend/ran.txt").is_file());
    }

    #[tokio::test]
    async fn requires_files_reports_all_missing_prerequisites_only_on_selected_rules() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        write_project_files(
            root,
            &[
                ("backend/src/app.txt", ""),
                (
                    "olem.verify.json",
                    r#"{"rules":[
                {"name":"unrelated","kind":"unit","paths":["other/**"],"requires_files":["other.txt"],"commands":["exit 8"]},
                {"name":"db","kind":"integration","cwd":"backend","requires_files":[".env","src"],"requires_env":["OLEM_MISSING_TEST_ENV_A","OLEM_MISSING_TEST_ENV_B"],"commands":["exit 9"]}
            ]}"#,
                ),
            ],
        );
        let request = VerifyRequest {
            rules: true,
            ..Default::default()
        };
        for result in [
            run_verify(root, &request, None).await.unwrap(),
            run_local_verify(root, &request).await.unwrap(),
        ] {
            assert!(!result.passed && result.executed_targets.is_empty());
            assert!(result.rule_results[0].missing_files.is_empty());
            let rule = &result.rule_results[1];
            assert_eq!(rule.status, VerifyRuleStatus::Skipped);
            assert_eq!(
                rule.missing_env,
                ["OLEM_MISSING_TEST_ENV_A", "OLEM_MISSING_TEST_ENV_B"]
            );
            assert_eq!(rule.missing_files.len(), 2);
            let missing = &rule.missing_files[0];
            assert_eq!(missing.workspace, olem_proto::VerifyFileState::Missing);
            assert_eq!(
                missing.snapshot,
                result
                    .workspace_cloned
                    .then_some(olem_proto::VerifyFileState::Missing)
            );
            assert_eq!(
                rule.missing_files[1].workspace,
                olem_proto::VerifyFileState::NotFile
            );
            let reason = rule.reason.as_deref().unwrap();
            assert!(reason.contains("backend/.env") && reason.contains("not a regular file"));
            assert!(!reason.contains("--local") && !reason.contains("git-ignored"));
        }
    }

    #[tokio::test]
    async fn no_matching_rule_is_reported_as_uncovered_failure() {
        let dir = tempdir().unwrap();
        write_project_files(
            dir.path(),
            &[(
                "olem.verify.json",
                r#"{"rules":[{"name":"unit","kind":"unit","paths":["src/**"],"commands":["true"]}]}"#,
            )],
        );
        let response = run_verify(
            dir.path(),
            &VerifyRequest {
                scope: VerifyScope::Affected,
                changed_files: vec!["docs/readme.md".into()],
                commands: vec!["echo original-command".into()],
                rules: true,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert!(!response.passed);
        assert_eq!(response.rule_results[0].status, VerifyRuleStatus::Skipped);
        assert!(
            response.rule_results[0]
                .reason
                .as_deref()
                .is_some_and(|reason| reason.contains("no changed file"))
        );
        assert!(
            response
                .uncovered_scope
                .iter()
                .any(|scope| scope.contains("no configured verification rule executed"))
        );
    }

    #[test]
    fn pytest_stdout_word_passed_cannot_turn_zero_executed_into_pass() {
        let out = "collected 5 items / 5 deselected / 0 selected\n\
                   plugin: 3 passed validation\n\
                   === 5 deselected in 0.01s ===";
        let counts: Vec<usize> = python_test_counts("pytest", out).collect();
        assert_eq!(counts, vec![0]);
    }

    #[test]
    fn node_stdout_no_tests_found_and_multi_workspace_totals() {
        let out_a = "console.log: No tests found in cache\nTests:       42 passed, 42 total\n";
        assert_eq!(parse_node_test_count(out_a), Some(42));
        let out_b = "Tests: 0 passed, 2 skipped, 2 total\nTests: 15 passed, 15 total\n";
        assert_eq!(parse_node_test_count(out_b), Some(15));
    }


    #[test]
    fn node_stdout_no_tests_does_not_mask_mocha_and_sums_workspaces() {
        let out = "No tests found in package-a\n2 passing\n1 failing\nNo test files found in package-b\n3 passing\n";
        assert_eq!(parse_node_test_count(out), Some(6));
    }
    #[test]
    fn go_stdout_ok_prefix_cannot_mask_no_test_files() {
        let out = "ok cache warmed in 2ms\n?   example.com/pkg\t[no test files]\n";
        assert_eq!(parse_go_test_count(out), Some(0));
    }

    #[test]
    fn gradle_multi_module_sums_all_subprojects() {
        let out = "5 tests completed, 5 skipped\n12 tests completed, 0 failed\n";
        assert_eq!(parse_gradle_test_count(out), Some(12));
    }

    #[test]
    fn plan_id_distinguishes_subplan_work_subdirs_and_mutate_flag() {
        let req_a = VerifyRequest {
            mode: Some(olem_proto::OlemMode::Full),
            mutate: Some(true),
            ..Default::default()
        };
        let req_b = VerifyRequest {
            mode: Some(olem_proto::OlemMode::Full),
            mutate: Some(false),
            ..Default::default()
        };
        let mk_sub = |dir: &str| VerifySubPlan {
            toolchain: "node".into(),
            work_subdir: Some(PathBuf::from(dir)),
            commands: vec!["npm test".into()],
            fallback_commands: Vec::new(),
            fallback_uncovered: Vec::new(),
            selection_rationale: String::new(),
            uncovered_scope: Vec::new(),
            python_target_lists: Vec::new(),
        };
        let plan1 = VerifyPlan::from_subplans(vec![mk_sub("pkg_a"), mk_sub("pkg_b")], Vec::new())
            .expect("plan1");
        let plan2 = VerifyPlan::from_subplans(vec![mk_sub("pkg_a"), mk_sub("pkg_c")], Vec::new())
            .expect("plan2");
        assert_ne!(
            hash_verify_plan_id(&req_a, &plan1),
            hash_verify_plan_id(&req_a, &plan2)
        );
        assert_ne!(
            hash_verify_plan_id(&req_a, &plan1),
            hash_verify_plan_id(&req_b, &plan1)
        );
        let shell_req = VerifyRequest {
            commands: vec!["echo ok".into()],
            ..Default::default()
        };
        let argv_req = VerifyRequest {
            commands: vec!["echo ok".into()],
            argv: Some(vec!["echo".into(), "ok".into()]),
            ..Default::default()
        };
        assert_ne!(
            hash_verify_plan_id(&shell_req, &plan1),
            hash_verify_plan_id(&argv_req, &plan1)
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn direct_argv_skips_zero_test_rejection_and_verify_banners() {
        let ws = tempdir().unwrap();
        let root = fs::canonicalize(ws.path()).unwrap();
        let resp = run_local_verify(
            &root,
            &VerifyRequest {
                argv: Some(vec![
                    "printf".into(),
                    "%s\n".into(),
                    "cargo\ntest result: ok. 0 passed; 0 failed;".into(),
                ]),
                commands: vec!["printf '%s\n' 'cargo\ntest result: ok. 0 passed; 0 failed;'".into()],
                mutate: Some(false),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(resp.passed, "{resp:?}");
        assert_eq!(resp.exit_code, 0);
        assert!(!resp.zero_tests_executed);
        assert_eq!(resp.toolchain, "direct-argv");
        assert!(resp.output.contains("test result: ok. 0 passed; 0 failed;"));
        assert!(!resp.output.contains("[Verified PASS |"));
        assert!(resp.uncovered_scope.is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn direct_argv_unavailable_workdir_is_a_structured_failure() {
        let ws = tempdir().unwrap();
        let root = fs::canonicalize(ws.path()).unwrap();
        let resp = run_local_verify(
            &root,
            &VerifyRequest {
                argv: Some(vec!["echo".into(), "hi".into()]),
                argv_workdir: Some("gitignored-or-missing-subdir".into()),
                mutate: Some(false),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(!resp.passed, "{resp:?}");
        assert_eq!(resp.exit_code, 127, "{resp:?}");
        assert_eq!(resp.toolchain, "direct-argv");
        assert!(
            resp.output.contains("unavailable in the isolated snapshot"),
            "{}",
            resp.output
        );
    }
}
