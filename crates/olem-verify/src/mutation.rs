use anyhow::{Context, Result};
use olem_firewall::redact_secrets;
use olem_graph::{is_sensitive_path, parse_tree};
use olem_proto::{GrammarId, MutantOutcome, MutantResult, MutationReport, OlemMode, VerifyRequest};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant, SystemTime};
use tempfile::TempDir;
use tokio::task::JoinSet;
use tree_sitter::Node;

use crate::{build_sandbox_spec, execute_command_unqueued};

pub const MAX_MUTANTS: usize = 4;
pub const MIN_MUTANT_TEST_TIMEOUT: Duration = Duration::from_secs(3);
pub const MAX_MUTANT_TEST_TIMEOUT: Duration = Duration::from_secs(30);
pub const MUTANT_PRECOMPILE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_TARGET_SEED_BUDGET: Duration = Duration::from_secs(15);

fn bounded_mutant_parallelism() -> usize {
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2);
    (cpus / 2).clamp(1, 4)
}

fn apply_mutant_cargo_thread_caps(env: &mut BTreeMap<String, String>) {
    let cap = bounded_mutant_parallelism().to_string();
    if !env.contains_key("CARGO_BUILD_JOBS") && std::env::var_os("CARGO_BUILD_JOBS").is_none() {
        env.insert("CARGO_BUILD_JOBS".to_string(), cap.clone());
    }
    if !env.contains_key("RUST_TEST_THREADS") && std::env::var_os("RUST_TEST_THREADS").is_none() {
        env.insert("RUST_TEST_THREADS".to_string(), cap);
    }
}

fn mutant_total_budget(test_timeout: Duration) -> Duration {
    MUTANT_PRECOMPILE_TIMEOUT.saturating_add(test_timeout)
}

pub fn compute_mutant_test_timeout(baseline_exec_ms: u64) -> Duration {
    let scaled_ms = baseline_exec_ms
        .saturating_mul(3)
        .saturating_add(500)
        .clamp(
            MIN_MUTANT_TEST_TIMEOUT.as_millis() as u64,
            MAX_MUTANT_TEST_TIMEOUT.as_millis() as u64,
        );
    Duration::from_millis(scaled_ms)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CandidateCategory {
    EquivalentWitness,
    LoopStep,
    RelationalBoundary,
    ArithOrBool,
}

#[derive(Debug, Clone)]
pub(crate) struct MutantCandidate {
    pub rel_path: String,
    pub line: usize,
    pub operator: &'static str,
    pub mutated_source: String,
    pub diff: String,
    pub equivalence_proof: Option<String>,
}

#[derive(Debug)]
struct CandidateEdit {
    rel_path: String,
    line: usize,
    start_byte: usize,
    end_byte: usize,
    replacement: String,
    operator: &'static str,
    category: CandidateCategory,
    equivalence_proof: Option<String>,
}

/// Determines whether mutation testing should run for a passing verification,
/// returning the trigger reason (`explicit_request`, `ultra_mode`, or `core_dir:<prefix>`)
/// and optional core-directory filters.
pub fn resolve_mutation_trigger(
    canon_root: &Path,
    request: &VerifyRequest,
) -> Option<(String, Vec<String>)> {
    if request.mutate {
        return Some(("explicit_request".to_string(), Vec::new()));
    }
    if request.mode == Some(OlemMode::Ultra) {
        return Some(("ultra_mode".to_string(), Vec::new()));
    }

    let mut core_dirs: Vec<String> = request
        .mutation_core_dirs
        .iter()
        .map(|d| normalize_dir_prefix(d))
        .filter(|d| !d.is_empty())
        .collect();
    for from_cfg in load_core_dirs_from_olem_config(canon_root) {
        let norm = normalize_dir_prefix(&from_cfg);
        if !norm.is_empty() && !core_dirs.contains(&norm) {
            core_dirs.push(norm);
        }
    }
    if core_dirs.is_empty() {
        return None;
    }

    if !request.changed_files.is_empty() {
        for cf in &request.changed_files {
            let norm = cf.replace('\\', "/").trim_start_matches("./").to_string();
            for prefix in &core_dirs {
                let bare = prefix.trim_end_matches('/');
                if norm.starts_with(prefix) || norm == bare {
                    return Some((format!("core_dir:{bare}"), core_dirs));
                }
            }
        }
        return None;
    }

    // No explicit changed_files: check if any configured core directory exists in repo
    for prefix in &core_dirs {
        let bare = prefix.trim_end_matches('/');
        if canon_root.join(bare).exists() {
            return Some((format!("core_dir:{bare}"), core_dirs));
        }
    }
    None
}

fn normalize_dir_prefix(raw: &str) -> String {
    let clean = raw.trim().replace('\\', "/");
    let clean = clean.trim_start_matches("./").trim_matches('/');
    if clean.is_empty() {
        String::new()
    } else {
        format!("{clean}/")
    }
}

/// Parses `[mutation] core_dirs = [...]` from `.olem/config.toml` (lightweight zero-dep parser).
fn load_core_dirs_from_olem_config(canon_root: &Path) -> Vec<String> {
    let cfg_path = canon_root.join(".olem/config.toml");
    let Ok(raw) = fs::read_to_string(&cfg_path) else {
        return Vec::new();
    };
    let mut in_mutation_section = false;
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let sec = trimmed[1..trimmed.len() - 1].trim();
            in_mutation_section = sec == "mutation" || sec == "verify.mutation";
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            if key == "mutation_core_dirs" || (key == "core_dirs" && in_mutation_section) {
                let val = v.trim();
                if let (Some(l), Some(r)) = (val.find('['), val.rfind(']')) {
                    let inner = &val[l + 1..r];
                    for part in inner.split(',') {
                        let cleaned = part.trim().trim_matches('"').trim_matches('\'').trim();
                        if !cleaned.is_empty() {
                            out.push(cleaned.to_string());
                        }
                    }
                }
            }
        }
    }
    out
}

/// Runs up to 4 parallel isolated mutants on a passing frozen verification snapshot,
/// each strictly bounded by `MUTANT_TIMEOUT` (3 seconds).
#[allow(clippy::too_many_arguments)]
pub async fn run_mutation_testing(
    canon_root: &Path,
    common_dir: &Path,
    snap_path: &Path,
    canon_target_dir: &Path,
    cow_backend: &str,
    toolchain: &str,
    executed_targets: &[String],
    changed_files: &[String],
    core_dir_filters: &[String],
    triggered_by: String,
    baseline_exec_ms: u64,
    client_env: &std::collections::BTreeMap<String, String>,
) -> Result<MutationReport> {
    let started = Instant::now();
    let test_timeout = compute_mutant_test_timeout(baseline_exec_ms);
    let permit = crate::execution_semaphore().clone().acquire_owned().await?;
    let candidates = tokio::task::spawn_blocking({
        let snap_path = snap_path.to_path_buf();
        let canon_root = canon_root.to_path_buf();
        let changed_files = changed_files.to_vec();
        let core_dir_filters = core_dir_filters.to_vec();
        move || {
            let _permit = permit;
            let target_files =
                collect_mutation_target_files(&snap_path, &changed_files, &core_dir_filters);
            let priority_lines = collect_changed_line_ranges(&canon_root, &target_files);
            generate_mutants(&snap_path, &target_files, &priority_lines, MAX_MUTANTS)
        }
    })
    .await
    .context("mutation candidate worker panicked")?;

    if candidates.is_empty() {
        return Ok(MutationReport {
            triggered_by,
            total_mutants: 0,
            killed: 0,
            survived: 0,
            timeout: 0,
            equivalent_candidates: 0,
            infra_errors: 0,
            effective_samples: 0,
            zero_effective_samples: true,
            effective_kill_rate: None,
            mutation_score: None,
            isolated_replicas_used: 0,
            timeout_budget_ms: test_timeout.as_millis() as u64,
            duration_ms: started.elapsed().as_millis() as u64,
            results: Vec::new(),
        });
    }

    // Prefer fast non-doc baseline targets when unit/integration targets exist
    let mutant_cmds = select_mutant_commands(toolchain, executed_targets);
    if mutant_cmds.is_empty() {
        return Ok(MutationReport {
            triggered_by,
            total_mutants: 0,
            killed: 0,
            survived: 0,
            timeout: 0,
            equivalent_candidates: 0,
            infra_errors: 0,
            effective_samples: 0,
            zero_effective_samples: true,
            effective_kill_rate: None,
            mutation_score: None,
            isolated_replicas_used: 0,
            timeout_budget_ms: test_timeout.as_millis() as u64,
            duration_ms: started.elapsed().as_millis() as u64,
            results: Vec::new(),
        });
    }

    let mut join_set: JoinSet<(usize, MutantResult)> = JoinSet::new();
    let total_replicas = candidates.len();

    for (idx, cand) in candidates.into_iter().enumerate() {
        let canon_root = canon_root.to_path_buf();
        let common_dir = common_dir.to_path_buf();
        let snap_path = snap_path.to_path_buf();
        let canon_target_dir = canon_target_dir.to_path_buf();
        let cow_backend = cow_backend.to_string();
        let cmds = mutant_cmds.clone();
        let env_map = client_env.clone();

        join_set.spawn(async move {
            let res = run_single_mutant_in_replica(
                idx,
                cand,
                &canon_root,
                &common_dir,
                &snap_path,
                &canon_target_dir,
                &cow_backend,
                &cmds,
                test_timeout,
                env_map,
            )
            .await;
            (idx, res)
        });
    }

    let mut indexed_results = Vec::with_capacity(total_replicas);
    while let Some(joined) = join_set.join_next().await {
        if let Ok(pair) = joined {
            indexed_results.push(pair);
        }
    }
    indexed_results.sort_by_key(|(idx, _)| *idx);
    let results: Vec<MutantResult> = indexed_results.into_iter().map(|(_, r)| r).collect();

    let total_mutants = results.len();
    let killed = results
        .iter()
        .filter(|r| r.outcome == MutantOutcome::Killed)
        .count();
    let survived = results
        .iter()
        .filter(|r| r.outcome == MutantOutcome::Survived)
        .count();
    let timeout = results
        .iter()
        .filter(|r| r.outcome == MutantOutcome::Timeout)
        .count();
    let equivalent_candidates = results
        .iter()
        .filter(|r| r.outcome == MutantOutcome::EquivalentCandidate)
        .count();
    let infra_errors = results
        .iter()
        .filter(|r| r.outcome == MutantOutcome::InfraError)
        .count();

    let effective_samples = total_mutants.saturating_sub(equivalent_candidates + infra_errors);
    let zero_effective_samples = effective_samples == 0;
    let effective_kill_rate = if zero_effective_samples {
        None
    } else {
        Some(killed as f64 / effective_samples as f64)
    };
    let mutation_score = if zero_effective_samples {
        None
    } else {
        Some((killed + timeout) as f64 / effective_samples as f64)
    };

    Ok(MutationReport {
        triggered_by,
        total_mutants,
        killed,
        survived,
        timeout,
        equivalent_candidates,
        infra_errors,
        effective_samples,
        zero_effective_samples,
        effective_kill_rate,
        mutation_score,
        isolated_replicas_used: total_replicas,
        timeout_budget_ms: test_timeout.as_millis() as u64,
        duration_ms: started.elapsed().as_millis() as u64,
        results,
    })
}

fn cargo_precompile_command(cmd_str: &str) -> Option<String> {
    let trimmed = cmd_str.trim();
    if !trimmed.starts_with("cargo test") || trimmed.contains("--no-run") {
        return None;
    }
    if let Some((before_sep, _after_sep)) = trimmed.split_once(" -- ") {
        Some(format!("{} --no-run", before_sep.trim_end()))
    } else {
        Some(format!("{trimmed} --no-run"))
    }
}

fn select_mutant_commands(toolchain: &str, executed_targets: &[String]) -> Vec<String> {
    if toolchain == "cargo" {
        let non_doc: Vec<String> = executed_targets
            .iter()
            .filter(|c| !c.contains("--doc"))
            .cloned()
            .collect();
        if !non_doc.is_empty() {
            return non_doc;
        }
    }
    executed_targets.to_vec()
}

#[allow(clippy::too_many_arguments)]
async fn run_single_mutant_in_replica(
    idx: usize,
    cand: MutantCandidate,
    canon_root: &Path,
    common_dir: &Path,
    snap_path: &Path,
    canon_target_dir: &Path,
    cow_backend: &str,
    cmds: &[String],
    test_timeout: Duration,
    client_env: std::collections::BTreeMap<String, String>,
) -> MutantResult {
    let mutant_id = format!("M{}", idx + 1);
    let cancel = CancelPreparation(Arc::new(AtomicBool::new(false)));
    let prep: Result<_> = async {
        // One permit spans the whole mutant, so queueing never eats its own time budgets.
        let permit = crate::execution_semaphore().clone().acquire_owned().await?;
        let mutant_started = tokio::time::Instant::now();
        let mutant_deadline = mutant_started + mutant_total_budget(test_timeout);
        let precompile_deadline =
            mutant_deadline.min(mutant_started + MUTANT_PRECOMPILE_TIMEOUT);
        let prepared = tokio::time::timeout_at(
            precompile_deadline,
            tokio::task::spawn_blocking({
                let cancellation = cancel.0.clone();
                let snap_path = snap_path.to_path_buf();
                let canon_target_dir = canon_target_dir.to_path_buf();
                let rel_path = cand.rel_path.clone();
                let mutated_source = cand.mutated_source.clone();
                move || {
                    prepare_mutant_replica(
                        idx,
                        &snap_path,
                        &canon_target_dir,
                        &rel_path,
                        &mutated_source,
                        &PreparationBudget {
                            cancelled: cancellation,
                            deadline: precompile_deadline.into_std(),
                        },
                    )
                }
            }),
        )
        .await???;
        Ok((permit, prepared, mutant_deadline, precompile_deadline))
    }
    .await;

    let (
        _permit,
        (replica_tmp, replica_root, replica_target),
        mutant_deadline,
        precompile_deadline,
    ) = match prep {
        Ok(tuple) => tuple,
        Err(e) => {
            return MutantResult {
                id: mutant_id,
                path: cand.rel_path,
                line: cand.line,
                operator: cand.operator.to_string(),
                outcome: MutantOutcome::InfraError,
                diff: cand.diff,
                evidence: format!(
                    "replica preparation error: {}",
                    redact_secrets(&e.to_string()).0
                ),
                duration_ms: 0,
            };
        }
    };

    let mut spec = build_sandbox_spec(
        canon_root,
        common_dir,
        &replica_root,
        &replica_target,
        cow_backend,
    );
    spec.client_env = client_env;
    apply_mutant_cargo_thread_caps(&mut spec.client_env);

    // Phase A: Pre-compile Cargo test targets (`--no-run`) BEFORE starting the test execution timer,
    // sharing the unified prep+precompile deadline across all commands.
    for cmd_str in cmds {
        if let Some(compile_cmd) = cargo_precompile_command(cmd_str) {
            let Some(precompile_remaining) = precompile_deadline
                .checked_duration_since(tokio::time::Instant::now())
                .filter(|d| *d >= Duration::from_millis(50))
            else {
                drop(replica_tmp);
                return MutantResult {
                    id: mutant_id,
                    path: cand.rel_path,
                    line: cand.line,
                    operator: cand.operator.to_string(),
                    outcome: MutantOutcome::InfraError,
                    diff: cand.diff,
                    evidence: format!(
                        "mutant pre-compilation exceeded {}s unified budget before `{compile_cmd}`",
                        MUTANT_PRECOMPILE_TIMEOUT.as_secs()
                    ),
                    duration_ms: 0,
                };
            };
            match execute_command_unqueued(
                &spec,
                &compile_cmd,
                &replica_root,
                &replica_target,
                precompile_remaining,
            )
            .await
            {
                Ok(compile_out) => {
                    if compile_out.timed_out {
                        drop(replica_tmp);
                        return MutantResult {
                            id: mutant_id,
                            path: cand.rel_path,
                            line: cand.line,
                            operator: cand.operator.to_string(),
                            outcome: MutantOutcome::InfraError,
                            diff: cand.diff,
                            evidence: format!(
                                "mutant pre-compilation exceeded {}s limit on `{compile_cmd}`",
                                MUTANT_PRECOMPILE_TIMEOUT.as_secs()
                            ),
                            duration_ms: 0,
                        };
                    }
                    if !compile_out.passed {
                        let combined = format!(
                            "{}\n{}",
                            String::from_utf8_lossy(&compile_out.stdout),
                            String::from_utf8_lossy(&compile_out.stderr)
                        );
                        drop(replica_tmp);
                        return MutantResult {
                            id: mutant_id,
                            path: cand.rel_path,
                            line: cand.line,
                            operator: cand.operator.to_string(),
                            outcome: MutantOutcome::Killed,
                            diff: cand.diff,
                            evidence: format!(
                                "rejected at compile time: {}",
                                extract_kill_evidence(&combined, compile_out.exit_code)
                            ),
                            duration_ms: 0,
                        };
                    }
                }
                Err(e) => {
                    drop(replica_tmp);
                    return MutantResult {
                        id: mutant_id,
                        path: cand.rel_path,
                        line: cand.line,
                        operator: cand.operator.to_string(),
                        outcome: MutantOutcome::InfraError,
                        diff: cand.diff,
                        evidence: format!(
                            "mutant pre-compile infra error: {}",
                            redact_secrets(&e.to_string()).0
                        ),
                        duration_ms: 0,
                    };
                }
            }
        }
    }

    let exec_started = Instant::now();
    let mut final_outcome = if cand.equivalence_proof.is_some() {
        MutantOutcome::EquivalentCandidate
    } else {
        MutantOutcome::Survived
    };
    let mut evidence = match &cand.equivalence_proof {
        Some(proof) => {
            format!("all baseline tests passed; structural equivalence witness: {proof}")
        }
        None => "all baseline tests passed despite mutation; boundary/assertion gap detected"
            .to_string(),
    };

    for cmd_str in cmds {
        let elapsed = exec_started.elapsed();
        let test_rem = test_timeout.checked_sub(elapsed);
        let total_rem = mutant_deadline.checked_duration_since(tokio::time::Instant::now());
        let Some(remaining) = test_rem.zip(total_rem).map(|(a, b)| a.min(b)) else {
            final_outcome = MutantOutcome::Timeout;
            evidence = format!(
                "exceeded {}ms mutant test execution timeout before completing `{cmd_str}`",
                test_timeout.as_millis()
            );
            break;
        };
        if remaining < Duration::from_millis(50) {
            final_outcome = MutantOutcome::Timeout;
            evidence = format!(
                "exceeded {}ms mutant test execution timeout",
                test_timeout.as_millis()
            );
            break;
        }

        match execute_command_unqueued(&spec, cmd_str, &replica_root, &replica_target, remaining)
            .await
        {
            Ok(run_out) => {
                if run_out.timed_out {
                    final_outcome = MutantOutcome::Timeout;
                    evidence = format!(
                        "timed out after {}ms test execution budget on `{cmd_str}` (reported separately from killed)",
                        test_timeout.as_millis()
                    );
                    break;
                }
                if !run_out.passed {
                    final_outcome = MutantOutcome::Killed;
                    let combined = format!(
                        "{}\n{}",
                        String::from_utf8_lossy(&run_out.stdout),
                        String::from_utf8_lossy(&run_out.stderr)
                    );
                    evidence = extract_kill_evidence(&combined, run_out.exit_code);
                    break;
                }
            }
            Err(e) => {
                final_outcome = MutantOutcome::InfraError;
                evidence = format!(
                    "command execution infrastructure error: {}",
                    redact_secrets(&e.to_string()).0
                );
                break;
            }
        }
    }

    let duration_ms = exec_started.elapsed().as_millis() as u64;
    drop(replica_tmp);

    MutantResult {
        id: mutant_id,
        path: cand.rel_path,
        line: cand.line,
        operator: cand.operator.to_string(),
        outcome: final_outcome,
        diff: cand.diff,
        evidence,
        duration_ms,
    }
}

struct CancelPreparation(Arc<AtomicBool>);
impl Drop for CancelPreparation {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

struct PreparationBudget {
    cancelled: Arc<AtomicBool>,
    deadline: Instant,
}
impl PreparationBudget {
    fn check(&self) -> Result<()> {
        anyhow::ensure!(
            !self.cancelled.load(Ordering::Acquire),
            "replica preparation cancelled"
        );
        anyhow::ensure!(
            Instant::now() < self.deadline,
            "replica preparation deadline exceeded"
        );
        Ok(())
    }
}

struct ReplicaTempDir(Option<TempDir>);
impl Drop for ReplicaTempDir {
    fn drop(&mut self) {
        if let Some(tmp) = self.0.take() {
            let cleanup = move || {
                crate::make_tree_writable_for_remove(tmp.path());
                drop(tmp);
            };
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                runtime.spawn_blocking(cleanup);
            } else {
                std::thread::spawn(cleanup);
            }
        }
    }
}

fn target_seed_sub_budget(
    budget: &PreparationBudget,
    max_target_seed: Duration,
) -> Option<PreparationBudget> {
    let now = Instant::now();
    let remaining = budget.deadline.checked_duration_since(now)?;
    let seed_dur = (remaining / 2).min(max_target_seed);
    if seed_dur.is_zero() {
        return None;
    }
    Some(PreparationBudget {
        cancelled: Arc::clone(&budget.cancelled),
        deadline: now + seed_dur,
    })
}

fn prepare_mutant_replica(
    idx: usize,
    snap_path: &Path,
    canon_target_dir: &Path,
    rel_path: &str,
    mutated_source: &str,
    budget: &PreparationBudget,
) -> Result<(ReplicaTempDir, PathBuf, PathBuf)> {
    prepare_mutant_replica_with_seed_cap(
        idx,
        snap_path,
        canon_target_dir,
        rel_path,
        mutated_source,
        budget,
        MAX_TARGET_SEED_BUDGET,
    )
}

fn prepare_mutant_replica_with_seed_cap(
    idx: usize,
    snap_path: &Path,
    canon_target_dir: &Path,
    rel_path: &str,
    mutated_source: &str,
    budget: &PreparationBudget,
    max_target_seed: Duration,
) -> Result<(ReplicaTempDir, PathBuf, PathBuf)> {
    budget.check()?;
    let tmp = tempfile::Builder::new()
        .prefix(&format!("olem-mutant-{idx}-"))
        .tempdir()
        .context("failed to allocate isolated mutant tempdir")?;
    let base = fs::canonicalize(tmp.path()).unwrap_or_else(|_| tmp.path().to_path_buf());
    let replica_root = base.join("ws");
    let replica_target = base.join("target");
    let tmp = ReplicaTempDir(Some(tmp));

    copy_dir_recursive(snap_path, &replica_root, budget, false)?;
    // A target that cannot be seeded within its dedicated sub-budget degrades cleanly to an
    // empty cold private target while keeping the outer preparation budget alive for `budget.check()?`.
    if canon_target_dir.exists() {
        let seed_res = match target_seed_sub_budget(budget, max_target_seed) {
            Some(seed_budget) => {
                copy_dir_recursive(canon_target_dir, &replica_target, &seed_budget, true)
            }
            None => Err(anyhow::anyhow!("target seed sub-budget exhausted")),
        };
        if seed_res.is_err() {
            crate::make_tree_writable_for_remove(&replica_target);
            let _ = fs::remove_dir_all(&replica_target);
        }
    }
    fs::create_dir_all(&replica_target)?;
    budget.check()?;
    let mutated_file = replica_root.join(rel_path);
    if let Some(parent) = mutated_file.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&mutated_file, mutated_source.as_bytes())
        .with_context(|| format!("failed to write mutated file {}", mutated_file.display()))?;
    // Bump mtime +2s so build systems (Cargo/pytest/Node) never consider the mutated file cached.
    if let Ok(file) = fs::OpenOptions::new().write(true).open(&mutated_file) {
        let future = SystemTime::now() + Duration::from_secs(2);
        let _ = file.set_modified(future);
    }

    Ok((tmp, replica_root, replica_target))
}

fn copy_replica_file(
    src: &Path,
    dst: &Path,
    budget: &PreparationBudget,
    cow_only: bool,
) -> Result<()> {
    budget.check()?;
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        if let (Ok(c_src), Ok(c_dst)) = (
            CString::new(src.as_os_str().as_bytes()),
            CString::new(dst.as_os_str().as_bytes()),
        ) && unsafe { libc::clonefile(c_src.as_ptr(), c_dst.as_ptr(), 0) } == 0
        {
            return budget.check();
        }
    }
    // On macOS a failed clone means a multi-GB byte copy; elsewhere copying is the only way to seed.
    anyhow::ensure!(
        !(cow_only && cfg!(target_os = "macos")),
        "target CoW unavailable; refusing unbounded target copy"
    );
    use std::io::{Read, Write};
    let mut input = fs::File::open(src)?;
    let mut output = fs::File::create(dst)?;
    #[cfg(target_os = "linux")]
    let cloned = {
        use std::os::unix::io::AsRawFd;
        // SAFETY: Valid open file descriptors for Linux FICLONE ioctl.
        unsafe { libc::ioctl(output.as_raw_fd(), libc::FICLONE, input.as_raw_fd()) == 0 }
    };
    #[cfg(not(target_os = "linux"))]
    let cloned = false;
    if !cloned {
        let mut buf = [0u8; 64 * 1024];
        loop {
            budget.check()?;
            let n = input.read(&mut buf)?;
            if n == 0 {
                break;
            }
            output.write_all(&buf[..n])?;
        }
    }
    let meta = input.metadata()?;
    if let Ok(mtime) = meta.modified() {
        output.set_modified(mtime)?;
    }
    fs::set_permissions(dst, meta.permissions())?;
    budget.check()?;
    Ok(())
}

fn copy_dir_recursive(
    src: &Path,
    dst: &Path,
    budget: &PreparationBudget,
    target_seed: bool,
) -> Result<()> {
    budget.check()?;
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        budget.check()?;
        let entry = entry?;
        let name = entry.file_name();
        if name == ".cargo-lock" || (!target_seed && (name == "target" || name == ".git")) {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst.join(&name);
        let ft = entry.file_type()?;
        if ft.is_dir() {
            copy_dir_recursive(&src_path, &dst_path, budget, target_seed)?;
        } else if ft.is_symlink() {
            #[cfg(unix)]
            if let Ok(target) = fs::read_link(&src_path) {
                let _ = std::os::unix::fs::symlink(target, &dst_path);
            }
            #[cfg(windows)]
            if let Ok(target) = fs::read_link(&src_path) {
                let sym_res = if src_path.is_dir() {
                    std::os::windows::fs::symlink_dir(&target, &dst_path)
                } else {
                    std::os::windows::fs::symlink_file(&target, &dst_path)
                };
                if sym_res.is_err() && src_path.is_file() {
                    let _ = copy_replica_file(&src_path, &dst_path, budget, target_seed);
                }
            }
        } else if ft.is_file() {
            copy_replica_file(&src_path, &dst_path, budget, target_seed)?;
        }
    }
    Ok(())
}

fn extract_kill_evidence(combined: &str, exit_code: i32) -> String {
    for line in combined.lines() {
        let t = line.trim();
        if t.contains("panicked at")
            || t.starts_with("assertion")
            || t.contains("... FAILED")
            || t.starts_with("FAILED ")
            || t.starts_with("error[E")
            || t.starts_with("not ok ")
        {
            let clean = redact_secrets(t).0;
            return format!("exit={exit_code} | {}", truncate_chars(&clean, 160));
        }
    }
    format!("killed by baseline test suite (exit={exit_code})")
}

fn collect_mutation_target_files(
    snap_path: &Path,
    changed_files: &[String],
    core_dir_filters: &[String],
) -> Vec<String> {
    let mut files = Vec::new();
    if !changed_files.is_empty() {
        for cf in changed_files {
            let norm = cf.replace('\\', "/").trim_start_matches("./").to_string();
            let full = snap_path.join(&norm);
            if full.is_file()
                && !is_sensitive_path(&full)
                && !is_test_source_path(&norm)
                && supports_mutation_grammar(GrammarId::from_path(&full))
            {
                files.push(norm);
            }
        }
        if !files.is_empty() {
            return files;
        }
    }

    // Fallback: walk snapshot source files (respecting core_dir_filters if specified)
    let mut stack = vec![snap_path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            let name = entry.file_name();
            let name_s = name.to_string_lossy();
            if name_s.starts_with('.')
                || matches!(
                    name_s.as_ref(),
                    "target" | "node_modules" | "tests" | "build" | "dist" | "__pycache__"
                )
            {
                continue;
            }
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file() && !is_sensitive_path(&path) {
                let Ok(rel) = path.strip_prefix(snap_path) else {
                    continue;
                };
                let norm = rel.to_string_lossy().replace('\\', "/");
                if is_test_source_path(&norm)
                    || !supports_mutation_grammar(GrammarId::from_path(&path))
                {
                    continue;
                }
                if !core_dir_filters.is_empty()
                    && !core_dir_filters
                        .iter()
                        .any(|p| norm.starts_with(p) || norm == p.trim_end_matches('/'))
                {
                    continue;
                }
                files.push(norm);
                if files.len() >= 16 {
                    return files;
                }
            }
        }
    }
    files
}

fn is_test_source_path(norm: &str) -> bool {
    let low = norm.to_ascii_lowercase();
    let basename = Path::new(norm)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(norm);
    low.starts_with("tests/")
        || low.contains("/tests/")
        || low.starts_with("src/test/")
        || low.contains("/src/test/")
        || low.ends_with("_test.rs")
        || low.ends_with("_test.go")
        || low.ends_with("_test.py")
        || low.ends_with("_test.c")
        || low.ends_with("_test.cc")
        || low.ends_with("_test.cpp")
        || low.ends_with("_test.cxx")
        || low.ends_with("_unittest.cc")
        || low.ends_with("_unittest.cpp")
        || basename.ends_with("Test.java")
        || basename.ends_with("Tests.java")
        || basename.ends_with("IT.java")
        || (basename.starts_with("Test") && basename.ends_with(".java"))
        || low.ends_with(".test.ts")
        || low.ends_with(".spec.ts")
        || low.ends_with(".test.mts")
        || low.ends_with(".test.cts")
        || low.ends_with(".test.js")
        || low.ends_with(".spec.js")
        || low.ends_with(".test.cjs")
        || low.ends_with(".spec.cjs")
        || low.ends_with(".test.mjs")
        || low.ends_with(".spec.mjs")
        || low.starts_with("test_")
        || low.contains("/test_")
}

fn supports_mutation_grammar(g: GrammarId) -> bool {
    matches!(
        g,
        GrammarId::Rust
            | GrammarId::TypeScript
            | GrammarId::Tsx
            | GrammarId::JavaScript
            | GrammarId::Python
            | GrammarId::Go
            | GrammarId::Java
            | GrammarId::C
            | GrammarId::Cpp
    )
}

fn parse_git_diff_changed_lines(diff_text: &str) -> HashMap<String, Vec<(usize, usize)>> {
    let mut map: HashMap<String, Vec<(usize, usize)>> = HashMap::new();
    let mut cur_file: Option<String> = None;
    for line in diff_text.lines() {
        if let Some(rest) = line.strip_prefix("+++ b/") {
            cur_file = Some(rest.trim().replace('\\', "/"));
        } else if line.starts_with("+++ /dev/null") {
            cur_file = None;
        } else if line.starts_with("@@ ")
            && let Some(ref f) = cur_file
            && let Some(plus_part) = line.split('+').nth(1)
        {
            let span = plus_part.split_whitespace().next().unwrap_or("");
            let (start_s, count_s) = span.split_once(',').unwrap_or((span, "1"));
            if let (Ok(start), Ok(count)) = (start_s.parse::<usize>(), count_s.parse::<usize>())
                && count > 0
                && start > 0
            {
                let end = start.saturating_add(count.saturating_sub(1));
                map.entry(f.clone()).or_default().push((start, end));
            }
        }
    }
    map
}

fn collect_changed_line_ranges(
    canon_root: &Path,
    target_files: &[String],
) -> HashMap<String, Vec<(usize, usize)>> {
    if target_files.is_empty() {
        return HashMap::new();
    }
    let mut cmd = StdCommand::new("git");
    cmd.current_dir(canon_root)
        .args(["diff", "-U0", "--no-color", "HEAD", "--"])
        .args(target_files);
    let Ok(out) = cmd.output() else {
        return HashMap::new();
    };
    if !out.status.success() {
        return HashMap::new();
    }
    parse_git_diff_changed_lines(&String::from_utf8_lossy(&out.stdout))
}

fn is_priority_line(
    priority_lines: &HashMap<String, Vec<(usize, usize)>>,
    rel_path: &str,
    line: usize,
) -> bool {
    priority_lines
        .get(rel_path)
        .is_some_and(|ranges| ranges.iter().any(|&(s, e)| line >= s && line <= e))
}

/// Generates up to `max_mutants` syntax-valid AST mutation candidates across `target_files`,
/// prioritizing lines touched by `priority_lines` and non-equivalent mutation categories.
pub(crate) fn generate_mutants(
    snap_path: &Path,
    target_files: &[String],
    priority_lines: &HashMap<String, Vec<(usize, usize)>>,
    max_mutants: usize,
) -> Vec<MutantCandidate> {
    generate_mutants_with_validator(
        snap_path,
        target_files,
        priority_lines,
        max_mutants,
        |grammar, source| {
            parse_tree(grammar, source).is_some_and(|tree| !tree.root_node().has_error())
        },
    )
}

fn generate_mutants_with_validator(
    snap_path: &Path,
    target_files: &[String],
    priority_lines: &HashMap<String, Vec<(usize, usize)>>,
    max_mutants: usize,
    mut valid: impl FnMut(GrammarId, &str) -> bool,
) -> Vec<MutantCandidate> {
    if max_mutants == 0 {
        return Vec::new();
    }
    let mut sources = HashMap::new();
    let mut groups: BTreeMap<(String, usize), Vec<CandidateEdit>> = BTreeMap::new();
    for rel in target_files {
        let full = snap_path.join(rel);
        let Ok(source) = fs::read_to_string(&full) else {
            continue;
        };
        let grammar = GrammarId::from_path(&full);
        let Some(tree) = parse_tree(grammar, &source) else {
            continue;
        };
        let mut offsets = vec![0];
        offsets.extend(source.match_indices('\n').map(|(i, _)| i + 1));
        let mut raw = Vec::new();
        collect_ast_candidates(tree.root_node(), rel, grammar, &source, false, &mut raw);
        for mut edit in raw {
            edit.line = offsets.partition_point(|&offset| offset <= edit.start_byte);
            groups
                .entry((rel.clone(), edit.line))
                .or_default()
                .push(edit);
        }
        sources.insert(rel.clone(), (grammar, source, offsets));
    }
    let mut buckets: [VecDeque<VecDeque<CandidateEdit>>; 4] =
        std::array::from_fn(|_| VecDeque::new());
    for (_, mut group) in groups {
        group.sort_by_key(|c| category_rank(c.category));
        buckets[category_rank(group[0].category)].push_back(group.into());
    }
    for bucket in &mut buckets {
        bucket
            .make_contiguous()
            .sort_by_key(|g| !is_priority_line(priority_lines, &g[0].rel_path, g[0].line));
    }
    let mut selected = Vec::with_capacity(max_mutants);
    let mut cursor = 0;
    let order = [2, 3, 1];
    while selected.len() < max_mutants {
        let active = (0..3)
            .map(|offset| (cursor + offset) % 3)
            .find(|&i| !buckets[order[i]].is_empty());
        let bucket = if let Some(i) = active {
            cursor = (i + 1) % 3;
            order[i]
        } else if !buckets[0].is_empty() {
            0
        } else {
            break;
        };
        let mut group = buckets[bucket].pop_front().unwrap();
        let edit = group.pop_front().unwrap();
        let (grammar, source, offsets) = &sources[&edit.rel_path];
        let candidate = materialize_candidate(&edit, source, offsets);
        if valid(*grammar, &candidate.mutated_source) {
            selected.push(candidate);
        } else if let Some(next) = group.front() {
            // A syntactically invalid high-priority edit must not suppress another on its line.
            let rank = category_rank(next.category);
            buckets[rank].push_front(group);
        }
    }
    selected
}

fn category_rank(cat: CandidateCategory) -> usize {
    match cat {
        CandidateCategory::EquivalentWitness => 0,
        CandidateCategory::LoopStep => 1,
        CandidateCategory::RelationalBoundary => 2,
        CandidateCategory::ArithOrBool => 3,
    }
}

fn collect_ast_candidates(
    node: Node<'_>,
    rel_path: &str,
    grammar: GrammarId,
    source: &str,
    in_loop: bool,
    out: &mut Vec<CandidateEdit>,
) {
    // Skip Rust `#[cfg(test)] mod ...` and `#[test] fn ...` blocks completely!
    if grammar == GrammarId::Rust && is_rust_test_item(node, source) {
        return;
    }

    let kind = node.kind();
    let now_in_loop = in_loop
        || matches!(
            kind,
            "while_expression"
                | "while_statement"
                | "loop_expression"
                | "for_expression"
                | "for_statement"
        );

    // 1. Loop step mutation (`i += 1` -> `i += 0`, `n -= 1` -> `n -= 0`) -> Timeout witness
    if now_in_loop
        && matches!(
            kind,
            "compound_assignment_expr" | "augmented_assignment" | "augmented_assignment_expression"
        )
        && let Some(cand) = try_loop_step_mutant(node, rel_path, source)
    {
        out.push(cand);
    }

    // 2. Binary expressions: equivalent clamp/identity witnesses, relational boundaries, arith/bool
    if matches!(
        kind,
        "binary_expression" | "binary_operator" | "comparison_operator" | "boolean_operator"
    ) {
        let is_loop_header_cond = node.parent().is_some_and(|p| {
            matches!(p.kind(), "while_expression" | "while_statement")
                || (p.kind() == "parenthesized_expression"
                    && p.parent().is_some_and(|gp| {
                        matches!(gp.kind(), "while_expression" | "while_statement")
                    }))
        });
        if !is_loop_header_cond
            && let Some(cand) = try_binary_mutant(node, rel_path, grammar, source)
        {
            out.push(cand);
        }
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_ast_candidates(child, rel_path, grammar, source, now_in_loop, out);
    }
}

fn is_rust_test_item(node: Node<'_>, source: &str) -> bool {
    if !matches!(node.kind(), "mod_item" | "function_item") {
        return false;
    }
    let mut prev = node.prev_sibling();
    while let Some(sib) = prev {
        if sib.kind() == "attribute_item" {
            let txt = &source[sib.byte_range()];
            if txt.contains("cfg(test)") || txt.contains("#[test]") || txt.contains("::test]") {
                return true;
            }
            prev = sib.prev_sibling();
        } else if sib.kind() == "line_comment" || sib.kind() == "block_comment" {
            prev = sib.prev_sibling();
        } else {
            break;
        }
    }
    false
}

fn try_loop_step_mutant(node: Node<'_>, rel_path: &str, source: &str) -> Option<CandidateEdit> {
    let text = &source[node.byte_range()];
    if !text.contains("+=") && !text.contains("-=") {
        return None;
    }
    // Find right-hand numeric literal child (e.g. `1`, `step`, etc. — focus on non-zero integer literal)
    let rhs = node.child_by_field_name("right").or_else(|| {
        let count = node.child_count();
        (count >= 3).then(|| node.child(count - 1)).flatten()
    })?;
    let rhs_text = source[rhs.byte_range()].trim();
    let parsed: i64 = rhs_text.parse().ok()?;
    if parsed == 0 {
        return None;
    }
    Some(build_candidate(
        rel_path,
        source,
        rhs.start_byte(),
        rhs.end_byte(),
        "0",
        "loop_step_zero",
        CandidateCategory::LoopStep,
        None,
    ))
}

fn is_rust_primitive_int_type_str(s: &str) -> bool {
    matches!(
        s.trim(),
        "i8" | "i16"
            | "i32"
            | "i64"
            | "i128"
            | "isize"
            | "u8"
            | "u16"
            | "u32"
            | "u64"
            | "u128"
            | "usize"
    )
}

fn enclosing_rust_fn_item(node: Node<'_>) -> Option<Node<'_>> {
    let mut cur = node.parent();
    while let Some(n) = cur {
        match n.kind() {
            "function_item" => return Some(n),
            // Conservative on closures: captured or untyped closure params may overload operators
            "closure_expression" => return None,
            _ => cur = n.parent(),
        }
    }
    None
}

fn extract_simple_ident_from_rust_pattern<'a>(pat: Node<'_>, source: &'a str) -> Option<&'a str> {
    match pat.kind() {
        "identifier" => Some(source[pat.byte_range()].trim()),
        "mut_pattern" => {
            let mut cursor = pat.walk();
            for ch in pat.named_children(&mut cursor) {
                if ch.kind() == "identifier" {
                    return Some(source[ch.byte_range()].trim());
                }
            }
            None
        }
        _ => None,
    }
}

fn rust_pattern_mentions_ident(pat: Node<'_>, ident: &str, source: &str) -> bool {
    if pat.kind() == "identifier" {
        return source[pat.byte_range()].trim() == ident;
    }
    let mut cursor = pat.walk();
    for ch in pat.named_children(&mut cursor) {
        if rust_pattern_mentions_ident(ch, ident, source) {
            return true;
        }
    }
    false
}

/// Returns true ONLY when the AST proves `expr` evaluates to a Rust primitive integer type
/// (never a custom struct/newtype/generic that may overload `Add`/`Sub`/`PartialOrd`).
fn is_provably_rust_primitive_int_expr(
    expr: Node<'_>,
    fn_node: Node<'_>,
    source: &str,
    depth: usize,
) -> bool {
    if depth > 4 {
        return false;
    }
    match expr.kind() {
        "parenthesized_expression" => {
            let mut cursor = expr.walk();
            expr.named_children(&mut cursor)
                .next()
                .is_some_and(|inner| {
                    is_provably_rust_primitive_int_expr(inner, fn_node, source, depth + 1)
                })
        }
        "integer_literal" => {
            let txt = source[expr.byte_range()].trim();
            !txt.ends_with("f32") && !txt.ends_with("f64")
        }
        "unary_expression" => {
            let txt = source[expr.byte_range()].trim();
            if !(txt.starts_with('-') || txt.starts_with('!')) {
                return false;
            }
            let mut cursor = expr.walk();
            expr.named_children(&mut cursor)
                .next()
                .is_some_and(|inner| {
                    is_provably_rust_primitive_int_expr(inner, fn_node, source, depth + 1)
                })
        }
        "type_cast_expression" => expr.child_by_field_name("type").is_some_and(|ty| {
            ty.kind() == "primitive_type"
                && is_rust_primitive_int_type_str(&source[ty.byte_range()])
        }),
        "binary_expression" => {
            let Some(op_node) = expr
                .child_by_field_name("operator")
                .or_else(|| (expr.child_count() >= 3).then(|| expr.child(1)).flatten())
            else {
                return false;
            };
            let op = source[op_node.byte_range()].trim();
            if !matches!(
                op,
                "+" | "-" | "*" | "/" | "%" | "&" | "|" | "^" | "<<" | ">>"
            ) {
                return false;
            }
            let Some(l) = expr.child_by_field_name("left").or_else(|| expr.child(0)) else {
                return false;
            };
            let Some(r) = expr.child_by_field_name("right").or_else(|| {
                let c = expr.child_count();
                (c >= 3).then(|| expr.child(c - 1)).flatten()
            }) else {
                return false;
            };
            is_provably_rust_primitive_int_expr(l, fn_node, source, depth + 1)
                && is_provably_rust_primitive_int_expr(r, fn_node, source, depth + 1)
        }
        "identifier" => {
            let ident = source[expr.byte_range()].trim();
            if ident.is_empty() {
                return false;
            }
            let mut bound_as_prim_int = false;

            // 1. Check explicit primitive integer parameter in the enclosing function signature
            if let Some(params) = fn_node.child_by_field_name("parameters") {
                let mut cursor = params.walk();
                for param in params.named_children(&mut cursor) {
                    if param.kind() != "parameter" {
                        continue;
                    }
                    let Some(pat) = param.child_by_field_name("pattern") else {
                        continue;
                    };
                    if extract_simple_ident_from_rust_pattern(pat, source) == Some(ident) {
                        let is_int_ty = param.child_by_field_name("type").is_some_and(|ty| {
                            ty.kind() == "primitive_type"
                                && is_rust_primitive_int_type_str(&source[ty.byte_range()])
                        });
                        if !is_int_ty {
                            return false;
                        }
                        bound_as_prim_int = true;
                    } else if rust_pattern_mentions_ident(pat, ident, source) {
                        // Destructured parameter binding -> conservative reject
                        return false;
                    }
                }
            }

            // 2. Walk enclosing function body for any local `let` / pattern bindings of `ident` before `expr`
            let mut shadowed_by_unknown = false;
            #[allow(clippy::too_many_arguments)]
            fn inspect_body_bindings(
                node: Node<'_>,
                target_start: usize,
                ident: &str,
                fn_node: Node<'_>,
                source: &str,
                depth: usize,
                bound_as_prim_int: &mut bool,
                shadowed_by_unknown: &mut bool,
            ) {
                if *shadowed_by_unknown || node.start_byte() >= target_start {
                    return;
                }
                match node.kind() {
                    "let_declaration" => {
                        if let Some(pat) = node.child_by_field_name("pattern")
                            && rust_pattern_mentions_ident(pat, ident, source)
                        {
                            let simple_ok =
                                extract_simple_ident_from_rust_pattern(pat, source) == Some(ident);
                            let ty_ok = match node.child_by_field_name("type") {
                                Some(ty) => {
                                    ty.kind() == "primitive_type"
                                        && is_rust_primitive_int_type_str(&source[ty.byte_range()])
                                }
                                None => node.child_by_field_name("value").is_some_and(|val| {
                                    is_provably_rust_primitive_int_expr(
                                        val,
                                        fn_node,
                                        source,
                                        depth + 1,
                                    )
                                }),
                            };
                            if simple_ok && ty_ok {
                                *bound_as_prim_int = true;
                            } else {
                                *shadowed_by_unknown = true;
                                return;
                            }
                        }
                    }
                    "for_expression" | "let_condition" => {
                        if let Some(pat) = node.child_by_field_name("pattern")
                            && rust_pattern_mentions_ident(pat, ident, source)
                        {
                            *shadowed_by_unknown = true;
                            return;
                        }
                    }
                    "match_arm" => {
                        if let Some(pat) = node.child_by_field_name("pattern")
                            && rust_pattern_mentions_ident(pat, ident, source)
                        {
                            *shadowed_by_unknown = true;
                            return;
                        }
                    }
                    "closure_expression" => {
                        if let Some(params) = node.child_by_field_name("parameters")
                            && rust_pattern_mentions_ident(params, ident, source)
                        {
                            *shadowed_by_unknown = true;
                            return;
                        }
                    }
                    _ => {}
                }
                let mut cursor = node.walk();
                for ch in node.named_children(&mut cursor) {
                    inspect_body_bindings(
                        ch,
                        target_start,
                        ident,
                        fn_node,
                        source,
                        depth,
                        bound_as_prim_int,
                        shadowed_by_unknown,
                    );
                }
            }

            if let Some(body) = fn_node.child_by_field_name("body") {
                inspect_body_bindings(
                    body,
                    expr.start_byte(),
                    ident,
                    fn_node,
                    source,
                    depth,
                    &mut bound_as_prim_int,
                    &mut shadowed_by_unknown,
                );
            }

            bound_as_prim_int && !shadowed_by_unknown
        }
        _ => false,
    }
}

fn try_binary_mutant(
    node: Node<'_>,
    rel_path: &str,
    grammar: GrammarId,
    source: &str,
) -> Option<CandidateEdit> {
    let left = node.child_by_field_name("left").or_else(|| node.child(0))?;
    let right = node.child_by_field_name("right").or_else(|| {
        let c = node.child_count();
        (c >= 3).then(|| node.child(c - 1)).flatten()
    })?;
    let op_node = node
        .child_by_field_name("operator")
        .or_else(|| (node.child_count() >= 3).then(|| node.child(1)).flatten())?;

    let op = source[op_node.byte_range()].trim();
    let lhs_txt = source[left.byte_range()].trim();
    let rhs_txt = source[right.byte_range()].trim();

    // Only emit static equivalence witnesses when BOTH operands are AST-proven Rust primitive integers!
    // Never rely solely on function return type (`-> i32`), because custom types (`Offset + 0`) can
    // overload `Add`/`Sub`/`PartialOrd` and return `i32` with completely different semantics.
    let rust_fn_opt = (grammar == GrammarId::Rust)
        .then(|| enclosing_rust_fn_item(node))
        .flatten();
    let may_be_equivalent = ((op == "+" || op == "-") && rhs_txt == "0")
        || (matches!(op, "<=" | "<" | ">=" | ">") && is_numeric_literal(rhs_txt));
    let lhs_is_prim_int = may_be_equivalent
        && rust_fn_opt
            .is_some_and(|fn_node| is_provably_rust_primitive_int_expr(left, fn_node, source, 0));
    let rhs_is_prim_int = lhs_is_prim_int
        && rust_fn_opt
            .is_some_and(|fn_node| is_provably_rust_primitive_int_expr(right, fn_node, source, 0));

    // Check Pattern E2: algebraic additive identity (`x + 0` <-> `x - 0`) on proven Rust primitive ints only
    if lhs_is_prim_int && (op == "+" || op == "-") && rhs_txt == "0" {
        let mutated_op = if op == "+" { "-" } else { "+" };
        return Some(build_candidate(
            rel_path,
            source,
            op_node.start_byte(),
            op_node.end_byte(),
            mutated_op,
            "equivalent_additive_zero",
            CandidateCategory::EquivalentWitness,
            Some(format!(
                "Rust primitive-int algebraic identity: `{lhs_txt} + 0` and `{lhs_txt} - 0` produce identical results"
            )),
        ));
    }

    // Check Pattern E1: boundary clamp equivalence (`if x <= K { return K; } x`, etc.) on proven Rust primitive ints only
    if lhs_is_prim_int
        && rhs_is_prim_int
        && matches!(op, "<=" | "<" | ">=" | ">")
        && let Some(proof) = detect_boundary_clamp_equivalence(node, op, lhs_txt, rhs_txt, source)
    {
        let mutated_op = match op {
            "<=" => "<",
            "<" => "<=",
            ">=" => ">",
            ">" => ">=",
            _ => op,
        };
        return Some(build_candidate(
            rel_path,
            source,
            op_node.start_byte(),
            op_node.end_byte(),
            mutated_op,
            "equivalent_boundary_clamp",
            CandidateCategory::EquivalentWitness,
            Some(proof),
        ));
    }

    // Non-equivalent relational boundary mutation
    let rel_mut = match op {
        "<=" => Some("<"),
        ">=" => Some(">"),
        "<" => Some("<="),
        ">" => Some(">="),
        "==" => Some("!="),
        "!=" => Some("=="),
        _ => None,
    };
    if let Some(new_op) = rel_mut {
        return Some(build_candidate(
            rel_path,
            source,
            op_node.start_byte(),
            op_node.end_byte(),
            new_op,
            "relational_boundary",
            CandidateCategory::RelationalBoundary,
            None,
        ));
    }

    // Arithmetic / boolean flip
    let arith_mut = match op {
        "+" => Some("-"),
        "-" => Some("+"),
        "*" => Some("+"),
        "&&" => Some("||"),
        "||" => Some("&&"),
        _ => None,
    };
    if let Some(new_op) = arith_mut {
        return Some(build_candidate(
            rel_path,
            source,
            op_node.start_byte(),
            op_node.end_byte(),
            new_op,
            "arith_or_bool_flip",
            CandidateCategory::ArithOrBool,
            None,
        ));
    }

    None
}

/// Detects clamping guard patterns where `<=` <-> `<` (or `>=` <-> `>`) is provably equivalent at the
/// boundary `lhs == rhs`:
/// - `if x <= K { return K; } x` (or `return x;`)
/// - `if x <= K { K } else { x }`
/// - `if x >= K { x } else { K }`
fn detect_boundary_clamp_equivalence(
    cond_node: Node<'_>,
    op: &str,
    lhs_txt: &str,
    rhs_txt: &str,
    source: &str,
) -> Option<String> {
    if !is_simple_ident(lhs_txt) || !is_numeric_literal(rhs_txt) {
        return None;
    }
    // Walk up at most 2 levels to find enclosing `if_expression` / `if_statement`
    let mut cur = cond_node.parent()?;
    if cur.kind() == "parenthesized_expression" {
        cur = cur.parent()?;
    }
    if !matches!(cur.kind(), "if_expression" | "if_statement") {
        return None;
    }
    let consequence = cur.child_by_field_name("consequence")?;
    let cons_val = extract_single_return_or_expr(&source[consequence.byte_range()])?;

    // Alternative branch via explicit `else` OR immediately following sibling in enclosing block
    // (In tree-sitter-rust, a statement-position `if` is wrapped inside `expression_statement`.)
    let alt_val = if let Some(alt) = cur.child_by_field_name("alternative") {
        let alt_raw = source[alt.byte_range()].trim();
        let alt_body = alt_raw.strip_prefix("else").unwrap_or(alt_raw).trim();
        extract_single_return_or_expr(alt_body)
    } else if let Some(next_sib) = next_non_trivia_sibling(cur).or_else(|| {
        cur.parent()
            .filter(|p| p.kind() == "expression_statement")
            .and_then(next_non_trivia_sibling)
    }) {
        extract_single_return_or_expr(&source[next_sib.byte_range()])
    } else {
        None
    }?;

    let matches_clamp = (matches!(op, "<=" | "<") && cons_val == rhs_txt && alt_val == lhs_txt)
        || (matches!(op, ">=" | ">") && cons_val == lhs_txt && alt_val == rhs_txt)
        || (matches!(op, ">=" | ">") && cons_val == rhs_txt && alt_val == lhs_txt);

    if matches_clamp {
        Some(format!(
            "boundary clamp `{lhs_txt} {op} {rhs_txt}`: when `{lhs_txt} == {rhs_txt}`, both branches yield `{rhs_txt}`"
        ))
    } else {
        None
    }
}

fn next_non_trivia_sibling(node: Node<'_>) -> Option<Node<'_>> {
    let mut sib = node.next_sibling();
    while let Some(s) = sib {
        if !matches!(s.kind(), "line_comment" | "block_comment" | ";") {
            return Some(s);
        }
        sib = s.next_sibling();
    }
    None
}

fn extract_single_return_or_expr(raw: &str) -> Option<String> {
    let inner = raw
        .trim()
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or(raw)
        .trim();
    if inner.contains('\n') && inner.lines().filter(|l| !l.trim().is_empty()).count() > 1 {
        return None;
    }
    let cleaned = inner
        .strip_prefix("return ")
        .unwrap_or(inner)
        .trim()
        .trim_end_matches(';')
        .trim();
    if is_simple_ident(cleaned) || is_numeric_literal(cleaned) {
        Some(cleaned.to_string())
    } else {
        None
    }
}

fn is_simple_ident(s: &str) -> bool {
    !s.is_empty()
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !s.chars().next().unwrap().is_ascii_digit()
}

fn is_numeric_literal(s: &str) -> bool {
    let stripped = s.strip_prefix('-').unwrap_or(s);
    !stripped.is_empty() && stripped.chars().all(|c| c.is_ascii_digit() || c == '_')
}

#[allow(clippy::too_many_arguments)]
fn build_candidate(
    rel_path: &str,
    _source: &str,
    start_byte: usize,
    end_byte: usize,
    replacement: &str,
    operator: &'static str,
    category: CandidateCategory,
    equivalence_proof: Option<String>,
) -> CandidateEdit {
    CandidateEdit {
        rel_path: rel_path.to_string(),
        line: 0,
        start_byte,
        end_byte,
        replacement: replacement.to_string(),
        operator,
        category,
        equivalence_proof,
    }
}

fn materialize_candidate(edit: &CandidateEdit, source: &str, offsets: &[usize]) -> MutantCandidate {
    let mut mutated = String::with_capacity(source.len() + edit.replacement.len());
    mutated.push_str(&source[..edit.start_byte]);
    mutated.push_str(&edit.replacement);
    mutated.push_str(&source[edit.end_byte..]);
    let line = edit.line;
    let rel_path = &edit.rel_path;
    let line_start = offsets[line - 1];
    let orig_line = source[line_start..].lines().next().unwrap_or("");
    let mut_line = mutated[line_start..].lines().next().unwrap_or("");
    let diff = format!(
        "--- a/{rel_path}\n+++ b/{rel_path}\n@@ -{line},1 +{line},1 @@\n-{orig_line}\n+{mut_line}"
    );
    MutantCandidate {
        rel_path: edit.rel_path.clone(),
        line,
        operator: edit.operator,
        mutated_source: mutated,
        diff,
        equivalence_proof: edit.equivalence_proof.clone(),
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(3)).collect();
    out.push_str("...");
    out
}

pub fn format_mutation_summary_line(report: &MutationReport) -> String {
    let rate_str = match report.effective_kill_rate {
        Some(r) => format!("{:.1}%", r * 100.0),
        None => "N/A (zero_effective_samples=true)".to_string(),
    };
    let score_str = match report.mutation_score {
        Some(s) => format!("{:.1}%", s * 100.0),
        None => "N/A".to_string(),
    };
    format!(
        "[Mutation | trigger={} | total={} | effective_samples={} | killed={} | survived={} | timeout={} | infra_err={} | equivalent={} | mutation_score={} | effective_kill_rate={} | replicas={} | {}ms]\n",
        report.triggered_by,
        report.total_mutants,
        report.effective_samples,
        report.killed,
        report.survived,
        report.timeout,
        report.infra_errors,
        report.equivalent_candidates,
        score_str,
        rate_str,
        report.isolated_replicas_used,
        report.duration_ms
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::run_verify;
    use olem_proto::{OlemMode, VerifyRequest, VerifyScope};
    use std::collections::HashSet;
    use tempfile::tempdir;

    #[test]
    fn mutation_materializes_only_requested_samples_and_prioritizes_changed_lines() {
        let dir = tempdir().unwrap();
        let source: String = (0..2000)
            .map(|i| format!("fn f{i}(x:i32)->i32 {{ x + 1 }}\n"))
            .collect();
        fs::write(dir.path().join("large.rs"), source).unwrap();
        let priority = HashMap::from([("large.rs".into(), vec![(2000, 2000)])]);
        let mut validations = 0;
        let selected = generate_mutants_with_validator(
            dir.path(),
            &["large.rs".into()],
            &priority,
            4,
            |grammar, source| {
                validations += 1;
                parse_tree(grammar, source).is_some_and(|t| !t.root_node().has_error())
            },
        );
        assert_eq!(validations, 4);
        assert_eq!(selected.len(), 4);
        assert_eq!(selected[0].line, 2000);
        assert_eq!(
            selected
                .iter()
                .map(|c| c.line)
                .collect::<HashSet<_>>()
                .len(),
            4
        );
    }

    #[test]
    fn invalid_mutation_does_not_suppress_valid_edit_on_same_line() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("a.rs"),
            "fn f(x:i32,y:i32)->i32 { x + y * 2 }\n",
        )
        .unwrap();
        let mut validations = 0;
        let selected = generate_mutants_with_validator(
            dir.path(),
            &["a.rs".into()],
            &HashMap::new(),
            4,
            |_, _| {
                validations += 1;
                validations > 1
            },
        );
        assert_eq!(validations, 2);
        assert_eq!(selected.len(), 1);
        assert!(selected[0].mutated_source.contains("y + 2"));
    }

    #[test]
    fn replica_copy_excludes_workspace_targets_and_never_shares_writable_files() {
        let source = tempdir().unwrap();
        let replica = tempdir().unwrap();
        fs::create_dir_all(source.path().join("nested/target")).unwrap();
        fs::write(source.path().join("nested/target/huge"), "build artifact").unwrap();
        fs::write(source.path().join("input"), "original").unwrap();
        let budget = PreparationBudget {
            cancelled: Arc::new(AtomicBool::new(false)),
            deadline: Instant::now() + Duration::from_secs(3),
        };
        copy_dir_recursive(source.path(), replica.path(), &budget, false).unwrap();
        assert!(!replica.path().join("nested/target").exists());
        fs::write(replica.path().join("input"), "mutant").unwrap();
        assert_eq!(
            fs::read_to_string(source.path().join("input")).unwrap(),
            "original"
        );
    }

    #[test]
    fn replica_target_is_seeded_privately_and_unseedable_target_degrades_to_cold() {
        let snap = tempdir().unwrap();
        fs::write(snap.path().join("lib.rs"), "pub fn f() {}").unwrap();
        let target = tempdir().unwrap();
        fs::write(target.path().join("artifact"), "warm").unwrap();
        fs::write(target.path().join(".cargo-lock"), "").unwrap();
        let budget = || PreparationBudget {
            cancelled: Arc::new(AtomicBool::new(false)),
            deadline: Instant::now() + Duration::from_secs(10),
        };
        let (_tmp, root, seeded) = prepare_mutant_replica(
            0,
            snap.path(),
            target.path(),
            "lib.rs",
            "pub fn g() {}",
            &budget(),
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(root.join("lib.rs")).unwrap(),
            "pub fn g() {}"
        );
        assert_eq!(
            fs::read_to_string(snap.path().join("lib.rs")).unwrap(),
            "pub fn f() {}"
        );
        assert_eq!(fs::read_to_string(seeded.join("artifact")).unwrap(), "warm");
        assert!(!seeded.join(".cargo-lock").exists());
        fs::write(seeded.join("artifact"), "mutant").unwrap();
        assert_eq!(
            fs::read_to_string(target.path().join("artifact")).unwrap(),
            "warm"
        );

        let not_a_dir = target.path().join("artifact");
        let (_tmp, _, cold) =
            prepare_mutant_replica(1, snap.path(), &not_a_dir, "lib.rs", "", &budget()).unwrap();
        assert_eq!(fs::read_dir(&cold).unwrap().count(), 0);
    }

    #[test]
    fn replica_preparation_observes_cancellation_and_total_deadline() {
        let source = tempdir().unwrap();
        let dest = tempdir().unwrap();
        let mut budget = PreparationBudget {
            cancelled: Arc::new(AtomicBool::new(true)),
            deadline: Instant::now() + Duration::from_secs(3),
        };
        assert!(
            copy_dir_recursive(
                source.path(),
                &dest.path().join("cancelled"),
                &budget,
                false
            )
            .is_err()
        );
        assert!(!dest.path().join("cancelled").exists());
        budget.cancelled.store(false, Ordering::Release);
        budget.deadline = Instant::now();
        assert!(
            copy_dir_recursive(source.path(), &dest.path().join("expired"), &budget, false)
                .is_err()
        );
        assert!(!dest.path().join("expired").exists());
    }

    #[tokio::test]
    async fn mutation_testing_classifies_all_four_outcomes_in_parallel_replicas() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\n[package]\nname = \"mut_four_outcomes\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();

        // 4 carefully designed boundary functions exercising ALL 4 outcomes in ONE parallel run:
        // 1. `clamp_non_negative`: `if x <= 0 { return 0; } x` -> `<=` to `<` => EquivalentCandidate
        // 2. `count_steps`: `while i < limit { i += 1; }` -> `+= 1` to `+= 0` => Timeout (>3s)
        // 3. `is_adult`: `age >= 18` tested at boundary 18 & 17 -> `>=` to `>` => Killed
        // 4. `apply_fee`: `amount + 5` only tested with non-negative smoke check (`> 0`) -> `+` to `-` => Survived
        let src = r#"pub fn clamp_non_negative(x: i64) -> i64 {
    if x <= 0 {
        return 0;
    }
    x
}

pub fn count_steps(limit: usize) -> usize {
    let mut i = 0;
    while i < limit {
        i += 1;
    }
    i
}

pub fn is_adult(age: u32) -> bool {
    age >= 18
}

pub fn apply_fee(amount: i64) -> i64 {
    amount + 5
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clamp_boundary_checked() {
        assert_eq!(clamp_non_negative(-5), 0);
        assert_eq!(clamp_non_negative(0), 0);
        assert_eq!(clamp_non_negative(7), 7);
    }

    #[test]
    fn steps_terminates() {
        assert_eq!(count_steps(3), 3);
    }

    #[test]
    fn adult_boundary_checked() {
        assert!(!is_adult(17));
        assert!(is_adult(18));
    }

    #[test]
    fn fee_only_checks_positive_weak_assertion() {
        // Weak test: passes for both `100 + 5 = 105` and `100 - 5 = 95`!
        assert!(apply_fee(100) > 0);
    }
}
"#;
        fs::write(root.join("src/lib.rs"), src).unwrap();
        let orig_hash = blake3::hash(src.as_bytes()).to_hex().to_string();

        let resp = run_verify(
            root,
            &VerifyRequest {
                scope: VerifyScope::Full,
                changed_files: vec!["src/lib.rs".into()],
                mode: Some(OlemMode::Ultra),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();

        assert!(resp.passed, "baseline tests must pass: {}", resp.output);
        let report = resp
            .mutation_report
            .as_ref()
            .expect("ultra mode passing verify must produce mutation_report");

        assert_eq!(report.triggered_by, "ultra_mode");
        assert_eq!(report.total_mutants, 4, "expected 4 mutants: {report:?}");
        assert_eq!(report.isolated_replicas_used, 4);
        assert!(report.timeout_budget_ms >= 3_000);
        assert_eq!(report.killed, 1, "expected 1 Killed: {report:?}");
        assert_eq!(report.survived, 1, "expected 1 Survived: {report:?}");
        assert_eq!(report.timeout, 1, "expected 1 Timeout: {report:?}");
        assert_eq!(
            report.equivalent_candidates, 1,
            "expected 1 EquivalentCandidate: {report:?}"
        );
        // Timeout is reported separately and MUST NOT be counted as Killed (1 killed / 3 effective = 1/3)!
        assert_eq!(report.effective_samples, 3);
        assert!((report.effective_kill_rate.unwrap() - (1.0 / 3.0)).abs() < 1e-6);
        // Standard Stryker/PIT mutation_score counts killed + timeout (2 / 3).
        assert!((report.mutation_score.unwrap() - (2.0 / 3.0)).abs() < 1e-6);

        // Every mutant must preserve unified diff + evidence
        for r in &report.results {
            assert!(r.diff.contains("--- a/src/lib.rs"), "missing diff: {r:?}");
            assert!(!r.evidence.is_empty(), "missing evidence: {r:?}");
        }

        // Original workspace file must remain 100% untouched!
        let after = fs::read_to_string(root.join("src/lib.rs")).unwrap();
        assert_eq!(
            blake3::hash(after.as_bytes()).to_hex().to_string(),
            orig_hash
        );
    }

    #[tokio::test]
    async fn mutation_triggers_automatically_from_olem_config_core_dirs() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join(".olem")).unwrap();
        fs::create_dir_all(root.join("src/core")).unwrap();
        fs::write(
            root.join(".olem/config.toml"),
            "[mutation]\ncore_dirs = [\"src/core\"]\n",
        )
        .unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\n[package]\nname = \"mut_core_dir\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(root.join("src/lib.rs"), "pub mod core;\n").unwrap();
        fs::write(
            root.join("src/core/mod.rs"),
            r#"pub fn threshold(v: i32) -> bool {
    v >= 10
}

#[cfg(test)]
mod tests {
    #[test]
    fn exact_boundary() {
        assert!(!super::threshold(9));
        assert!(super::threshold(10));
    }
}
"#,
        )
        .unwrap();

        // Full mode (not ultra), mutate=false, but changed file is in configured core_dir `src/core`!
        let resp = run_verify(
            root,
            &VerifyRequest {
                scope: VerifyScope::Affected,
                changed_files: vec!["src/core/mod.rs".into()],
                mode: Some(OlemMode::Full),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();

        assert!(resp.passed, "output:\n{}", resp.output);
        let report = resp
            .mutation_report
            .as_ref()
            .expect("core_dirs config should trigger mutation testing");
        assert_eq!(report.triggered_by, "core_dir:src/core");
        assert_eq!(report.killed, 1);
        assert_eq!(report.effective_samples, 1);
        assert!(!report.zero_effective_samples);
        assert!((report.effective_kill_rate.unwrap() - 1.0).abs() < 1e-6);
    }

    #[tokio::test]
    async fn js_additive_zero_mutation_is_counted_survived_and_zero_effective_samples_flagged() {
        // 1. JS `"7" + 0 === "70"` vs `"7" - 0 === 7` MUST be classified as Survived (NOT EquivalentCandidate)!
        if std::process::Command::new("node")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            let dir = tempdir().unwrap();
            let root = dir.path();
            fs::create_dir_all(root.join("src")).unwrap();
            fs::write(
                root.join("package.json"),
                r#"{"name":"review-mutation","version":"1.0.0","scripts":{"test":"node --test"}}"#,
            )
            .unwrap();
            fs::write(
                root.join("src/value.cjs"),
                "module.exports.value = function value(x) { return x + 0; };\n",
            )
            .unwrap();
            fs::write(
                root.join("value.test.cjs"),
                "const { test } = require(\"node:test\"); const assert = require(\"node:assert/strict\");\nconst { value } = require(\"./src/value.cjs\");\ntest(\"has a result\", () => assert.ok(value(\"7\")));\n",
            )
            .unwrap();

            let resp = run_verify(
                root,
                &VerifyRequest {
                    scope: VerifyScope::Full,
                    changed_files: vec!["src/value.cjs".into()],
                    mutate: true,
                    ..Default::default()
                },
                None,
            )
            .await
            .unwrap();
            assert!(resp.passed, "baseline node test must pass: {}", resp.output);
            let rep = resp
                .mutation_report
                .expect("mutation_report must be present");
            assert_eq!(rep.total_mutants, 1);
            assert_eq!(
                rep.survived, 1,
                "JS `x + 0 -> x - 0` must be Survived: {rep:?}"
            );
            assert_eq!(rep.equivalent_candidates, 0);
            assert_eq!(rep.killed, 0);
            assert_eq!(rep.effective_samples, 1);
            assert!(!rep.zero_effective_samples);
            assert_eq!(rep.effective_kill_rate, Some(0.0));
        }

        // 2. When ALL generated mutants are EquivalentCandidate (0 effective samples),
        //    `zero_effective_samples` MUST be true and `effective_kill_rate` MUST be None (NOT 1.0)!
        let dir2 = tempdir().unwrap();
        let r2 = dir2.path();
        fs::create_dir_all(r2.join("src")).unwrap();
        fs::write(
            r2.join("Cargo.toml"),
            "[workspace]\n[package]\nname = \"zero_eff_mut\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            r2.join("src/lib.rs"),
            "pub fn clamp_pos(x: i64) -> i64 {\n    if x <= 0 {\n        return 0;\n    }\n    x\n}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn ok() { assert_eq!(super::clamp_pos(-1), 0); assert_eq!(super::clamp_pos(0), 0); assert_eq!(super::clamp_pos(3), 3); }\n}\n",
        )
        .unwrap();
        let resp2 = run_verify(
            r2,
            &VerifyRequest {
                scope: VerifyScope::Full,
                changed_files: vec!["src/lib.rs".into()],
                mutate: true,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert!(resp2.passed);
        let rep2 = resp2
            .mutation_report
            .expect("mutation_report must be present");
        assert_eq!(rep2.equivalent_candidates, 1);
        assert_eq!(rep2.effective_samples, 0);
        assert!(rep2.zero_effective_samples);
        assert_eq!(rep2.effective_kill_rate, None);
        assert!(resp2.output.contains("zero_effective_samples=true"));
    }

    #[tokio::test]
    async fn rust_overloaded_add_sub_operator_is_counted_survived_not_equivalent() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\n[package]\nname = \"overloaded_op_mut\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(root.join("src/lib.rs"), "pub mod model;\npub mod value;\n").unwrap();
        fs::write(
            root.join("src/model.rs"),
            "pub struct Offset(pub i32);\nimpl std::ops::Add<i32> for Offset { type Output = i32; fn add(self, n: i32) -> i32 { self.0 + n + 1 } }\nimpl std::ops::Sub<i32> for Offset { type Output = i32; fn sub(self, n: i32) -> i32 { self.0 - n } }\n",
        )
        .unwrap();
        fs::write(
            root.join("src/value.rs"),
            "use crate::model::Offset;\npub fn value(x: Offset) -> i32 { x + 0 }\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/test_value.rs"),
            "use overloaded_op_mut::{value::value, model::Offset};\n#[test] fn checkout_nonzero() { assert!(value(Offset(7)) > 0); }\n",
        )
        .unwrap();

        let resp = run_verify(
            root,
            &VerifyRequest {
                scope: VerifyScope::Full,
                changed_files: vec!["src/value.rs".into()],
                mutate: true,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        assert!(resp.passed, "baseline test must pass: {}", resp.output);
        let rep = resp
            .mutation_report
            .expect("mutation_report must be present");
        assert_eq!(rep.total_mutants, 1, "expected 1 mutant: {rep:?}");
        assert_eq!(
            rep.survived, 1,
            "overloaded Offset + 0 -> Offset - 0 must be Survived: {rep:?}"
        );
        assert_eq!(rep.equivalent_candidates, 0);
        assert_eq!(rep.killed, 0);
        assert_eq!(rep.effective_samples, 1);
        assert!(!rep.zero_effective_samples);
        assert_eq!(rep.effective_kill_rate, Some(0.0));
        assert_eq!(rep.mutation_score, Some(0.0));
    }

    #[test]
    fn parse_git_diff_and_prioritize_changed_lines_over_equivalent_witness() {
        let diff = "\
diff --git a/src/calc.rs b/src/calc.rs
--- a/src/calc.rs
+++ b/src/calc.rs
@@ -1,0 +5,2 @@
@@ -10,2 +10,0 @@
@@ -15 +18 @@
";
        let ranges = parse_git_diff_changed_lines(diff);
        assert_eq!(ranges["src/calc.rs"], vec![(5, 6), (18, 18)]);

        let dir = tempfile::tempdir().unwrap();
        let src_dir = dir.path().join("src");
        fs::create_dir_all(&src_dir).unwrap();
        fs::write(
            src_dir.join("calc.rs"),
            "pub fn f(x: i32) -> i32 {\n    let a = if x > 10 { 1 } else { 0 };\n    let b = if x < 0 { 0 } else { x };\n    let c = if x > 20 { 2 } else { 0 };\n    let d = if x > 30 { 3 } else { 0 };\n    a + b + c + d\n}\n",
        )
        .unwrap();
        let mut prio = HashMap::new();
        prio.insert("src/calc.rs".to_string(), vec![(5, 5)]);
        let selected = generate_mutants(dir.path(), &["src/calc.rs".to_string()], &prio, 2);
        assert_eq!(selected.len(), 2);
        assert_eq!(
            selected[0].line, 5,
            "changed diff line 5 must be selected first in its category bucket"
        );
    }

    #[test]
    fn target_seed_sub_budget_timeout_degrades_cleanly_without_failing_outer_budget() {
        let snap = tempdir().unwrap();
        fs::write(snap.path().join("lib.rs"), "pub fn a() -> i32 { 1 }\n").unwrap();
        let target = tempdir().unwrap();
        for i in 0..32 {
            fs::write(target.path().join(format!("obj_{i}.rlib")), vec![0xABu8; 4096]).unwrap();
        }

        // Sub-budget calculation obeys min(max_target_seed, remaining / 2) and shares `cancelled`.
        let outer_cancel = Arc::new(AtomicBool::new(false));
        let outer = PreparationBudget {
            cancelled: Arc::clone(&outer_cancel),
            deadline: Instant::now() + Duration::from_secs(60),
        };
        let sub = target_seed_sub_budget(&outer, MAX_TARGET_SEED_BUDGET).unwrap();
        let sub_rem = sub.deadline.saturating_duration_since(Instant::now());
        assert!(
            sub_rem <= Duration::from_secs(15),
            "sub-budget must be capped at 15s, got {sub_rem:?}"
        );
        let short_outer = PreparationBudget {
            cancelled: Arc::clone(&outer_cancel),
            deadline: Instant::now() + Duration::from_secs(4),
        };
        let short_sub = target_seed_sub_budget(&short_outer, MAX_TARGET_SEED_BUDGET).unwrap();
        let short_rem = short_sub.deadline.saturating_duration_since(Instant::now());
        assert!(
            short_rem <= Duration::from_secs(2) + Duration::from_millis(50),
            "sub-budget must be <= remaining/2, got {short_rem:?}"
        );
        outer_cancel.store(true, Ordering::Release);
        assert!(
            sub.check().is_err(),
            "sub-budget must observe outer cancellation flag"
        );

        // Even when the target-seed sub-budget immediately expires (1ns cap), `prepare_mutant_replica`
        // cleans `&replica_target`, degrades cleanly to an empty cold target, and still passes `budget.check()?`.
        let fresh_outer = PreparationBudget {
            cancelled: Arc::new(AtomicBool::new(false)),
            deadline: Instant::now() + Duration::from_secs(10),
        };
        let (_tmp, root, cold_target) = prepare_mutant_replica_with_seed_cap(
            0,
            snap.path(),
            target.path(),
            "lib.rs",
            "pub fn a() -> i32 { 2 }\n",
            &fresh_outer,
            Duration::from_nanos(1),
        )
        .expect("target-seed sub-budget timeout must degrade to cold target instead of failing prep");
        assert!(cold_target.is_dir());
        assert_eq!(
            fs::read_dir(&cold_target).unwrap().count(),
            0,
            "timed-out target seed must be cleaned to an empty cold target"
        );
        assert_eq!(
            fs::read_to_string(root.join("lib.rs")).unwrap(),
            "pub fn a() -> i32 { 2 }\n"
        );
    }

    #[test]
    fn mutant_cargo_thread_caps_and_unified_budget_are_bounded() {
        let cap = bounded_mutant_parallelism();
        assert!((1..=4).contains(&cap), "cap must be in 1..=4, got {cap}");

        let mut env = BTreeMap::new();
        apply_mutant_cargo_thread_caps(&mut env);
        if std::env::var_os("CARGO_BUILD_JOBS").is_none() {
            assert_eq!(env.get("CARGO_BUILD_JOBS"), Some(&cap.to_string()));
        }
        if std::env::var_os("RUST_TEST_THREADS").is_none() {
            assert_eq!(env.get("RUST_TEST_THREADS"), Some(&cap.to_string()));
        }

        // Caller-supplied overrides in client_env must be preserved untouched.
        let mut custom = BTreeMap::from([
            ("CARGO_BUILD_JOBS".to_string(), "7".to_string()),
            ("RUST_TEST_THREADS".to_string(), "3".to_string()),
        ]);
        apply_mutant_cargo_thread_caps(&mut custom);
        assert_eq!(custom.get("CARGO_BUILD_JOBS").map(String::as_str), Some("7"));
        assert_eq!(custom.get("RUST_TEST_THREADS").map(String::as_str), Some("3"));

        assert_eq!(
            mutant_total_budget(Duration::from_secs(12)),
            MUTANT_PRECOMPILE_TIMEOUT + Duration::from_secs(12)
        );
    }
}
