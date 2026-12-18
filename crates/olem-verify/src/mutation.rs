use anyhow::{Context, Result};
use olem_firewall::redact_secrets;
use olem_graph::{is_sensitive_path, parse_tree};
use olem_proto::{GrammarId, MutantOutcome, MutantResult, MutationReport, OlemMode, VerifyRequest};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tree_sitter::Node;

use crate::{SandboxSpec, build_sandbox_spec, execute_command_unqueued};

pub const MAX_MUTANTS: usize = 4;
pub const MIN_MUTANT_TEST_TIMEOUT: Duration = Duration::from_secs(3);
pub const MAX_MUTANT_TEST_TIMEOUT: Duration = Duration::from_secs(30);
pub const MUTANT_PRECOMPILE_TIMEOUT: Duration = Duration::from_secs(60);
pub(crate) const MUTANT_SELECTOR_ENV: &str = "OLEM_MUTANT";

static SCHEMATA_MUTANTS_RUN: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
pub(crate) fn schemata_mutants_run() -> u64 {
    SCHEMATA_MUTANTS_RUN.load(Ordering::Relaxed)
}

fn apply_mutant_cargo_thread_caps(env: &mut BTreeMap<String, String>) {
    let cap = (std::thread::available_parallelism().map_or(2, |n| n.get()) / 2)
        .clamp(1, 4)
        .to_string();
    for key in ["CARGO_BUILD_JOBS", "RUST_TEST_THREADS"] {
        if !env.contains_key(key) && std::env::var_os(key).is_none() {
            env.insert(key.into(), cap.clone());
        }
    }
}

pub fn compute_mutant_test_timeout(baseline_exec_ms: u64) -> Duration {
    Duration::from_millis(
        baseline_exec_ms
            .saturating_mul(3)
            .saturating_add(500)
            .clamp(
                MIN_MUTANT_TEST_TIMEOUT.as_millis() as u64,
                MAX_MUTANT_TEST_TIMEOUT.as_millis() as u64,
            ),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CandidateCategory {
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
    pub start_byte: usize,
    pub end_byte: usize,
    pub replacement: String,
    pub expr_start: usize,
    pub expr_end: usize,
    pub schema_ok: bool,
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
    expr_start: usize,
    expr_end: usize,
    schema_ok: bool,
}

struct FileRestoreGuard {
    path: PathBuf,
    original_bytes: Vec<u8>,
}

impl Drop for FileRestoreGuard {
    fn drop(&mut self) {
        let _ = fs::write(&self.path, &self.original_bytes);
    }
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

fn load_core_dirs_from_olem_config(canon_root: &Path) -> Vec<String> {
    let Ok(raw) = fs::read_to_string(canon_root.join(".olem/config.toml")) else {
        return Vec::new();
    };
    let (mut in_sec, mut out) = (false, Vec::new());
    for line in raw.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(sec) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            in_sec = matches!(sec.trim(), "mutation" | "verify.mutation");
        } else if let Some((k, v)) = trimmed.split_once('=')
            && (k.trim() == "mutation_core_dirs" || (k.trim() == "core_dirs" && in_sec))
            && let (Some(l), Some(r)) = (v.find('['), v.rfind(']'))
        {
            out.extend(
                v[l + 1..r]
                    .split(',')
                    .map(|p| p.trim().trim_matches(['"', '\'']).trim())
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
            );
        }
    }
    out
}

pub fn resolve_mutation_trigger(
    canon_root: &Path,
    request: &VerifyRequest,
) -> Option<(String, Vec<String>)> {
    if request.mutate {
        return Some(("explicit_request".into(), Vec::new()));
    }
    if request.mode == Some(OlemMode::Ultra) {
        return Some(("ultra_mode".into(), Vec::new()));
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
            if let Some(prefix) = core_dirs
                .iter()
                .find(|p| norm.starts_with(p.as_str()) || norm == p.trim_end_matches('/'))
            {
                return Some((
                    format!("core_dir:{}", prefix.trim_end_matches('/')),
                    core_dirs,
                ));
            }
        }
        return None;
    }
    core_dirs
        .iter()
        .find(|p| canon_root.join(p.trim_end_matches('/')).exists())
        .map(|p| {
            (
                format!("core_dir:{}", p.trim_end_matches('/')),
                core_dirs.clone(),
            )
        })
}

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
    client_env: &BTreeMap<String, String>,
) -> Result<MutationReport> {
    let allow_schemata = toolchain == "cargo"
        && !std::env::var("OLEM_DISABLE_MUTANT_SCHEMATA")
            .ok()
            .is_some_and(|v| {
                matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
            });
    run_mutation_testing_inner(
        canon_root,
        common_dir,
        snap_path,
        canon_target_dir,
        cow_backend,
        toolchain,
        executed_targets,
        changed_files,
        core_dir_filters,
        triggered_by,
        baseline_exec_ms,
        client_env,
        allow_schemata,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_mutation_testing_inner(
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
    client_env: &BTreeMap<String, String>,
    allow_schemata: bool,
) -> Result<MutationReport> {
    let started = Instant::now();
    let test_timeout = compute_mutant_test_timeout(baseline_exec_ms);
    let _permit = crate::execution_semaphore().clone().acquire_owned().await?;

    let candidates = olem_proto::spawn_blocking_with_disk_io({
        let (sp, cr, cf, cd) = (
            snap_path.to_path_buf(),
            canon_root.to_path_buf(),
            changed_files.to_vec(),
            core_dir_filters.to_vec(),
        );
        move || {
            let files = collect_mutation_target_files(&sp, &cf, &cd);
            let prio = collect_changed_line_ranges(&cr, &files);
            generate_mutants(&sp, &files, &prio, MAX_MUTANTS)
        }
    })
    .await
    .context("mutation candidate worker panicked")?;

    let mutant_cmds = select_mutant_commands(toolchain, executed_targets);
    if candidates.is_empty() || mutant_cmds.is_empty() {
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

    // Landlock can grant Cargo permission to move artifacts within the target only if it exists.
    fs::create_dir_all(canon_target_dir).with_context(|| {
        format!(
            "failed to create mutation build directory {}",
            canon_target_dir.display()
        )
    })?;
    let mut spec = build_sandbox_spec(
        canon_root,
        common_dir,
        snap_path,
        canon_target_dir,
        cow_backend,
    );
    spec.client_env = client_env.clone();
    apply_mutant_cargo_thread_caps(&mut spec.client_env);

    let mut done: Vec<Option<(MutantOutcome, String, u64)>> = vec![None; candidates.len()];
    let eligible = if allow_schemata {
        select_schemata_eligible(&candidates)
    } else {
        Vec::new()
    };
    if eligible.len() >= 2 {
        run_schemata_phase(
            &spec,
            &candidates,
            &eligible,
            &mutant_cmds,
            snap_path,
            canon_target_dir,
            test_timeout,
            &mut done,
        )
        .await;
    }

    let mut results = Vec::with_capacity(candidates.len());
    for (idx, cand) in candidates.into_iter().enumerate() {
        let (outcome, evidence, duration_ms) = match done[idx].take() {
            Some(r) => r,
            None => {
                let m_start = Instant::now();
                let (outcome, evidence) = run_mutant_legacy(
                    &spec,
                    &cand,
                    &mutant_cmds,
                    snap_path,
                    canon_target_dir,
                    test_timeout,
                )
                .await;
                (outcome, evidence, m_start.elapsed().as_millis() as u64)
            }
        };
        results.push(MutantResult {
            id: format!("M{}", idx + 1),
            path: cand.rel_path,
            line: cand.line,
            operator: cand.operator.to_string(),
            diff: cand.diff,
            outcome,
            evidence,
            duration_ms,
        });
    }

    let count = |o: MutantOutcome| results.iter().filter(|r| r.outcome == o).count();
    let (total_mutants, killed, survived, timeout, equiv, infra) = (
        results.len(),
        count(MutantOutcome::Killed),
        count(MutantOutcome::Survived),
        count(MutantOutcome::Timeout),
        count(MutantOutcome::EquivalentCandidate),
        count(MutantOutcome::InfraError),
    );
    let effective = total_mutants.saturating_sub(equiv + infra);
    Ok(MutationReport {
        triggered_by,
        total_mutants,
        killed,
        survived,
        timeout,
        equivalent_candidates: equiv,
        infra_errors: infra,
        effective_samples: effective,
        zero_effective_samples: effective == 0,
        effective_kill_rate: (effective > 0).then_some(killed as f64 / effective as f64),
        mutation_score: (effective > 0).then_some((killed + timeout) as f64 / effective as f64),
        isolated_replicas_used: 1,
        timeout_budget_ms: test_timeout.as_millis() as u64,
        duration_ms: started.elapsed().as_millis() as u64,
        results,
    })
}

async fn run_mutant_steps(
    spec: &SandboxSpec,
    mutant_cmds: &[String],
    with_precompile: bool,
    snap_path: &Path,
    canon_target_dir: &Path,
    test_timeout: Duration,
) -> (MutantOutcome, String) {
    let mut outcome = MutantOutcome::Survived;
    let mut evidence = "all baseline tests passed against mutated code".to_string();
    'cmds: for cmd_str in mutant_cmds {
        let steps: Vec<(String, Duration, bool)> = cargo_precompile_command(cmd_str)
            .filter(|_| with_precompile)
            .into_iter()
            .map(|pre| (pre, MUTANT_PRECOMPILE_TIMEOUT, true))
            .chain(std::iter::once((cmd_str.clone(), test_timeout, false)))
            .collect();
        for (step_cmd, step_timeout, is_precompile) in steps {
            match execute_command_unqueued(
                spec,
                &step_cmd,
                snap_path,
                canon_target_dir,
                step_timeout,
            )
            .await
            {
                Ok(run) if run.timed_out => {
                    (outcome, evidence) = if is_precompile {
                        (
                            MutantOutcome::InfraError,
                            "mutant precompile timed out".into(),
                        )
                    } else {
                        (
                            MutantOutcome::Timeout,
                            format!("mutant timed out after {}ms", test_timeout.as_millis()),
                        )
                    };
                    break 'cmds;
                }
                Ok(run) if !run.passed => {
                    let combined = format!(
                        "{}\n{}",
                        String::from_utf8_lossy(&run.stdout),
                        String::from_utf8_lossy(&run.stderr)
                    );
                    (outcome, evidence) =
                        if let Some(infra_msg) =
                            classify_mutant_startup_infra_error(run.exit_code, &combined)
                        {
                            (MutantOutcome::InfraError, infra_msg)
                        } else {
                            (
                                MutantOutcome::Killed,
                                extract_kill_evidence(&combined, run.exit_code),
                            )
                        };
                    break 'cmds;
                }
                Err(e) => {
                    let lbl = if is_precompile {
                        "precompile"
                    } else {
                        "mutant"
                    };
                    (outcome, evidence) =
                        (MutantOutcome::InfraError, format!("{lbl} exec failed: {e}"));
                    break 'cmds;
                }
                Ok(_) => {}
            }
        }
    }
    (outcome, evidence)
}

async fn run_mutant_legacy(
    spec: &SandboxSpec,
    cand: &MutantCandidate,
    mutant_cmds: &[String],
    snap_path: &Path,
    canon_target_dir: &Path,
    test_timeout: Duration,
) -> (MutantOutcome, String) {
    let target_file = snap_path.join(&cand.rel_path);
    let original_bytes = match fs::read(&target_file) {
        Ok(b) => b,
        Err(e) => {
            return (
                MutantOutcome::InfraError,
                format!("failed to read snapshot file: {e}"),
            );
        }
    };
    let _restore = FileRestoreGuard {
        path: target_file.clone(),
        original_bytes,
    };
    if let Err(e) = fs::write(&target_file, cand.mutated_source.as_bytes()) {
        return (
            MutantOutcome::InfraError,
            format!("failed to patch mutant: {e}"),
        );
    }
    run_mutant_steps(
        spec,
        mutant_cmds,
        true,
        snap_path,
        canon_target_dir,
        test_timeout,
    )
    .await
}

fn select_schemata_eligible(cands: &[MutantCandidate]) -> Vec<usize> {
    let mut idxs: Vec<usize> = (0..cands.len()).filter(|&i| cands[i].schema_ok).collect();
    idxs.sort_by(|&a, &b| {
        (
            &cands[a].rel_path,
            cands[a].expr_start,
            std::cmp::Reverse(cands[a].expr_end),
        )
            .cmp(&(
                &cands[b].rel_path,
                cands[b].expr_start,
                std::cmp::Reverse(cands[b].expr_end),
            ))
    });
    let mut last_end: HashMap<&str, usize> = HashMap::new();
    let mut accepted = Vec::new();
    for i in idxs {
        let c = &cands[i];
        let end = last_end.entry(c.rel_path.as_str()).or_insert(0);
        if c.expr_start >= *end {
            *end = c.expr_end;
            accepted.push(i);
        }
    }
    accepted.sort_unstable();
    accepted
}

fn build_schemata_source(source: &str, picks: &[(u32, &MutantCandidate)]) -> String {
    let mut ordered: Vec<&(u32, &MutantCandidate)> = picks.iter().collect();
    ordered.sort_by_key(|(_, c)| std::cmp::Reverse(c.expr_start));
    let mut out = source.to_string();
    for (id, c) in ordered {
        let orig = &source[c.expr_start..c.expr_end];
        let mutated = format!(
            "{}{}{}",
            &orig[..c.start_byte - c.expr_start],
            c.replacement,
            &orig[c.end_byte - c.expr_start..]
        );
        out.replace_range(
            c.expr_start..c.expr_end,
            &format!(
                "({{ static OLEM_MUTANT_SEL: ::std::sync::OnceLock<u32> = ::std::sync::OnceLock::new(); if *OLEM_MUTANT_SEL.get_or_init(|| ::std::env::var(\"{MUTANT_SELECTOR_ENV}\").ok().and_then(|v| v.parse::<u32>().ok()).unwrap_or(0)) == {id} {{ {mutated} }} else {{ {orig} }} }})"
            ),
        );
    }
    out
}

#[allow(clippy::too_many_arguments)]
async fn run_schemata_phase(
    spec: &SandboxSpec,
    cands: &[MutantCandidate],
    eligible: &[usize],
    mutant_cmds: &[String],
    snap_path: &Path,
    canon_target_dir: &Path,
    test_timeout: Duration,
    done: &mut [Option<(MutantOutcome, String, u64)>],
) {
    let mut by_file: BTreeMap<&str, Vec<(u32, &MutantCandidate)>> = BTreeMap::new();
    for &i in eligible {
        by_file
            .entry(cands[i].rel_path.as_str())
            .or_default()
            .push((i as u32 + 1, &cands[i]));
    }
    let mut guards = Vec::new();
    let mut active: Vec<u32> = Vec::new();
    for (rel, picks) in &by_file {
        let path = snap_path.join(rel);
        let Ok(original_bytes) = fs::read(&path) else {
            continue;
        };
        let Ok(source) = std::str::from_utf8(&original_bytes) else {
            continue;
        };
        let consistent = picks.iter().all(|(_, c)| {
            c.expr_start <= c.start_byte
                && c.start_byte <= c.end_byte
                && c.end_byte <= c.expr_end
                && c.expr_end <= source.len()
                && [c.expr_start, c.start_byte, c.end_byte, c.expr_end]
                    .iter()
                    .all(|&i| source.is_char_boundary(i))
                && format!(
                    "{}{}{}",
                    &source[..c.start_byte],
                    c.replacement,
                    &source[c.end_byte..]
                ) == c.mutated_source
        });
        if !consistent {
            continue;
        }
        let instrumented = build_schemata_source(source, picks);
        if parse_tree(GrammarId::Rust, &instrumented).is_none_or(|t| t.root_node().has_error()) {
            continue;
        }
        let guard = FileRestoreGuard {
            path: path.clone(),
            original_bytes,
        };
        if fs::write(&path, instrumented.as_bytes()).is_err() {
            drop(guard);
            continue;
        }
        guards.push(guard);
        active.extend(picks.iter().map(|(id, _)| *id));
    }
    if active.len() < 2 {
        return;
    }

    let mut sanity_spec = spec.clone();
    sanity_spec
        .client_env
        .insert(MUTANT_SELECTOR_ENV.into(), "0".into());
    for cmd_str in mutant_cmds {
        if let Some(pre) = cargo_precompile_command(cmd_str)
            && !matches!(
                execute_command_unqueued(spec, &pre, snap_path, canon_target_dir, MUTANT_PRECOMPILE_TIMEOUT).await,
                Ok(run) if run.passed && !run.timed_out
            )
        {
            return;
        }
    }
    for cmd_str in mutant_cmds {
        if !matches!(
            execute_command_unqueued(&sanity_spec, cmd_str, snap_path, canon_target_dir, MUTANT_PRECOMPILE_TIMEOUT).await,
            Ok(run) if run.passed && !run.timed_out
        ) {
            return;
        }
    }

    for id in active {
        let m_start = Instant::now();
        let mut mutant_spec = spec.clone();
        mutant_spec
            .client_env
            .insert(MUTANT_SELECTOR_ENV.into(), id.to_string());
        let (outcome, evidence) = run_mutant_steps(
            &mutant_spec,
            mutant_cmds,
            false,
            snap_path,
            canon_target_dir,
            test_timeout,
        )
        .await;
        SCHEMATA_MUTANTS_RUN.fetch_add(1, Ordering::Relaxed);
        done[id as usize - 1] = Some((outcome, evidence, m_start.elapsed().as_millis() as u64));
    }
    drop(guards);
}

fn cargo_precompile_command(cmd_str: &str) -> Option<String> {
    let t = cmd_str.trim();
    if !t.starts_with("cargo test") || t.contains("--no-run") {
        return None;
    }
    Some(format!(
        "{} --no-run",
        t.split_once(" -- ").map_or(t, |(b, _)| b.trim_end())
    ))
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

fn classify_mutant_startup_infra_error(exit_code: i32, combined: &str) -> Option<String> {
    let startup_match = matches!(exit_code, 126 | 127 | 9009)
        || combined.contains("could not find `Cargo.toml`")
        || combined.contains("Could not read package.json")
        || (combined.contains("ENOENT") && combined.contains("package.json"))
        || combined.contains("go: go.mod file not found")
        || combined.contains("there is no POM in this directory")
        || combined.contains("Could not open input file:")
        || combined.contains("sandbox-exec:")
        || combined.contains("command not found")
        || combined.contains("is not recognized as an internal or external command");
    if !startup_match {
        return None;
    }
    let detail = combined
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(|line| truncate_chars(&redact_secrets(line).0, 160))
        .unwrap_or_else(|| "test runner failed to start".to_string());
    Some(format!(
        "mutant command startup failed (exit={exit_code}): {detail}"
    ))
}

fn extract_kill_evidence(combined: &str, exit_code: i32) -> String {
    for t in combined.lines().map(str::trim) {
        if t.contains("panicked at")
            || t.contains("... FAILED")
            || ["assertion", "FAILED ", "error[E", "not ok "]
                .iter()
                .any(|p| t.starts_with(p))
        {
            return format!(
                "exit={exit_code} | {}",
                truncate_chars(&redact_secrets(t).0, 160)
            );
        }
    }
    format!("killed by baseline test suite (exit={exit_code})")
}

fn collect_mutation_target_files(
    snap_path: &Path,
    changed_files: &[String],
    core_dir_filters: &[String],
) -> Vec<String> {
    let mut files: Vec<String> = changed_files
        .iter()
        .map(|cf| cf.replace('\\', "/").trim_start_matches("./").to_string())
        .filter(|norm| {
            let full = snap_path.join(norm);
            full.is_file()
                && !is_sensitive_path(&full)
                && !is_test_source_path(norm)
                && supports_mutation_grammar(GrammarId::from_path(&full))
        })
        .collect();
    if !files.is_empty() {
        return files;
    }
    let mut stack = vec![snap_path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with('.')
                || matches!(
                    name.as_str(),
                    "target" | "node_modules" | "tests" | "build" | "dist" | "__pycache__"
                )
            {
                continue;
            }
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file()
                && !is_sensitive_path(&path)
                && let Ok(rel) = path.strip_prefix(snap_path)
            {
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
    let base = Path::new(norm)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(norm);
    base.ends_with("Test.java")
        || ["tests/", "src/test/", "test_"]
            .iter()
            .any(|p| low.starts_with(p))
        || ["/tests/", "/src/test/", ".test.", ".spec.", "/test_"]
            .iter()
            .any(|p| low.contains(p))
        || ["_test.rs", "_test.go", "_test.py", "_test.cpp", "_test.gd"]
            .iter()
            .any(|p| low.ends_with(p))
}

fn supports_mutation_grammar(g: GrammarId) -> bool {
    !matches!(g, GrammarId::Bash | GrammarId::PlainText)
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
    olem_proto::configure_no_window_std(&mut cmd, false);
    let Ok(out) = cmd.output() else {
        return HashMap::new();
    };
    if !out.status.success() {
        return HashMap::new();
    }
    let mut map: HashMap<String, Vec<(usize, usize)>> = HashMap::new();
    let mut cur_file: Option<String> = None;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Some(rest) = line.strip_prefix("+++ b/") {
            cur_file = Some(rest.trim().replace('\\', "/"));
        } else if line.starts_with("+++ /dev/null") {
            cur_file = None;
        } else if line.starts_with("@@ ")
            && let Some(ref f) = cur_file
            && let Some(plus) = line.split('+').nth(1)
        {
            let span = plus.split_whitespace().next().unwrap_or("");
            let (s, c) = span.split_once(',').unwrap_or((span, "1"));
            if let (Ok(start), Ok(count)) = (s.parse::<usize>(), c.parse::<usize>())
                && start > 0
                && count > 0
            {
                map.entry(f.clone())
                    .or_default()
                    .push((start, start.saturating_add(count - 1)));
            }
        }
    }
    map
}

pub(crate) fn generate_mutants(
    snap_path: &Path,
    target_files: &[String],
    priority_lines: &HashMap<String, Vec<(usize, usize)>>,
    max_mutants: usize,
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
        collect_ast_candidates(tree.root_node(), rel, grammar, &source, &mut raw);
        for mut edit in raw {
            edit.line = offsets.partition_point(|&off| off <= edit.start_byte);
            groups
                .entry((rel.clone(), edit.line))
                .or_default()
                .push(edit);
        }
        sources.insert(rel.clone(), (grammar, source, offsets));
    }
    let mut buckets: [VecDeque<VecDeque<CandidateEdit>>; 3] =
        std::array::from_fn(|_| VecDeque::new());
    for (_, mut group) in groups {
        group.sort_by_key(|c| c.category as usize);
        buckets[group[0].category as usize].push_back(group.into());
    }
    for bucket in &mut buckets {
        bucket.make_contiguous().sort_by_key(|g| {
            !priority_lines
                .get(&g[0].rel_path)
                .is_some_and(|rs| rs.iter().any(|&(s, e)| g[0].line >= s && g[0].line <= e))
        });
    }
    let (mut selected, mut cursor, order) = (Vec::with_capacity(max_mutants), 0usize, [1, 2, 0]);
    while selected.len() < max_mutants {
        let Some(i) = (0..3)
            .map(|off| (cursor + off) % 3)
            .find(|&i| !buckets[order[i]].is_empty())
        else {
            break;
        };
        cursor = (i + 1) % 3;
        let mut group = buckets[order[i]].pop_front().unwrap();
        let edit = group.pop_front().unwrap();
        let (grammar, source, offsets) = &sources[&edit.rel_path];
        let cand = materialize_candidate(&edit, source, offsets);
        if parse_tree(*grammar, &cand.mutated_source).is_some_and(|t| !t.root_node().has_error()) {
            selected.push(cand);
        } else if let Some(next) = group.front() {
            buckets[next.category as usize].push_front(group);
        }
    }
    selected
}

fn collect_ast_candidates(
    root: Node<'_>,
    rel_path: &str,
    grammar: GrammarId,
    source: &str,
    out: &mut Vec<CandidateEdit>,
) {
    let mut outer_loop = None;
    olem_graph::outline::walk_preorder(root, |node, depth| {
        if outer_loop.is_some_and(|level| level >= depth) {
            outer_loop = None;
        }
        if grammar == GrammarId::Rust && is_rust_test_item(node, source) {
            return false;
        }
        let kind = node.kind();
        if matches!(
            kind,
            "while_expression"
                | "while_statement"
                | "loop_expression"
                | "for_expression"
                | "for_statement"
        ) {
            outer_loop.get_or_insert(depth);
        }
        if outer_loop.is_some()
            && matches!(
                kind,
                "compound_assignment_expr"
                    | "augmented_assignment"
                    | "augmented_assignment_expression"
            )
            && let Some(mut cand) = try_loop_step_mutant(node, rel_path, source)
        {
            cand.schema_ok &= grammar == GrammarId::Rust;
            out.push(cand);
        }
        if matches!(
            kind,
            "binary_expression" | "binary_operator" | "comparison_operator" | "boolean_operator"
        ) && !node
            .parent()
            .is_some_and(|p| matches!(p.kind(), "while_expression" | "while_statement"))
            && let Some(mut cand) = try_binary_mutant(node, rel_path, source)
        {
            cand.schema_ok &= grammar == GrammarId::Rust;
            out.push(cand);
        }
        true
    });
}

fn is_rust_test_item(node: Node<'_>, source: &str) -> bool {
    if !matches!(node.kind(), "mod_item" | "function_item") {
        return false;
    }
    let mut prev = node.prev_sibling();
    while let Some(sib) = prev {
        match sib.kind() {
            "attribute_item" => {
                let txt = &source[sib.byte_range()];
                if txt.contains("cfg(test)") || txt.contains("#[test]") || txt.contains("::test]") {
                    return true;
                }
            }
            "line_comment" | "block_comment" => {}
            _ => break,
        }
        prev = sib.prev_sibling();
    }
    false
}

fn rust_schema_ok(wrapped: Node<'_>, source: &str) -> bool {
    const BLOCKED: [&str; 13] = [
        "let_chain",
        "const_item",
        "static_item",
        "const_block",
        "array_type",
        "enum_variant",
        "attribute_item",
        "inner_attribute_item",
        "const_parameter",
        "type_arguments",
        "macro_invocation",
        "macro_definition",
        "token_tree",
    ];
    let mut ancestor = wrapped.parent();
    while let Some(n) = ancestor {
        let kind = n.kind();
        if BLOCKED.contains(&kind)
            || (kind == "function_item"
                && (0..n.child_count()).filter_map(|i| n.child(i)).any(|c| {
                    c.kind() == "function_modifiers" && source[c.byte_range()].contains("const")
                }))
        {
            return false;
        }
        ancestor = n.parent();
    }
    let mut has_let = false;
    olem_graph::outline::walk_preorder(wrapped, |node, _| {
        has_let |= node.kind().starts_with("let_");
        !has_let
    });
    !has_let
}

fn try_loop_step_mutant(node: Node<'_>, rel_path: &str, source: &str) -> Option<CandidateEdit> {
    let text = &source[node.byte_range()];
    if !text.contains("+=") && !text.contains("-=") {
        return None;
    }
    let rhs = node.child_by_field_name("right").or_else(|| {
        (node.child_count() >= 3)
            .then(|| node.child(node.child_count() - 1))
            .flatten()
    })?;
    if source[rhs.byte_range()].trim().parse::<i64>().ok()? == 0 {
        return None;
    }
    Some(CandidateEdit {
        rel_path: rel_path.into(),
        line: 0,
        start_byte: rhs.start_byte(),
        end_byte: rhs.end_byte(),
        replacement: "0".into(),
        operator: "loop_step_zero",
        category: CandidateCategory::LoopStep,
        expr_start: rhs.start_byte(),
        expr_end: rhs.end_byte(),
        schema_ok: rust_schema_ok(rhs, source),
    })
}

fn try_binary_mutant(node: Node<'_>, rel_path: &str, source: &str) -> Option<CandidateEdit> {
    if node.child_count() < 3 {
        return None;
    }
    let op_node = node
        .child_by_field_name("operator")
        .or_else(|| node.child(1))?;
    let (rep, label, cat) = match source[op_node.byte_range()].trim() {
        "<=" => ("<", "rel_le_to_lt", CandidateCategory::RelationalBoundary),
        ">=" => (">", "rel_ge_to_gt", CandidateCategory::RelationalBoundary),
        "<" => ("<=", "rel_lt_to_le", CandidateCategory::RelationalBoundary),
        ">" => (">=", "rel_gt_to_ge", CandidateCategory::RelationalBoundary),
        "==" => ("!=", "eq_to_ne", CandidateCategory::RelationalBoundary),
        "!=" => ("==", "ne_to_eq", CandidateCategory::RelationalBoundary),
        "===" => ("!==", "strict_eq_to_ne", CandidateCategory::RelationalBoundary),
        "!==" => ("===", "strict_ne_to_eq", CandidateCategory::RelationalBoundary),
        "+" => ("-", "arith_add_to_sub", CandidateCategory::ArithOrBool),
        "-" => ("+", "arith_sub_to_add", CandidateCategory::ArithOrBool),
        "*" => ("/", "arith_mul_to_div", CandidateCategory::ArithOrBool),
        "&&" => ("||", "bool_and_to_or", CandidateCategory::ArithOrBool),
        "||" => ("&&", "bool_or_to_and", CandidateCategory::ArithOrBool),
        "and" => ("or", "py_and_to_or", CandidateCategory::ArithOrBool),
        "or" => ("and", "py_or_to_and", CandidateCategory::ArithOrBool),
        _ => return None,
    };
    Some(CandidateEdit {
        rel_path: rel_path.into(),
        line: 0,
        start_byte: op_node.start_byte(),
        end_byte: op_node.end_byte(),
        replacement: rep.into(),
        operator: label,
        category: cat,
        expr_start: node.start_byte(),
        expr_end: node.end_byte(),
        schema_ok: rust_schema_ok(node, source),
    })
}

fn materialize_candidate(edit: &CandidateEdit, source: &str, offsets: &[usize]) -> MutantCandidate {
    let mut mutated = String::with_capacity(source.len() + edit.replacement.len());
    mutated.push_str(&source[..edit.start_byte]);
    mutated.push_str(&edit.replacement);
    mutated.push_str(&source[edit.end_byte..]);
    let (line, rel_path, ls) = (edit.line, &edit.rel_path, offsets[edit.line - 1]);
    let orig = source[ls..].lines().next().unwrap_or("");
    let mut_l = mutated[ls..].lines().next().unwrap_or("");
    let diff =
        format!("--- a/{rel_path}\n+++ b/{rel_path}\n@@ -{line},1 +{line},1 @@\n-{orig}\n+{mut_l}");
    MutantCandidate {
        rel_path: edit.rel_path.clone(),
        line,
        operator: edit.operator,
        mutated_source: mutated,
        diff,
        start_byte: edit.start_byte,
        end_byte: edit.end_byte,
        replacement: edit.replacement.clone(),
        expr_start: edit.expr_start,
        expr_end: edit.expr_end,
        schema_ok: edit.schema_ok,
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
    let rate = report.effective_kill_rate.map_or_else(
        || "N/A (zero_effective_samples=true)".into(),
        |r| format!("{:.1}%", r * 100.0),
    );
    let score = report
        .mutation_score
        .map_or_else(|| "N/A".into(), |s| format!("{:.1}%", s * 100.0));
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
        score,
        rate,
        report.isolated_replicas_used,
        report.duration_ms
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn generates_syntax_valid_mutants_and_prioritizes_changed_lines() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("lib.rs"),
            "pub fn calc(x: i32) -> i32 {\n    if x >= 10 { x + 1 } else { x - 1 }\n}\n",
        )
        .unwrap();
        let prio = HashMap::from([("lib.rs".to_string(), vec![(2, 2)])]);
        let cands = generate_mutants(dir.path(), &["lib.rs".into()], &prio, MAX_MUTANTS);
        assert!(
            !cands.is_empty() && cands.len() <= MAX_MUTANTS && cands.iter().all(|c| c.line == 2)
        );
        let source = "fn f(mut i: i32) { loop { loop { i += 1; break; } i += 2; break; } i += 3; }";
        let tree = parse_tree(GrammarId::Rust, source).unwrap();
        let mut edits = Vec::new();
        collect_ast_candidates(
            tree.root_node(),
            "lib.rs",
            GrammarId::Rust,
            source,
            &mut edits,
        );
        let steps: Vec<_> = edits
            .iter()
            .filter(|e| e.operator == "loop_step_zero")
            .map(|e| &source[e.start_byte..e.end_byte])
            .collect();
        assert_eq!(steps, ["1", "2"]);
    }

    fn rust_candidates(source: &str) -> Vec<CandidateEdit> {
        let tree = parse_tree(GrammarId::Rust, source).unwrap();
        let mut edits = Vec::new();
        collect_ast_candidates(
            tree.root_node(),
            "lib.rs",
            GrammarId::Rust,
            source,
            &mut edits,
        );
        edits
    }

    fn materialized(source: &str, edits: &[CandidateEdit]) -> Vec<MutantCandidate> {
        let mut offsets = vec![0];
        offsets.extend(source.match_indices('\n').map(|(i, _)| i + 1));
        edits
            .iter()
            .map(|e| {
                let mut e = CandidateEdit {
                    rel_path: e.rel_path.clone(),
                    replacement: e.replacement.clone(),
                    ..*e
                };
                e.line = offsets.partition_point(|&off| off <= e.start_byte);
                materialize_candidate(&e, source, &offsets)
            })
            .collect()
    }

    #[test]
    fn schemata_source_wraps_each_pick_and_still_parses() {
        let source = "pub fn f(a: i32, b: i32) -> bool {\n    let s = a + b;\n    let t = a * b;\n    s > 3 && t >= 2\n}\n";
        let cands = materialized(source, &rust_candidates(source));
        let pick = |op: &str| cands.iter().find(|c| c.operator == op).unwrap();
        let picks = [
            (1, pick("arith_add_to_sub")),
            (2, pick("arith_mul_to_div")),
            (3, pick("rel_gt_to_ge")),
        ];
        let out = build_schemata_source(source, &picks);
        assert!(
            !parse_tree(GrammarId::Rust, &out)
                .unwrap()
                .root_node()
                .has_error()
        );
        for (id, c) in picks {
            assert!(out.contains(&format!("== {id} {{ ")), "{out}");
            assert!(out.contains(&source[c.expr_start..c.expr_end]));
            let orig = &source[c.expr_start..c.expr_end];
            let mutated = orig.replacen(&source[c.start_byte..c.end_byte], &c.replacement, 1);
            assert!(out.contains(&format!("{{ {mutated} }}")), "{out}");
        }
    }

    #[test]
    fn schema_ok_rejects_const_contexts_and_let_chains_and_overlaps_are_demoted() {
        let ok_of = |src: &str, op: &str| {
            let e = rust_candidates(src);
            e.iter()
                .find(|e| e.operator == op)
                .unwrap_or_else(|| {
                    panic!(
                        "{op} not found in {src}: {:?}",
                        e.iter().map(|e| e.operator).collect::<Vec<_>>()
                    )
                })
                .schema_ok
        };
        assert!(ok_of(
            "fn f(a: i32, b: i32) -> i32 { a + b }",
            "arith_add_to_sub"
        ));
        assert!(!ok_of(
            "const fn f(a: i32, b: i32) -> i32 { a + b }",
            "arith_add_to_sub"
        ));
        assert!(!ok_of("const X: i32 = 1 + 2;", "arith_add_to_sub"));
        assert!(!ok_of(
            "fn f(y: Option<i32>, a: i32, b: i32) { if let Some(_x) = y && a < b { } }",
            "rel_lt_to_le"
        ));

        let source =
            "pub fn f(a: i32, b: i32, c: i32) -> bool {\n    a +\n        b\n        < c\n}\n";
        let cands = materialized(source, &rust_candidates(source));
        assert_eq!(cands.len(), 2);
        assert!(cands.iter().all(|c| c.schema_ok));
        assert_eq!(select_schemata_eligible(&cands).len(), 1);
    }

    const SCHEMATA_FIXTURE: &str = "pub fn clamp_add(a: i32, b: i32, max: i32) -> i32 {\n    let sum = a + b;\n    if sum > max { max } else { sum }\n}\npub fn is_adult(age: u32) -> bool {\n    age >= 18\n}\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn adds() { assert_eq!(clamp_add(2, 3, 100), 5); }\n    #[test]\n    fn adult() { assert!(is_adult(30)); assert!(!is_adult(3)); }\n}\n";

    static SCHEMATA_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    async fn run_fixture(lib_rs: &str, allow_schemata: bool) -> (MutationReport, u64, String) {
        let ws = tempdir().unwrap();
        let root = fs::canonicalize(ws.path()).unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"schemata_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(root.join("src/lib.rs"), lib_rs).unwrap();
        let before = schemata_mutants_run();
        let report = run_mutation_testing_inner(
            &root,
            &root,
            &root,
            &root.join("target"),
            "none",
            "cargo",
            &["cargo test".to_string()],
            &["src/lib.rs".to_string()],
            &[],
            "test".into(),
            5_000,
            &BTreeMap::new(),
            allow_schemata,
        )
        .await
        .unwrap();
        let after = fs::read_to_string(root.join("src/lib.rs")).unwrap();
        (report, schemata_mutants_run() - before, after)
    }

    fn signature(report: &MutationReport) -> Vec<(String, usize, MutantOutcome)> {
        report
            .results
            .iter()
            .map(|r| (r.operator.clone(), r.line, r.outcome))
            .collect()
    }

    #[tokio::test]
    async fn schemata_build_matches_per_mutant_outcomes() {
        let _serial = SCHEMATA_TEST_LOCK.lock().await;
        let (fast, fast_hits, fast_src) = run_fixture(SCHEMATA_FIXTURE, true).await;
        let (slow, slow_hits, slow_src) = run_fixture(SCHEMATA_FIXTURE, false).await;
        eprintln!(
            "schemata={}ms legacy={}ms",
            fast.duration_ms, slow.duration_ms
        );
        assert_eq!(signature(&fast), signature(&slow), "{fast:#?}\n{slow:#?}");
        let outcome_of = |op: &str| {
            fast.results
                .iter()
                .find(|r| r.operator == op)
                .unwrap_or_else(|| panic!("{op} missing: {fast:#?}"))
                .outcome
        };
        assert_eq!(outcome_of("arith_add_to_sub"), MutantOutcome::Killed);
        assert_eq!(outcome_of("rel_gt_to_ge"), MutantOutcome::Survived);
        assert_eq!(outcome_of("rel_ge_to_gt"), MutantOutcome::Survived);
        assert_eq!((fast_hits, slow_hits), (3, 0));
        assert_eq!(
            (fast_src.as_str(), slow_src.as_str()),
            (SCHEMATA_FIXTURE, SCHEMATA_FIXTURE)
        );
    }

    #[tokio::test]
    async fn uncompilable_instrumented_build_falls_back_to_per_mutant_runs() {
        let _serial = SCHEMATA_TEST_LOCK.lock().await;
        let src = format!("#![no_std]\n{SCHEMATA_FIXTURE}");
        let (fast, fast_hits, fast_src) = run_fixture(&src, true).await;
        let (slow, _, _) = run_fixture(&src, false).await;
        assert_eq!(fast_hits, 0, "{fast:#?}");
        assert_eq!(signature(&fast), signature(&slow));
        assert_eq!(fast.results.len(), 3);
        assert_eq!(fast_src, src);
    }

    #[tokio::test]
    async fn missing_manifest_and_unlaunchable_command_report_infra_error_instead_of_killed() {
        let ws = tempdir().unwrap();
        let root = fs::canonicalize(ws.path()).unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        // Deliberately NO Cargo.toml in `root`.
        fs::write(
            root.join("src/lib.rs"),
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
        )
        .unwrap();

        let no_manifest = run_mutation_testing_inner(
            &root,
            &root,
            &root,
            &root.join("target"),
            "none",
            "cargo",
            &["cargo test".to_string()],
            &["src/lib.rs".to_string()],
            &[],
            "test".into(),
            5_000,
            &BTreeMap::new(),
            false,
        )
        .await
        .unwrap();
        assert!(no_manifest.total_mutants > 0, "{no_manifest:#?}");
        assert_eq!(
            no_manifest.killed, 0,
            "missing Cargo.toml must NOT be counted as killed: {no_manifest:#?}"
        );
        assert_eq!(no_manifest.infra_errors, no_manifest.total_mutants);
        assert_eq!(no_manifest.effective_samples, 0);
        assert_eq!(no_manifest.effective_kill_rate, None);

        let missing_bin = run_mutation_testing_inner(
            &root,
            &root,
            &root,
            &root.join("target"),
            "none",
            "cargo",
            &["definitely_missing_olem_runner_xyz_999".to_string()],
            &["src/lib.rs".to_string()],
            &[],
            "test".into(),
            5_000,
            &BTreeMap::new(),
            false,
        )
        .await
        .unwrap();
        assert!(missing_bin.total_mutants > 0, "{missing_bin:#?}");
        assert_eq!(
            missing_bin.killed, 0,
            "command-not-found must NOT be counted as killed: {missing_bin:#?}"
        );
        assert_eq!(missing_bin.infra_errors, missing_bin.total_mutants);
        assert_eq!(missing_bin.effective_kill_rate, None);
    }

    #[test]
    fn generates_syntax_valid_php_mutants_including_strict_equality_and_loop_step() {
        let source = r#"<?php
function countMatching(array $xs, int $target): int {
    $hits = 0;
    $i = 0;
    while ($i < count($xs)) {
        if ($xs[$i] === $target) {
            $hits += 1;
        }
        $i += 1;
    }
    return $hits;
}
"#;
        let tree = parse_tree(GrammarId::Php, source).expect("parse PHP");
        let mut cands = Vec::new();
        collect_ast_candidates(tree.root_node(), "src/calc.php", GrammarId::Php, source, &mut cands);
        assert!(
            cands.iter().any(|c| c.operator == "strict_eq_to_ne" && c.replacement == "!=="),
            "expected === -> !== mutant, got: {cands:?}"
        );
        assert!(
            cands.iter().any(|c| c.operator == "loop_step_zero"),
            "expected loop step mutant, got: {cands:?}"
        );
        for c in &cands {
            let mut mutated = String::with_capacity(source.len() + 4);
            mutated.push_str(&source[..c.start_byte]);
            mutated.push_str(&c.replacement);
            mutated.push_str(&source[c.end_byte..]);
            let reparsed = parse_tree(GrammarId::Php, &mutated).unwrap();
            assert!(
                !reparsed.root_node().has_error(),
                "PHP mutant {} produced syntax error:\n{mutated}",
                c.operator
            );
        }
    }
}
