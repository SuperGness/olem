use anyhow::{Context, Result};
use olem_firewall::redact_secrets;
use olem_graph::{is_sensitive_path, parse_tree};
use olem_proto::encoding::truncate_chars;
use olem_proto::{GrammarId, MutantOutcome, MutantResult, MutationReport, OlemMode, VerifyRequest};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tree_sitter::Node;

use crate::{SandboxSpec, build_sandbox_spec, execute_command_unqueued};

pub const MAX_MUTANTS: usize = 4;
pub(super) const MAX_SAMPLED_FILES: usize = 16;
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
struct CandidateEdit {
    source: Arc<str>,
    rel_path: Arc<str>,
    line: usize,
    start_byte: usize,
    end_byte: usize,
    replacement: &'static str,
    operator: &'static str,
    category: CandidateCategory,
    expr_start: usize,
    expr_end: usize,
    schema_ok: bool,
}

struct FileRestoreGuard<'a> {
    root: &'a Path,
    path: PathBuf,
    permissions: fs::Permissions,
    original: Option<&'a str>,
}

impl<'a> FileRestoreGuard<'a> {
    fn patch(root: &'a Path, rel: &str, original: &'a str, changed: &str) -> Result<Self> {
        let path = root.join(rel);
        let meta = fs::symlink_metadata(&path)?;
        anyhow::ensure!(
            meta.is_file() && fs::read(&path)? == original.as_bytes(),
            "stage=mutation_patch source changed since selection path={path:?}"
        );
        let guard = Self {
            root,
            path,
            permissions: meta.permissions(),
            original: Some(original),
        };
        guard.replace(changed)?;
        Ok(guard)
    }

    fn replace(&self, source: &str) -> Result<()> {
        let dir = self.path.parent().context("missing mutation parent")?;
        anyhow::ensure!(
            crate::is_snapshot_dir(self.root, dir),
            "stage=mutation_write snapshot directory was replaced path={dir:?}"
        );
        olem_proto::write_bytes_atomic(&self.path, source.as_bytes())?;
        fs::set_permissions(&self.path, self.permissions.clone())?;
        Ok(())
    }

    fn restore(&mut self) -> Result<()> {
        if let Some(original) = self.original.take() {
            self.replace(original)
                .with_context(|| format!("stage=mutation_restore path={:?}", self.path))?;
        }
        Ok(())
    }
}

impl Drop for FileRestoreGuard<'_> {
    fn drop(&mut self) {
        if let Err(err) = self.restore() {
            olem_proto::log_daemon_event("error", "mutation_restore_failed", &format!("{err:#}"));
        }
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
    olem_proto::toml_fields::settings(&raw)
        .filter(|&(section, key, _)| {
            key == "mutation_core_dirs"
                || (key == "core_dirs" && matches!(section, "mutation" | "verify.mutation"))
        })
        .flat_map(|(_, _, value)| olem_proto::toml_fields::array_items(value))
        .map(|s| olem_proto::toml_fields::string(s).unwrap_or_else(|| s.to_string()))
        .collect()
}

pub fn resolve_mutation_trigger(
    canon_root: &Path,
    request: &VerifyRequest,
) -> Option<(String, Vec<String>)> {
    trigger_for_files(canon_root, request, &request.changed_files)
}

pub(super) fn trigger_for_files(
    canon_root: &Path,
    request: &VerifyRequest,
    changed_files: &[String],
) -> Option<(String, Vec<String>)> {
    if let Some(enabled) = request.mutate {
        return enabled.then(|| ("explicit_request".into(), Vec::new()));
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
    let matched = if changed_files.is_empty() {
        core_dirs
            .iter()
            .find(|p| canon_root.join(p.trim_end_matches('/')).exists())
    } else {
        changed_files.iter().find_map(|file| {
            let normalized = crate::request_path(canon_root, file);
            let path = normalized.trim_start_matches("./");
            core_dirs.iter().find(|prefix| {
                path.starts_with(prefix.as_str()) || path == prefix.trim_end_matches('/')
            })
        })
    }?;
    Some((
        format!("core_dir:{}", matched.trim_end_matches('/')),
        core_dirs,
    ))
}

pub(super) fn empty_report(triggered_by: String, skipped_reason: Option<String>) -> MutationReport {
    MutationReport {
        triggered_by,
        skipped_reason,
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
        timeout_budget_ms: 0,
        duration_ms: 0,
        results: Vec::new(),
    }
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
        move || -> Result<_> {
            let paths = crate::snapshot_paths(
                &olem_proto::normalize_canon_path(&cr),
                cf.iter(),
                "changed_files",
            )?;
            let paths = crate::snapshot_paths(
                &olem_proto::normalize_canon_path(&sp),
                paths.iter(),
                "changed_files",
            )?;
            let files = collect_mutation_target_files(&sp, &paths, &cd)?;
            let prio = collect_changed_line_ranges(&cr, &files);
            generate_mutants(&sp, &files, &prio)
        }
    })
    .await
    .context("mutation candidate worker panicked")??;

    let mutant_cmds = select_mutant_commands(toolchain, executed_targets);
    let mut report = empty_report(triggered_by, None);
    report.timeout_budget_ms = test_timeout.as_millis() as u64;
    if candidates.is_empty() || mutant_cmds.is_empty() {
        report.duration_ms = started.elapsed().as_millis() as u64;
        report.skipped_reason = Some(if candidates.is_empty() {
            "no eligible mutation sites in the selected files".into()
        } else {
            "no test commands to replay".into()
        });
        return Ok(report);
    }
    report.results.reserve(candidates.len());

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
    )?;
    spec.client_env = client_env.clone();
    crate::python::allow_environment(&mut spec, canon_root, canon_root, executed_targets);
    apply_mutant_cargo_thread_caps(&mut spec.client_env);

    let trials = MutantTrials {
        snapshot: snap_path,
        target: canon_target_dir,
        commands: mutant_cmds,
        timeout: test_timeout,
        sandbox: spec,
    };
    let mut done = vec![None; candidates.len()];
    if allow_schemata {
        trials.run_schemata(&candidates, &mut done).await?;
    }
    for (idx, cand) in candidates.into_iter().enumerate() {
        let (outcome, evidence, duration_ms) = match done[idx].take() {
            Some(r) => r,
            None => {
                let m_start = Instant::now();
                let (outcome, evidence) = trials.run_single(&cand).await;
                (outcome, evidence, m_start.elapsed().as_millis() as u64)
            }
        };
        match outcome {
            MutantOutcome::Killed => report.killed += 1,
            MutantOutcome::Survived => report.survived += 1,
            MutantOutcome::Timeout => report.timeout += 1,
            MutantOutcome::InfraError => report.infra_errors += 1,
            MutantOutcome::EquivalentCandidate => report.equivalent_candidates += 1,
        }
        report.results.push(MutantResult {
            id: format!("M{}", idx + 1),
            diff: cand.diff(),
            path: cand.rel_path.to_string(),
            line: cand.line,
            operator: cand.operator.to_string(),
            outcome,
            evidence,
            duration_ms,
        });
    }

    report.total_mutants = report.results.len();
    report.effective_samples = report.killed + report.survived + report.timeout;
    report.zero_effective_samples = report.effective_samples == 0;
    if report.effective_samples > 0 {
        let count = report.effective_samples as f64;
        report.effective_kill_rate = Some(report.killed as f64 / count);
        report.mutation_score = Some((report.killed + report.timeout) as f64 / count);
    }
    report.isolated_replicas_used = 1;
    report.duration_ms = started.elapsed().as_millis() as u64;
    Ok(report)
}

struct MutantTrials<'a> {
    snapshot: &'a Path,
    target: &'a Path,
    commands: Vec<&'a str>,
    timeout: Duration,
    sandbox: SandboxSpec,
}

impl MutantTrials<'_> {
    async fn run_steps(&self, spec: &SandboxSpec, precompile: bool) -> (MutantOutcome, String) {
        for &cmd in &self.commands {
            let build = precompile.then(|| cargo_precompile_command(cmd)).flatten();
            let steps = build
                .as_deref()
                .map(|pre| (pre, MUTANT_PRECOMPILE_TIMEOUT, true))
                .into_iter()
                .chain([(cmd, self.timeout, false)]);
            for (step, timeout, building) in steps {
                let run =
                    match execute_command_unqueued(spec, step, self.snapshot, self.target, timeout)
                        .await
                    {
                        Ok(run) => run,
                        Err(err) => {
                            let label = if building { "precompile" } else { "mutant" };
                            return (
                                MutantOutcome::InfraError,
                                format!("{label} exec failed: {err:#}"),
                            );
                        }
                    };
                if run.timed_out {
                    return if building {
                        (
                            MutantOutcome::InfraError,
                            "mutant precompile timed out".into(),
                        )
                    } else {
                        (
                            MutantOutcome::Timeout,
                            format!("mutant timed out after {}ms", timeout.as_millis()),
                        )
                    };
                }
                if !run.passed {
                    let output = format!(
                        "{}\n{}",
                        String::from_utf8_lossy(&run.stdout),
                        String::from_utf8_lossy(&run.stderr)
                    );
                    return if let Some(detail) =
                        classify_mutant_startup_infra_error(run.exit_code, &output)
                    {
                        (MutantOutcome::InfraError, detail)
                    } else {
                        (
                            MutantOutcome::Killed,
                            extract_kill_evidence(&output, run.exit_code),
                        )
                    };
                }
            }
        }
        (
            MutantOutcome::Survived,
            "all baseline tests passed against mutated code".into(),
        )
    }

    async fn run_single(&self, cand: &CandidateEdit) -> (MutantOutcome, String) {
        let mut guard = match FileRestoreGuard::patch(
            self.snapshot,
            &cand.rel_path,
            &cand.source,
            &cand.mutated(0..cand.source.len()),
        ) {
            Ok(guard) => guard,
            Err(err) => {
                return (
                    MutantOutcome::InfraError,
                    format!("failed to patch mutant: {err:#}"),
                );
            }
        };
        let result = self.run_steps(&self.sandbox, true).await;
        match guard.restore() {
            Ok(()) => result,
            Err(err) => (MutantOutcome::InfraError, format!("{err:#}")),
        }
    }

    async fn run_schemata(
        &self,
        cands: &[CandidateEdit],
        done: &mut [Option<(MutantOutcome, String, u64)>],
    ) -> Result<()> {
        let eligible = select_schemata_eligible(cands);
        if eligible.len() < 2 {
            return Ok(());
        }
        let mut by_file: BTreeMap<&str, Vec<(u32, &CandidateEdit)>> = BTreeMap::new();
        for i in eligible {
            by_file
                .entry(&cands[i].rel_path)
                .or_default()
                .push((i as u32 + 1, &cands[i]));
        }
        let mut guards = Vec::new();
        let mut active = Vec::new();
        for (rel, picks) in by_file {
            let source = &picks[0].1.source;
            let instrumented = build_schemata_source(source, &picks);
            if parse_tree(GrammarId::Rust, &instrumented).is_none_or(|t| t.root_node().has_error())
            {
                continue;
            }
            if let Ok(guard) = FileRestoreGuard::patch(self.snapshot, rel, source, &instrumented) {
                guards.push(guard);
                active.extend(picks.iter().map(|(id, _)| *id));
            }
        }
        if active.len() >= 2 {
            let mut spec = self.sandbox.clone();
            spec.client_env
                .insert(MUTANT_SELECTOR_ENV.into(), "0".into());
            if self.schemata_baseline_passed(&spec).await {
                for id in active {
                    let started = Instant::now();
                    spec.client_env
                        .insert(MUTANT_SELECTOR_ENV.into(), id.to_string());
                    let (outcome, evidence) = self.run_steps(&spec, false).await;
                    SCHEMATA_MUTANTS_RUN.fetch_add(1, Ordering::Relaxed);
                    done[id as usize - 1] =
                        Some((outcome, evidence, started.elapsed().as_millis() as u64));
                }
            }
        }
        for mut guard in guards {
            guard.restore()?;
        }
        Ok(())
    }

    async fn schemata_baseline_passed(&self, spec: &SandboxSpec) -> bool {
        let builds = self
            .commands
            .iter()
            .filter_map(|s| cargo_precompile_command(s));
        for (sandbox, command) in builds
            .map(|c| (&self.sandbox, c))
            .chain(self.commands.iter().map(|c| (spec, (*c).to_owned())))
        {
            if !matches!(
                execute_command_unqueued(sandbox, &command, self.snapshot, self.target, MUTANT_PRECOMPILE_TIMEOUT).await,
                Ok(run) if run.passed && !run.timed_out
            ) {
                return false;
            }
        }
        true
    }
}

fn select_schemata_eligible(cands: &[CandidateEdit]) -> Vec<usize> {
    let mut idxs: Vec<usize> = (0..cands.len()).filter(|&i| cands[i].schema_ok).collect();
    idxs.sort_by_key(|&i| {
        (
            &cands[i].rel_path,
            cands[i].expr_start,
            std::cmp::Reverse(cands[i].expr_end),
        )
    });
    let mut previous = None;
    idxs.retain(|&i| {
        let c = &cands[i];
        if previous.is_some_and(|(path, end)| path == &c.rel_path && c.expr_start < end) {
            return false;
        }
        previous = Some((&c.rel_path, c.expr_end));
        true
    });
    idxs.sort_unstable();
    idxs
}

fn build_schemata_source(source: &str, picks: &[(u32, &CandidateEdit)]) -> String {
    let mut ordered: Vec<&(u32, &CandidateEdit)> = picks.iter().collect();
    ordered.sort_by_key(|(_, c)| std::cmp::Reverse(c.expr_start));
    let mut out = source.to_string();
    for (id, c) in ordered {
        let orig = &source[c.expr_start..c.expr_end];
        let mutated = c.mutated(c.expr_start..c.expr_end);
        out.replace_range(
            c.expr_start..c.expr_end,
            &format!(
                "({{ static OLEM_MUTANT_SEL: ::std::sync::OnceLock<u32> = ::std::sync::OnceLock::new(); if *OLEM_MUTANT_SEL.get_or_init(|| ::std::env::var(\"{MUTANT_SELECTOR_ENV}\").ok().and_then(|v| v.parse::<u32>().ok()).unwrap_or(0)) == {id} {{ {mutated} }} else {{ {orig} }} }})"
            ),
        );
    }
    out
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

fn select_mutant_commands<'a>(toolchain: &str, targets: &'a [String]) -> Vec<&'a str> {
    let skip_docs = toolchain == "cargo" && targets.iter().any(|c| !c.contains("--doc"));
    targets
        .iter()
        .map(String::as_str)
        .filter(|c| !skip_docs || !c.contains("--doc"))
        .collect()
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
        .map(|line| truncate_chars(&redact_secrets(line).0, 160, "..."))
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
                truncate_chars(&redact_secrets(t).0, 160, "...")
            );
        }
    }
    format!("killed by baseline test suite (exit={exit_code})")
}

pub(super) fn is_source_file(path: &str) -> bool {
    let source = Path::new(path);
    let grammar = GrammarId::from_path(source);
    grammar != GrammarId::Bash
        && !is_test_source_path(path)
        && !is_sensitive_path(source)
        && olem_graph::ts_language(grammar).is_some()
}

fn collect_mutation_target_files(
    snap_path: &Path,
    changed_files: &[String],
    core_dir_filters: &[String],
) -> Result<Vec<String>> {
    // A caller-supplied scope must never expand to unrelated source files
    // when it contains only tests, deletions or unsupported languages.
    if !changed_files.is_empty() {
        return Ok(changed_files
            .iter()
            .map(|cf| cf.trim_start_matches("./"))
            .filter(|norm| is_source_file(norm) && snap_path.join(norm).is_file())
            .map(str::to_owned)
            .collect());
    }
    let mut files = Vec::new();
    let mut stack = vec![snap_path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let mut entries = fs::read_dir(&dir)?.collect::<std::io::Result<Vec<_>>>()?;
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
            let kind = entry.file_type()?;
            if kind.is_dir() {
                stack.push(path);
            } else if kind.is_file()
                && let Ok(rel) = path.strip_prefix(snap_path)
            {
                let norm = olem_proto::git::slash_path(rel);
                if !is_source_file(&norm) {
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
                if files.len() >= MAX_SAMPLED_FILES {
                    return Ok(files);
                }
            }
        }
    }
    Ok(files)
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

fn collect_changed_line_ranges(
    root: &Path,
    target_files: &[String],
) -> HashMap<String, Vec<(usize, usize)>> {
    let mut ranges = HashMap::new();
    if target_files.is_empty() {
        return ranges;
    }
    let mut args = vec![
        "diff",
        "--raw",
        "-z",
        "-U0",
        "--relative",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "HEAD",
        "--",
    ];
    args.extend(target_files.iter().map(String::as_str));
    let Some(diff) = olem_proto::git_readonly(root, &args, None) else {
        // A project without Git history has no changed-line priority.
        return ranges;
    };
    let diff = String::from_utf8_lossy(&diff);
    let Some((raw, patch)) = diff.split_once("\0\0") else {
        return ranges;
    };
    // --raw -z lists literal paths in patch order. A +++ line can be part
    // of the source itself, and Git may quote or omit the displayed prefix.
    let mut records = raw.split('\0');
    let mut patches = patch.split("\ndiff --git ");
    while let Some(header) = records.next() {
        let status = header.rsplit(' ').next().unwrap();
        if status.starts_with(['R', 'C']) {
            records.next(); // The first path is the old name.
        } else if status == "T" {
            patches.next(); // Type changes are emitted as deletion and addition.
        }
        let (Some(path), Some(section)) = (records.next(), patches.next()) else {
            olem_proto::log_daemon_event(
                "warn",
                "mutation_diff",
                "git path and patch counts differ",
            );
            return HashMap::new();
        };
        let lines: Vec<_> = section
            .lines()
            .filter_map(|line| {
                let span = line
                    .strip_prefix("@@ -")?
                    .split_once(" +")?
                    .1
                    .split_once(' ')?
                    .0;
                let (start, count) = span.split_once(',').unwrap_or((span, "1"));
                let start: usize = start.parse().ok()?;
                let count: usize = count.parse().ok()?;
                Some((start, start.checked_add(count.checked_sub(1)?)?))
            })
            .collect();
        if !lines.is_empty() {
            ranges.insert(path.to_owned(), lines);
        }
    }
    ranges
}

fn generate_mutants(
    snap_path: &Path,
    target_files: &[String],
    priority_lines: &HashMap<String, Vec<(usize, usize)>>,
) -> Result<Vec<CandidateEdit>> {
    let mut edits = Vec::new();
    for rel in target_files {
        let full = snap_path.join(rel);
        let source = fs::read_to_string(&full)
            .with_context(|| format!("stage=mutation_read path={rel:?}"))?;
        let grammar = GrammarId::from_path(&full);
        if let Some(tree) = parse_tree(grammar, &source) {
            collect_ast_candidates(tree.root_node(), rel, grammar, &source, &mut edits);
        }
    }
    edits.sort_by(|a, b| {
        (&a.rel_path, a.line, a.category as usize).cmp(&(&b.rel_path, b.line, b.category as usize))
    });
    let mut buckets: [VecDeque<_>; 3] = std::array::from_fn(|_| VecDeque::new());
    for line in edits.chunk_by(|a, b| a.line == b.line && a.rel_path == b.rel_path) {
        buckets[line[0].category as usize].push_back(line);
    }
    for bucket in &mut buckets {
        bucket.make_contiguous().sort_by_key(|line| {
            let edit = &line[0];
            !priority_lines
                .get(edit.rel_path.as_ref())
                .is_some_and(|ranges| {
                    let i = ranges.partition_point(|&(_, end)| end < edit.line);
                    ranges.get(i).is_some_and(|&(start, _)| start <= edit.line)
                })
        });
    }
    let (mut selected, mut cursor, order) = (Vec::with_capacity(MAX_MUTANTS), 0usize, [1, 2, 0]);
    while selected.len() < MAX_MUTANTS {
        let Some(i) = (0..3)
            .map(|off| (cursor + off) % 3)
            .find(|&i| !buckets[order[i]].is_empty())
        else {
            break;
        };
        cursor = (i + 1) % 3;
        let line = buckets[order[i]].pop_front().unwrap();
        let (edit, rest) = line.split_first().unwrap();
        let grammar = GrammarId::from_path(Path::new(edit.rel_path.as_ref()));
        if parse_tree(grammar, &edit.mutated(0..edit.source.len()))
            .is_some_and(|t| !t.root_node().has_error())
        {
            selected.push(edit.clone());
        } else if let Some(next) = rest.first() {
            buckets[next.category as usize].push_front(rest);
        }
    }
    Ok(selected)
}

fn collect_ast_candidates(
    root: Node<'_>,
    rel_path: &str,
    grammar: GrammarId,
    source: &str,
    out: &mut Vec<CandidateEdit>,
) {
    let source = Arc::<str>::from(source);
    let rel_path = Arc::<str>::from(rel_path);
    let rust = grammar == GrammarId::Rust;
    let mut loops = Vec::new();
    let mut blocked_until = 0;
    let mut since_let = out.len();
    olem_graph::outline::walk_preorder(root, |node, depth| {
        let start = node.start_byte();
        let kind = node.kind();
        if rust {
            if is_rust_test_item(node, &source) {
                return false;
            }
            if start >= blocked_until && blocks_schemata(node, &source) {
                blocked_until = node.end_byte();
            }
            // In preorder only enclosing expressions can still contain this let.
            // One let disqualifies them, so each edit is checked at most once.
            if kind.starts_with("let_") {
                for edit in &mut out[since_let..] {
                    if (edit.expr_start..edit.expr_end).contains(&start) {
                        edit.schema_ok = false;
                    }
                }
                since_let = out.len();
            }
        }
        while loops.last().is_some_and(|&(level, _)| level >= depth) {
            loops.pop();
        }
        let (token, expr, mutation) = match kind {
            "while_expression" | "while_statement" | "loop_expression" | "for_expression"
            | "for_statement" => {
                loops.push((depth, kind.starts_with("while")));
                return true;
            }
            "compound_assignment_expr"
            | "augmented_assignment"
            | "augmented_assignment_expression"
                if !loops.is_empty() =>
            {
                let Some(rhs) = loop_step(node, &source) else {
                    return true;
                };
                (
                    rhs,
                    rhs,
                    ("0", "loop_step_zero", CandidateCategory::LoopStep),
                )
            }
            "binary_expression"
            | "binary_operator"
            | "comparison_operator"
            | "boolean_operator"
                if node.child_count() >= 3
                    && !loops
                        .last()
                        .is_some_and(|&(level, is_while)| is_while && level + 1 == depth) =>
            {
                let Some(op) = node
                    .child_by_field_name("operator")
                    .or_else(|| node.child(1))
                else {
                    return true;
                };
                let Some(mutation) = binary_mutation(source[op.byte_range()].trim()) else {
                    return true;
                };
                (op, node, mutation)
            }
            _ => return true,
        };
        let (replacement, operator, category) = mutation;
        out.push(CandidateEdit {
            rel_path: Arc::clone(&rel_path),
            source: Arc::clone(&source),
            line: token.start_position().row + 1,
            start_byte: token.start_byte(),
            end_byte: token.end_byte(),
            replacement,
            operator,
            category,
            expr_start: expr.start_byte(),
            expr_end: expr.end_byte(),
            schema_ok: rust && start >= blocked_until,
        });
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
                if olem_graph::search::is_rust_test_attribute(txt) {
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

fn blocks_schemata(node: Node<'_>, source: &str) -> bool {
    matches!(
        node.kind(),
        "let_chain"
            | "const_item"
            | "static_item"
            | "const_block"
            | "array_type"
            | "enum_variant"
            | "attribute_item"
            | "inner_attribute_item"
            | "const_parameter"
            | "type_arguments"
            | "macro_invocation"
            | "macro_definition"
            | "token_tree"
    ) || (node.kind() == "function_item"
        && node
            .children(&mut node.walk())
            .any(|c| c.kind() == "function_modifiers" && source[c.byte_range()].contains("const")))
}

fn loop_step<'t>(node: Node<'t>, source: &str) -> Option<Node<'t>> {
    if !node
        .children(&mut node.walk())
        .any(|n| matches!(n.kind(), "+=" | "-="))
    {
        return None;
    }
    let rhs = node
        .child_by_field_name("right")
        .or_else(|| node.child(node.child_count() - 1))?;
    (source[rhs.byte_range()].trim().parse::<i64>().ok()? != 0).then_some(rhs)
}

fn binary_mutation(op: &str) -> Option<(&'static str, &'static str, CandidateCategory)> {
    Some(match op {
        "<=" => ("<", "rel_le_to_lt", CandidateCategory::RelationalBoundary),
        ">=" => (">", "rel_ge_to_gt", CandidateCategory::RelationalBoundary),
        "<" => ("<=", "rel_lt_to_le", CandidateCategory::RelationalBoundary),
        ">" => (">=", "rel_gt_to_ge", CandidateCategory::RelationalBoundary),
        "==" => ("!=", "eq_to_ne", CandidateCategory::RelationalBoundary),
        "!=" => ("==", "ne_to_eq", CandidateCategory::RelationalBoundary),
        "===" => (
            "!==",
            "strict_eq_to_ne",
            CandidateCategory::RelationalBoundary,
        ),
        "!==" => (
            "===",
            "strict_ne_to_eq",
            CandidateCategory::RelationalBoundary,
        ),
        "+" => ("-", "arith_add_to_sub", CandidateCategory::ArithOrBool),
        "-" => ("+", "arith_sub_to_add", CandidateCategory::ArithOrBool),
        "*" => ("/", "arith_mul_to_div", CandidateCategory::ArithOrBool),
        "&&" => ("||", "bool_and_to_or", CandidateCategory::ArithOrBool),
        "||" => ("&&", "bool_or_to_and", CandidateCategory::ArithOrBool),
        "and" => ("or", "py_and_to_or", CandidateCategory::ArithOrBool),
        "or" => ("and", "py_or_to_and", CandidateCategory::ArithOrBool),
        _ => return None,
    })
}

impl CandidateEdit {
    fn mutated(&self, range: std::ops::Range<usize>) -> String {
        let mut source = String::with_capacity(range.len() + self.replacement.len());
        source.push_str(&self.source[range.start..self.start_byte]);
        source.push_str(self.replacement);
        source.push_str(&self.source[self.end_byte..range.end]);
        source
    }

    fn diff(&self) -> String {
        let path = &self.rel_path;
        let line = self.line;
        let start = self.source[..self.start_byte]
            .rfind('\n')
            .map_or(0, |i| i + 1);
        let original = self.source[start..].lines().next().unwrap_or("");
        let changed = self.mutated(start..start + original.len());
        format!("--- a/{path}\n+++ b/{path}\n@@ -{line},1 +{line},1 @@\n-{original}\n+{changed}")
    }
}

pub fn format_mutation_summary_line(report: &MutationReport) -> String {
    if let Some(reason) = &report.skipped_reason {
        return format!(
            "[Mutation | trigger={} | skipped: {reason}]\n",
            report.triggered_by
        );
    }
    let warning = if report.survived > 0 && report.killed == 0 {
        "[Warning] Baseline passed, but the tests killed no mutants. Check assertions for the surviving changes.\n"
    } else {
        ""
    };
    let rate = report.effective_kill_rate.map_or_else(
        || "N/A (zero_effective_samples=true)".into(),
        |r| format!("{:.1}%", r * 100.0),
    );
    let score = report
        .mutation_score
        .map_or_else(|| "N/A".into(), |s| format!("{:.1}%", s * 100.0));
    format!(
        "[Mutation | trigger={} | total={} | effective_samples={} | killed={} | survived={} | timeout={} | infra_err={} | equivalent={} | mutation_score={} | effective_kill_rate={} | replicas={} | {}ms]\n{warning}",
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
    fn explicit_mutation_choice_survives_ipc_and_overrides_auto_triggers() {
        let root = tempdir().unwrap();
        for mode in [OlemMode::Ultra, OlemMode::Full] {
            for choice in [None, Some(false), Some(true)] {
                let request = VerifyRequest {
                    mode: Some(mode),
                    changed_files: vec!["src/calc.py".into()],
                    mutation_core_dirs: vec!["src".into()],
                    mutate: choice,
                    ..Default::default()
                };
                let json = serde_json::to_value(&request).unwrap();
                assert_eq!(json.get("mutate").and_then(|v| v.as_bool()), choice);
                let decoded: VerifyRequest = serde_json::from_value(json).unwrap();
                let trigger = resolve_mutation_trigger(root.path(), &decoded);
                let expected = match choice {
                    Some(false) => None,
                    Some(true) => Some("explicit_request"),
                    None if mode == OlemMode::Ultra => Some("ultra_mode"),
                    None => Some("core_dir:src"),
                };
                assert_eq!(trigger.as_ref().map(|t| t.0.as_str()), expected);
            }
        }
    }

    #[test]
    fn scoped_mutation_does_not_fall_back_to_unrelated_sources() {
        let snap = tempdir().unwrap();
        fs::write(snap.path().join("other.py"), "def add(a): return a + 1\n").unwrap();
        fs::write(snap.path().join("test_other.py"), "assert True\n").unwrap();
        fs::write(snap.path().join("README.md"), "# Docs\n").unwrap();
        fs::write(snap.path().join("project.json"), "{}\n").unwrap();
        let paths = [
            "test_other.py".into(),
            "deleted.py".into(),
            "README.md".into(),
            "project.json".into(),
        ];
        assert!(
            collect_mutation_target_files(snap.path(), &paths, &[])
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            collect_mutation_target_files(snap.path(), &[], &[]).unwrap(),
            ["other.py"]
        );
    }

    #[test]
    fn core_directories_preserve_commas_and_hashes_across_lines() {
        let project = tempdir().unwrap();
        fs::create_dir(project.path().join(".olem")).unwrap();
        fs::write(project.path().join(".olem/config.toml"),
            "[verify.mutation]\ncore_dirs = [\n 'src/part,one', # split here\n \"src/order#2\",\n]\n",
        ).unwrap();
        let request = VerifyRequest {
            changed_files: vec!["src/order#2/a.rs".into()],
            ..Default::default()
        };
        assert_eq!(
            resolve_mutation_trigger(project.path(), &request),
            Some((
                "core_dir:src/order#2".into(),
                vec!["src/part,one/".into(), "src/order#2/".into()]
            ))
        );
    }

    #[cfg(unix)]
    #[test]
    fn fallback_mutation_scan_skips_links_to_non_snapshot_sources() {
        let snap = tempdir().unwrap();
        let other = tempdir().unwrap();
        fs::write(other.path().join("lib.rs"), "fn f() -> i32 { 1 + 1 }").unwrap();
        std::os::unix::fs::symlink(other.path(), snap.path().join("src")).unwrap();
        let files = collect_mutation_target_files(snap.path(), &[], &[]).unwrap();
        assert!(files.is_empty(), "unexpected mutation targets: {files:?}");
    }

    #[tokio::test]
    async fn mutation_targets_cannot_leave_the_requested_project() {
        let temp = tempdir().unwrap();
        let root = temp.path().join("project");
        fs::create_dir(&root).unwrap();
        fs::write(temp.path().join("lib.rs"), "fn f() -> i32 { 1 + 1 }").unwrap();
        let result = run_mutation_testing(
            &root,
            &root,
            &root,
            &root.join("target"),
            "none",
            "cargo",
            &[],
            &["../lib.rs".into()],
            &[],
            "test".into(),
            500,
            &BTreeMap::new(),
        )
        .await;
        assert!(result.unwrap_err().to_string().contains("changed_files"));
    }

    #[cfg(unix)]
    #[test]
    fn mutant_restore_does_not_follow_a_replaced_file_link() {
        let snap = tempdir().unwrap();
        let source = snap.path().join("a.rs");
        let other = snap.path().join("b.rs");
        fs::write(&source, "a").unwrap();
        fs::write(&other, "b").unwrap();
        let guard = FileRestoreGuard::patch(snap.path(), "a.rs", "a", "patch").unwrap();
        fs::remove_file(&source).unwrap();
        std::os::unix::fs::symlink(&other, &source).unwrap();
        drop(guard);
        assert_eq!(fs::read_to_string(other).unwrap(), "b");
        assert_eq!(fs::read_to_string(source).unwrap(), "a");
    }

    #[test]
    fn changed_lines_follow_the_index_path_even_when_code_looks_like_a_patch_header() {
        let ws = tempdir().unwrap();
        let root = ws.path();
        let project = root.join("src");
        fs::create_dir(&project).unwrap();
        let path = "分 数.rs";
        let file = project.join(path);
        fs::write(&file, "one\ntwo\nthree\nfour\n").unwrap();
        for args in [
            &["init", "-q"][..],
            &["add", "."],
            &[
                "-c",
                "user.name=Test",
                "-c",
                "user.email=t@example.com",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-qm",
                "base",
            ],
        ] {
            assert!(crate::test_git::run(root, args).success());
        }
        fs::write(file, "one\n++ b/unrelated.rs\nthree\nchanged\n").unwrap();
        assert_eq!(
            collect_changed_line_ranges(&project, &[path.into()]),
            HashMap::from([(path.into(), vec![(2, 2), (4, 4)])])
        );
    }

    #[test]
    fn assignment_comments_do_not_turn_multiplication_into_a_loop_step() {
        let edits = rust_candidates("fn f(mut i: i32) { loop { i *= /* += */ 2; break; } }");
        assert!(edits.is_empty(), "{edits:#?}");
    }

    #[test]
    fn generates_syntax_valid_mutants_and_prioritizes_changed_lines() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("lib.rs"),
            "pub fn calc(x: i32) -> i32 {\n    if x >= 10 { x + 1 } else { x - 1 }\n}\n",
        )
        .unwrap();
        let prio = HashMap::from([("lib.rs".to_string(), vec![(2, 2)])]);
        let cands = generate_mutants(dir.path(), &["lib.rs".into()], &prio).unwrap();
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

    #[test]
    fn rust_mutants_skip_conditional_tests_but_keep_shared_production_code() {
        let source = r#"#[cfg(all(unix, test))]
fn helper(x: i32) -> i32 { x + 1 }
#[tokio::test(flavor = "current_thread")]
async fn check() { let _ = 1 + 1; }
#[cfg(any(test, windows))]
fn production(x: i32) -> i32 { x + 3 }
"#;
        let edits = rust_candidates(source);
        assert!(!edits.is_empty());
        assert!(edits.iter().all(|edit| edit.line == 6));
    }

    #[test]
    fn mutant_diff_preserves_utf8_byte_offsets_and_real_line_breaks() {
        let source = "fn 计算(x: i32) -> i32 {\r\n    let 结果 = x + 1;\r\n    结果\r\n}\r\n";
        let edits = rust_candidates(source);
        let add = edits
            .iter()
            .find(|c| c.operator == "arith_add_to_sub")
            .unwrap();
        assert_eq!(add.line, 2);
        assert_eq!(
            add.diff(),
            "--- a/lib.rs\n+++ b/lib.rs\n@@ -2,1 +2,1 @@\n-    let 结果 = x + 1;\n+    let 结果 = x - 1;"
        );
    }

    #[test]
    fn schemata_source_wraps_each_pick_and_still_parses() {
        let source = "pub fn f(a: i32, b: i32) -> bool {\n    let s = a + b;\n    let t = a * b;\n    s > 3 && t >= 2\n}\n";
        let cands = rust_candidates(source);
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
            let mutated = orig.replacen(&source[c.start_byte..c.end_byte], c.replacement, 1);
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
        let cands = rust_candidates(source);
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
        collect_ast_candidates(
            tree.root_node(),
            "src/calc.php",
            GrammarId::Php,
            source,
            &mut cands,
        );
        assert!(
            cands
                .iter()
                .any(|c| c.operator == "strict_eq_to_ne" && c.replacement == "!=="),
            "expected === -> !== mutant, got: {cands:?}"
        );
        assert!(
            cands.iter().any(|c| c.operator == "loop_step_zero"),
            "expected loop step mutant, got: {cands:?}"
        );
        for c in &cands {
            let mut mutated = String::with_capacity(source.len() + 4);
            mutated.push_str(&source[..c.start_byte]);
            mutated.push_str(c.replacement);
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
