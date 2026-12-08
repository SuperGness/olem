use anyhow::{Context, Result};
use olem_firewall::redact_secrets;
use olem_graph::{is_sensitive_path, parse_tree};
use olem_proto::{GrammarId, MutantOutcome, MutantResult, MutationReport, OlemMode, VerifyRequest};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::time::{Duration, Instant, SystemTime};
use tempfile::TempDir;
use tokio::task::JoinSet;
use tree_sitter::Node;

use crate::{build_sandbox_spec, clone_or_copy_file, execute_command_with_limits};

pub const MAX_MUTANTS: usize = 4;
pub const MIN_MUTANT_TEST_TIMEOUT: Duration = Duration::from_secs(3);
pub const MAX_MUTANT_TEST_TIMEOUT: Duration = Duration::from_secs(30);
pub const MUTANT_PRECOMPILE_TIMEOUT: Duration = Duration::from_secs(60);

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
    category: CandidateCategory,
    pub mutated_source: String,
    pub diff: String,
    pub equivalence_proof: Option<String>,
}

/// Determines whether M4-02 mutation testing should run for a passing verification,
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
    let target_files = collect_mutation_target_files(snap_path, changed_files, core_dir_filters);
    let priority_lines = collect_changed_line_ranges(canon_root, &target_files);
    let candidates = generate_mutants(snap_path, &target_files, &priority_lines, MAX_MUTANTS);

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
    let prep = tokio::task::spawn_blocking({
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
            )
        }
    })
    .await;

    let (replica_tmp, replica_root, replica_target) = match prep {
        Ok(Ok(tuple)) => tuple,
        Ok(Err(e)) => {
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
        Err(e) => {
            return MutantResult {
                id: mutant_id,
                path: cand.rel_path,
                line: cand.line,
                operator: cand.operator.to_string(),
                outcome: MutantOutcome::InfraError,
                diff: cand.diff,
                evidence: format!("replica worker panic: {e}"),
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

    // Phase A: Pre-compile Cargo test targets (`--no-run`) BEFORE starting the test execution timer (#17)
    for cmd_str in cmds {
        if let Some(compile_cmd) = cargo_precompile_command(cmd_str) {
            match execute_command_with_limits(
                &spec,
                &compile_cmd,
                &replica_root,
                &replica_target,
                MUTANT_PRECOMPILE_TIMEOUT,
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
        let Some(remaining) = test_timeout.checked_sub(elapsed) else {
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

        match execute_command_with_limits(&spec, cmd_str, &replica_root, &replica_target, remaining)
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

fn prepare_mutant_replica(
    idx: usize,
    snap_path: &Path,
    canon_target_dir: &Path,
    rel_path: &str,
    mutated_source: &str,
) -> Result<(TempDir, PathBuf, PathBuf)> {
    let tmp = tempfile::Builder::new()
        .prefix(&format!("olem-mutant-{idx}-"))
        .tempdir()
        .context("failed to allocate isolated mutant tempdir")?;
    let base = fs::canonicalize(tmp.path()).unwrap_or_else(|_| tmp.path().to_path_buf());
    let replica_root = base.join("ws");
    let replica_target = base.join("target");

    clone_dir_cow(snap_path, &replica_root)?;
    if canon_target_dir.exists() {
        if clone_dir_cow(canon_target_dir, &replica_target).is_err() {
            fs::create_dir_all(&replica_target)?;
        }
    } else {
        fs::create_dir_all(&replica_target)?;
    }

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

fn clone_dir_cow(src: &Path, dst: &Path) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        if let (Ok(c_src), Ok(c_dst)) = (
            CString::new(src.as_os_str().as_bytes()),
            CString::new(dst.as_os_str().as_bytes()),
        ) {
            // APFS O(1) directory CoW clone when dst does not yet exist
            let rc = unsafe { libc::clonefile(c_src.as_ptr(), c_dst.as_ptr(), 0) };
            if rc == 0 {
                return Ok(());
            }
        }
    }

    copy_dir_recursive(src, dst)
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == ".cargo-lock" {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst.join(&name);
        let ft = entry.file_type()?;
        if ft.is_dir() {
            copy_dir_recursive(&src_path, &dst_path)?;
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
                    let _ = clone_or_copy_file(&src_path, &dst_path);
                }
            }
        } else if ft.is_file() {
            let _ = clone_or_copy_file(&src_path, &dst_path)?;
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
                || matches!(name_s.as_ref(), "target" | "node_modules" | "tests")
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
    low.starts_with("tests/")
        || low.contains("/tests/")
        || low.ends_with("_test.rs")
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
    let mut all_candidates = Vec::new();
    for rel in target_files {
        let full = snap_path.join(rel);
        let Ok(source) = fs::read_to_string(&full) else {
            continue;
        };
        let grammar = GrammarId::from_path(&full);
        let Some(tree) = parse_tree(grammar, &source) else {
            continue;
        };
        let mut raw = Vec::new();
        collect_ast_candidates(tree.root_node(), rel, grammar, &source, false, &mut raw);
        for c in raw {
            // AST syntax gate: only emit syntactically valid mutants!
            if let Some(m_tree) = parse_tree(grammar, &c.mutated_source)
                && !m_tree.root_node().has_error()
            {
                all_candidates.push(c);
            }
        }
    }

    // Deduplicate by (rel_path, line), preserving highest-priority category per line
    all_candidates.sort_by_key(|c| (category_rank(c.category), c.rel_path.clone(), c.line));
    let mut seen_lines: HashSet<(String, usize)> = HashSet::new();
    let mut unique: Vec<MutantCandidate> = Vec::new();
    for c in all_candidates {
        if seen_lines.insert((c.rel_path.clone(), c.line)) {
            unique.push(c);
        }
    }

    // Partition into category buckets and stable-sort changed diff lines first within each bucket.
    let mut buckets: [Vec<MutantCandidate>; 4] = [Vec::new(), Vec::new(), Vec::new(), Vec::new()];
    for c in unique {
        buckets[category_rank(c.category)].push(c);
    }
    for bucket in &mut buckets {
        bucket.sort_by_key(|c| !is_priority_line(priority_lines, &c.rel_path, c.line));
    }

    // Round-robin over non-equivalent categories first (`RelationalBoundary`, `ArithOrBool`, `LoopStep`),
    // then fill remaining slots with `EquivalentWitness`.
    let mut selected = Vec::with_capacity(max_mutants);
    let active_order = [
        category_rank(CandidateCategory::RelationalBoundary),
        category_rank(CandidateCategory::ArithOrBool),
        category_rank(CandidateCategory::LoopStep),
    ];
    let mut progress = true;
    while selected.len() < max_mutants && progress {
        progress = false;
        for &b_idx in &active_order {
            if selected.len() >= max_mutants {
                break;
            }
            if !buckets[b_idx].is_empty() {
                selected.push(buckets[b_idx].remove(0));
                progress = true;
            }
        }
    }
    let eq_idx = category_rank(CandidateCategory::EquivalentWitness);
    while selected.len() < max_mutants && !buckets[eq_idx].is_empty() {
        selected.push(buckets[eq_idx].remove(0));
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
    out: &mut Vec<MutantCandidate>,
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

fn try_loop_step_mutant(node: Node<'_>, rel_path: &str, source: &str) -> Option<MutantCandidate> {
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
) -> Option<MutantCandidate> {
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
    let lhs_is_prim_int = rust_fn_opt
        .is_some_and(|fn_node| is_provably_rust_primitive_int_expr(left, fn_node, source, 0));
    let rhs_is_prim_int = rust_fn_opt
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
    source: &str,
    start_byte: usize,
    end_byte: usize,
    replacement: &str,
    operator: &'static str,
    category: CandidateCategory,
    equivalence_proof: Option<String>,
) -> MutantCandidate {
    let mut mutated = String::with_capacity(source.len() + replacement.len());
    mutated.push_str(&source[..start_byte]);
    mutated.push_str(replacement);
    mutated.push_str(&source[end_byte..]);

    let line = source[..start_byte].bytes().filter(|&b| b == b'\n').count() + 1;
    let orig_line = source.lines().nth(line.saturating_sub(1)).unwrap_or("");
    let mut_line = mutated.lines().nth(line.saturating_sub(1)).unwrap_or("");
    let diff = format!(
        "--- a/{rel_path}\n+++ b/{rel_path}\n@@ -{line},1 +{line},1 @@\n-{orig_line}\n+{mut_line}"
    );

    MutantCandidate {
        rel_path: rel_path.to_string(),
        line,
        operator,
        category,
        mutated_source: mutated,
        diff,
        equivalence_proof,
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
    use tempfile::tempdir;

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
}
