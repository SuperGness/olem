use anyhow::{Context, Result};
use olem_firewall::redact_secrets;
use olem_graph::{is_sensitive_path, parse_tree};
use olem_proto::{GrammarId, MutantOutcome, MutantResult, MutationReport, OlemMode, VerifyRequest};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::time::{Duration, Instant};
use tree_sitter::Node;

use crate::{build_sandbox_spec, execute_command_unqueued};

pub const MAX_MUTANTS: usize = 4;
pub const MIN_MUTANT_TEST_TIMEOUT: Duration = Duration::from_secs(3);
pub const MAX_MUTANT_TEST_TIMEOUT: Duration = Duration::from_secs(30);
pub const MUTANT_PRECOMPILE_TIMEOUT: Duration = Duration::from_secs(60);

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
    let started = Instant::now();
    let test_timeout = compute_mutant_test_timeout(baseline_exec_ms);
    let _permit = crate::execution_semaphore().clone().acquire_owned().await?;

    let candidates = tokio::task::spawn_blocking({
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

    let mut spec = build_sandbox_spec(
        canon_root,
        common_dir,
        snap_path,
        canon_target_dir,
        cow_backend,
    );
    spec.client_env = client_env.clone();
    apply_mutant_cargo_thread_caps(&mut spec.client_env);

    let mut results = Vec::with_capacity(candidates.len());
    for (idx, cand) in candidates.into_iter().enumerate() {
        let m_start = Instant::now();
        let target_file = snap_path.join(&cand.rel_path);
        let (outcome, evidence) = match fs::read(&target_file) {
            Err(e) => (
                MutantOutcome::InfraError,
                format!("failed to read snapshot file: {e}"),
            ),
            Ok(original_bytes) => {
                let _restore = FileRestoreGuard {
                    path: target_file.clone(),
                    original_bytes,
                };
                if let Err(e) = fs::write(&target_file, cand.mutated_source.as_bytes()) {
                    (
                        MutantOutcome::InfraError,
                        format!("failed to patch mutant: {e}"),
                    )
                } else {
                    let mut outcome = MutantOutcome::Survived;
                    let mut evidence = "all baseline tests passed against mutated code".to_string();
                    'cmds: for cmd_str in &mutant_cmds {
                        let steps: Vec<(String, Duration, bool)> =
                            cargo_precompile_command(cmd_str)
                                .into_iter()
                                .map(|pre| (pre, MUTANT_PRECOMPILE_TIMEOUT, true))
                                .chain(std::iter::once((cmd_str.clone(), test_timeout, false)))
                                .collect();
                        for (step_cmd, step_timeout, is_precompile) in steps {
                            match execute_command_unqueued(
                                &spec,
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
                                            format!(
                                                "mutant timed out after {}ms",
                                                test_timeout.as_millis()
                                            ),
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
                                    (outcome, evidence) = (
                                        MutantOutcome::Killed,
                                        extract_kill_evidence(&combined, run.exit_code),
                                    );
                                    break 'cmds;
                                }
                                Err(e) => {
                                    let lbl = if is_precompile {
                                        "precompile"
                                    } else {
                                        "mutant"
                                    };
                                    (outcome, evidence) = (
                                        MutantOutcome::InfraError,
                                        format!("{lbl} exec failed: {e}"),
                                    );
                                    break 'cmds;
                                }
                                Ok(_) => {}
                            }
                        }
                    }
                    (outcome, evidence)
                }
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
            duration_ms: m_start.elapsed().as_millis() as u64,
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
        || ["_test.rs", "_test.go", "_test.py", "_test.cpp"]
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
            && let Some(cand) = try_loop_step_mutant(node, rel_path, source)
        {
            out.push(cand);
        }
        if matches!(
            kind,
            "binary_expression" | "binary_operator" | "comparison_operator" | "boolean_operator"
        ) && !node
            .parent()
            .is_some_and(|p| matches!(p.kind(), "while_expression" | "while_statement"))
            && let Some(cand) = try_binary_mutant(node, rel_path, source)
        {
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
}
