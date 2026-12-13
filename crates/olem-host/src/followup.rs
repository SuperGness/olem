use olem_proto::{
    ApplyRequest, ApplyResponse, ExploreResponse, ExploreResultItem, FileSliceResult,
    ImpactRequest, ImpactResponse, SliceRequest, VerifyResponse,
};
use std::path::Path;

const FAILING_TEST_READ_MAX_SPAN: usize = 45;
const FAILING_TEST_READ_TAIL_LINES: usize = 5;

/// Builds a `path:start-end` read spec covering the failing test body from verify diagnostics.
pub(crate) fn failing_test_read_spec(
    diag: &olem_proto::FailureDiagnosticSnapshot,
) -> Option<String> {
    let (file, line) = diag.frames.iter().find_map(|f| {
        let file = f.file.as_deref()?;
        Some((file, f.line?))
    })?;
    let path = Path::new(file);
    if path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return None;
    }
    let from_frames = diag
        .frames
        .iter()
        .filter(|f| f.file.as_deref() == Some(file))
        .filter_map(|f| f.line);
    let from_slice = diag.source_slice.iter().filter_map(|l| {
        l.trim_start()
            .strip_prefix('L')?
            .split_once(':')?
            .0
            .parse::<usize>()
            .ok()
    });
    let start = from_frames.chain(from_slice).chain([line]).min()?;
    let end = line + FAILING_TEST_READ_TAIL_LINES;
    (start < line && end - start <= FAILING_TEST_READ_MAX_SPAN)
        .then(|| format!("{file}:{start}-{end}"))
}

pub(crate) const AUTO_ATTACH_SLICE_BUDGET_CAP_BYTES: usize = 6 * 1024;
const IMPACT_SMALL_WHOLE_FILE_MAX_BYTES: u64 = 3_600;
const IMPACT_SMALL_WHOLE_FILE_MAX_LINES: usize = 90;
const VERIFY_SMALL_WHOLE_FILE_MAX_BYTES: u64 = 2_800;
const VERIFY_SMALL_WHOLE_FILE_MAX_LINES: usize = 70;

fn read_text_regular_file(path: &Path) -> Option<String> {
    String::from_utf8(olem_proto::read_regular_file(path).ok()?).ok()
}

fn is_safe_rel_workspace_file(root: &Path, rel: &str) -> bool {
    if rel.is_empty() {
        return false;
    }
    let path = Path::new(rel);
    if path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return false;
    }
    root.join(path).is_file()
}

fn is_small_file_candidate_meta(root: &Path, rel: &str, max_bytes: u64) -> bool {
    let Ok(meta) = std::fs::metadata(root.join(rel)) else {
        return false;
    };
    meta.is_file() && meta.len() > 0 && meta.len() <= max_bytes
}

fn push_conditional_or_ranged_slice_requests(
    out: &mut Vec<SliceRequest>,
    root: &Path,
    rel: &str,
    max_bytes: u64,
    max_lines: usize,
    fallback_ranges: Vec<(usize, usize)>,
    fresh: bool,
) {
    if is_small_file_candidate_meta(root, rel, max_bytes) {
        out.push(SliceRequest {
            path: rel.to_string(),
            fresh,
            max_whole_file_lines: Some(max_lines),
            fallback_ranges,
            ..Default::default()
        });
    } else {
        for (s, e) in fallback_ranges {
            out.push(SliceRequest {
                path: rel.to_string(),
                start_line: Some(s),
                end_line: Some(e),
                fresh,
                ..Default::default()
            });
        }
    }
}

#[cfg_attr(not(test), allow(dead_code))]
fn is_small_whole_file(root: &Path, rel: &str, max_bytes: u64, max_lines: usize) -> bool {
    let full = root.join(rel);
    let Ok(meta) = std::fs::metadata(&full) else {
        return false;
    };
    if !meta.is_file() || meta.len() == 0 || meta.len() > max_bytes {
        return false;
    }
    std::fs::read_to_string(&full)
        .ok()
        .is_some_and(|txt| txt.lines().count() <= max_lines)
}

fn merge_line_windows(
    lines: &[usize],
    before: usize,
    after: usize,
    merge_gap: usize,
    max_span: usize,
    max_windows: usize,
) -> Vec<(usize, usize)> {
    let mut sorted: Vec<usize> = lines.iter().copied().filter(|&l| l > 0).collect();
    if sorted.is_empty() || max_windows == 0 {
        return Vec::new();
    }
    sorted.sort_unstable();
    sorted.dedup();
    let mut windows: Vec<(usize, usize)> = Vec::new();
    for line in sorted {
        let s = line.saturating_sub(before).max(1);
        let e = line.saturating_add(after);
        if let Some((cur_s, last_e)) = windows.last_mut()
            && s <= last_e.saturating_add(merge_gap)
        {
            let candidate_e = (*last_e).max(e);
            if candidate_e.saturating_sub(*cur_s) <= max_span {
                *last_e = candidate_e;
                continue;
            }
        }
        if windows.len() >= max_windows {
            break;
        }
        windows.push((s, e));
    }
    windows
}

/// Builds bounded `read_files` specs for unread external callers, small co-change files, and
/// `<module>`-level external edges discovered by `olem_impact`.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn impact_followup_read_specs(
    root: &Path,
    req: &ImpactRequest,
    resp: &ImpactResponse,
) -> Vec<String> {
    let mut external_order: Vec<String> = Vec::new();
    let mut external_lines: std::collections::HashMap<String, Vec<usize>> =
        std::collections::HashMap::new();
    let mut internal_order: Vec<String> = Vec::new();
    let mut internal_lines: std::collections::HashMap<String, Vec<usize>> =
        std::collections::HashMap::new();
    let mut module_order: Vec<String> = Vec::new();
    let mut module_lines: std::collections::HashMap<String, Vec<usize>> =
        std::collections::HashMap::new();

    for e in resp.exact_edges.iter().chain(resp.inferred_edges.iter()) {
        if e.source == olem_proto::EdgeSource::GitCoChange
            || !is_safe_rel_workspace_file(root, &e.from_file)
        {
            continue;
        }
        let is_external =
            !req.paths.iter().any(|p| p == &e.from_file) && e.from_file != e.to_file;
        if e.from_symbol == "<module>" {
            if is_external {
                if !module_lines.contains_key(&e.from_file) {
                    module_order.push(e.from_file.clone());
                }
                if e.from_line > 0 {
                    module_lines
                        .entry(e.from_file.clone())
                        .or_default()
                        .push(e.from_line);
                }
            }
            continue;
        }
        if is_external {
            if !external_lines.contains_key(&e.from_file) {
                external_order.push(e.from_file.clone());
            }
            if e.from_line > 0 {
                external_lines
                    .entry(e.from_file.clone())
                    .or_default()
                    .push(e.from_line);
            }
        } else {
            if !internal_lines.contains_key(&e.from_file) {
                internal_order.push(e.from_file.clone());
            }
            if e.from_line > 0 {
                internal_lines
                    .entry(e.from_file.clone())
                    .or_default()
                    .push(e.from_line);
            }
        }
    }

    let mut specs: Vec<String> = Vec::new();
    let mut seen_files: std::collections::HashSet<String> = std::collections::HashSet::new();

    let inferred_target = if req.paths.is_empty() {
        resp.exact_edges
            .iter()
            .chain(resp.inferred_edges.iter())
            .find(|e| {
                e.source != olem_proto::EdgeSource::GitCoChange
                    && e.detail != "hop2"
                    && !e.detail.starts_with("hop2|")
                    && is_safe_rel_workspace_file(root, &e.to_file)
            })
            .map(|e| e.to_file.clone())
    } else {
        None
    };
    if let Some(target) = req
        .paths
        .iter()
        .find(|p| is_safe_rel_workspace_file(root, p))
        .or(inferred_target.as_ref())
    {
        if is_small_whole_file(
            root,
            target,
            IMPACT_SMALL_WHOLE_FILE_MAX_BYTES,
            IMPACT_SMALL_WHOLE_FILE_MAX_LINES,
        ) {
            seen_files.insert(target.clone());
            specs.push(target.clone());
        } else {
            let mut target_lines = Vec::new();
            if let Some(l) = req.line.filter(|&l| l > 0) {
                target_lines.push(l);
            }
            for e in resp.exact_edges.iter().chain(resp.inferred_edges.iter()) {
                if &e.to_file == target && e.to_line > 0 {
                    target_lines.push(e.to_line);
                }
            }
            if let Some(int_l) = internal_lines.get(target) {
                target_lines.extend(int_l.iter().copied());
            }
            let merged = merge_line_windows(&target_lines, 12, 22, 12, 70, 2);
            if !merged.is_empty() {
                seen_files.insert(target.clone());
                for (s, e) in merged {
                    specs.push(format!("{target}:{s}-{e}"));
                }
            } else if let Some(sym) = req.symbols.first() {
                seen_files.insert(target.clone());
                specs.push(format!("{target}#{sym}"));
            }
        }
    }

    let eligible_affected_tests: Vec<&str> = resp
        .affected_tests
        .iter()
        .filter(|t| !t.contains("(inline unit tests)"))
        .map(|t| t.split("::").next().unwrap_or(t).trim())
        .filter(|p| {
            !seen_files.contains(*p)
                && is_safe_rel_workspace_file(root, p)
                && is_small_whole_file(
                    root,
                    p,
                    IMPACT_SMALL_WHOLE_FILE_MAX_BYTES,
                    IMPACT_SMALL_WHOLE_FILE_MAX_LINES,
                )
        })
        .collect();
    let caller_cap = if eligible_affected_tests.is_empty() { 6 } else { 5 };

    let mut push_caller = |file: &str, lines: &[usize], cap: usize| {
        if specs.len() >= cap || !seen_files.insert(file.to_string()) {
            return;
        }
        if is_small_whole_file(
            root,
            file,
            IMPACT_SMALL_WHOLE_FILE_MAX_BYTES,
            IMPACT_SMALL_WHOLE_FILE_MAX_LINES,
        ) {
            specs.push(file.to_string());
        } else {
            for (s, e) in merge_line_windows(lines, 12, 18, 10, 60, 2) {
                if specs.len() >= cap {
                    break;
                }
                specs.push(format!("{file}:{s}-{e}"));
            }
        }
    };

    for file in external_order.iter().take(3) {
        let lines = external_lines
            .get(file)
            .map(Vec::as_slice)
            .unwrap_or_default();
        push_caller(file, lines, caller_cap);
    }
    for file in internal_order.iter().take(1) {
        let lines = internal_lines
            .get(file)
            .map(Vec::as_slice)
            .unwrap_or_default();
        push_caller(file, lines, caller_cap);
    }

    // Prioritize at least one affected external test before `<module>`-level edges exhaust the 6 slots.
    for test_path in &eligible_affected_tests {
        if specs.len() >= 6 {
            break;
        }
        if seen_files.insert((*test_path).to_string()) {
            specs.push((*test_path).to_string());
            break;
        }
    }

    for file in &module_order {
        if specs.len() >= 6 {
            break;
        }
        if seen_files.contains(file) {
            continue;
        }
        if is_small_whole_file(
            root,
            file,
            IMPACT_SMALL_WHOLE_FILE_MAX_BYTES,
            IMPACT_SMALL_WHOLE_FILE_MAX_LINES,
        ) {
            seen_files.insert(file.clone());
            specs.push(file.clone());
        } else if let Some(lines) = module_lines.get(file)
            && !lines.is_empty()
        {
            seen_files.insert(file.clone());
            for (s, e) in merge_line_windows(lines, 10, 14, 8, 40, 1) {
                if specs.len() >= 6 {
                    break;
                }
                specs.push(format!("{file}:{s}-{e}"));
            }
        }
    }

    for test_path in &eligible_affected_tests {
        if specs.len() >= 6 {
            break;
        }
        if seen_files.insert((*test_path).to_string()) {
            specs.push((*test_path).to_string());
        }
    }

    // Attach co-change SQL/TS file slices when modifying data structures/types/whole files
    // (or when commit examples are unavailable); for function-only signature changes where
    // `=== Git Co-Changes ===` already shows paths and commit diff examples, keep paths+basis only.
    let attach_cochange_slices = req.symbols.is_empty()
        || req.symbols.iter().any(|s| {
            olem_proto::symbol_tail_name(s)
                .chars()
                .next()
                .is_some_and(|ch| ch.is_ascii_uppercase())
        })
        || resp
            .exact_edges
            .iter()
            .chain(resp.inferred_edges.iter())
            .any(|e| {
                matches!(
                    e.kind,
                    olem_proto::EdgeKind::TypeRef | olem_proto::EdgeKind::ImplementsTrait
                )
            })
        || resp.co_changes.iter().any(|c| c.examples.is_empty());

    let max_total_specs = if attach_cochange_slices { 7 } else { 6 };
    if attach_cochange_slices {
        let mut co_added = 0usize;
        for c in resp
            .co_changes
            .iter()
            .filter(|c| c.confidence >= 0.5 && c.support >= 2)
        {
            for candidate in [&c.co_file, &c.target_file] {
                if co_added >= 2 || specs.len() >= max_total_specs {
                    break;
                }
                if req.paths.iter().any(|p| p == candidate)
                    || seen_files.contains(candidate)
                    || !is_safe_rel_workspace_file(root, candidate)
                    || !is_small_whole_file(
                        root,
                        candidate,
                        IMPACT_SMALL_WHOLE_FILE_MAX_BYTES,
                        IMPACT_SMALL_WHOLE_FILE_MAX_LINES,
                    )
                {
                    continue;
                }
                seen_files.insert(candidate.clone());
                specs.push(candidate.clone());
                co_added += 1;
            }
        }
    }

    specs.truncate(max_total_specs);
    specs
}

/// Deferred-line-count `SliceRequest` builder for `olem_impact` follow-ups: uses `fs::metadata`
/// only (zero file reads on disk) and pushes `max_whole_file_lines` + `fallback_ranges` down into
/// `ExploreDocument` loading so each attached file is read and decoded at most once.
pub(crate) fn impact_followup_slice_requests(
    root: &Path,
    req: &ImpactRequest,
    resp: &ImpactResponse,
) -> Vec<SliceRequest> {
    let mut external_order: Vec<String> = Vec::new();
    let mut external_lines: std::collections::HashMap<String, Vec<usize>> =
        std::collections::HashMap::new();
    let mut internal_order: Vec<String> = Vec::new();
    let mut internal_lines: std::collections::HashMap<String, Vec<usize>> =
        std::collections::HashMap::new();
    let mut module_order: Vec<String> = Vec::new();
    let mut module_lines: std::collections::HashMap<String, Vec<usize>> =
        std::collections::HashMap::new();

    for e in resp.exact_edges.iter().chain(resp.inferred_edges.iter()) {
        if e.source == olem_proto::EdgeSource::GitCoChange
            || !is_safe_rel_workspace_file(root, &e.from_file)
        {
            continue;
        }
        let is_external =
            !req.paths.iter().any(|p| p == &e.from_file) && e.from_file != e.to_file;
        if e.from_symbol == "<module>" {
            if is_external {
                if !module_lines.contains_key(&e.from_file) {
                    module_order.push(e.from_file.clone());
                }
                if e.from_line > 0 {
                    module_lines
                        .entry(e.from_file.clone())
                        .or_default()
                        .push(e.from_line);
                }
            }
            continue;
        }
        if is_external {
            if !external_lines.contains_key(&e.from_file) {
                external_order.push(e.from_file.clone());
            }
            if e.from_line > 0 {
                external_lines
                    .entry(e.from_file.clone())
                    .or_default()
                    .push(e.from_line);
            }
        } else {
            if !internal_lines.contains_key(&e.from_file) {
                internal_order.push(e.from_file.clone());
            }
            if e.from_line > 0 {
                internal_lines
                    .entry(e.from_file.clone())
                    .or_default()
                    .push(e.from_line);
            }
        }
    }

    let mut requests: Vec<SliceRequest> = Vec::new();
    let mut seen_files: std::collections::HashSet<String> = std::collections::HashSet::new();

    let inferred_target = if req.paths.is_empty() {
        resp.exact_edges
            .iter()
            .chain(resp.inferred_edges.iter())
            .find(|e| {
                e.source != olem_proto::EdgeSource::GitCoChange
                    && e.detail != "hop2"
                    && !e.detail.starts_with("hop2|")
                    && is_safe_rel_workspace_file(root, &e.to_file)
            })
            .map(|e| e.to_file.clone())
    } else {
        None
    };
    if let Some(target) = req
        .paths
        .iter()
        .find(|p| is_safe_rel_workspace_file(root, p))
        .or(inferred_target.as_ref())
    {
        let mut target_lines = Vec::new();
        if let Some(l) = req.line.filter(|&l| l > 0) {
            target_lines.push(l);
        }
        if let Some(ref sl) = resp.slice
            && &sl.path == target
            && sl.target_line > 0
        {
            target_lines.push(sl.target_line);
        }
        for e in resp.exact_edges.iter().chain(resp.inferred_edges.iter()) {
            if &e.to_file == target && e.to_line > 0 {
                target_lines.push(e.to_line);
            }
        }
        if let Some(int_l) = internal_lines.get(target) {
            target_lines.extend(int_l.iter().copied());
        }
        let target_fallback = merge_line_windows(&target_lines, 12, 22, 12, 70, 2);
        let sym_hint = req.symbols.first().cloned();
        if is_small_file_candidate_meta(root, target, IMPACT_SMALL_WHOLE_FILE_MAX_BYTES) {
            seen_files.insert(target.clone());
            requests.push(SliceRequest {
                path: target.clone(),
                symbol: sym_hint,
                max_whole_file_lines: Some(IMPACT_SMALL_WHOLE_FILE_MAX_LINES),
                fallback_ranges: target_fallback,
                ..Default::default()
            });
        } else if !target_fallback.is_empty() {
            seen_files.insert(target.clone());
            for (s, e) in target_fallback {
                requests.push(SliceRequest {
                    path: target.clone(),
                    start_line: Some(s),
                    end_line: Some(e),
                    ..Default::default()
                });
            }
        } else if let Some(sym) = sym_hint {
            seen_files.insert(target.clone());
            requests.push(SliceRequest {
                path: target.clone(),
                symbol: Some(sym),
                ..Default::default()
            });
        }
    }

    let eligible_affected_tests: Vec<&str> = resp
        .affected_tests
        .iter()
        .filter(|t| !t.contains("(inline unit tests)"))
        .map(|t| t.split("::").next().unwrap_or(t).trim())
        .filter(|p| {
            !seen_files.contains(*p)
                && is_safe_rel_workspace_file(root, p)
                && is_small_file_candidate_meta(root, p, IMPACT_SMALL_WHOLE_FILE_MAX_BYTES)
        })
        .collect();
    let caller_cap = if eligible_affected_tests.is_empty() { 6 } else { 5 };

    let mut push_caller = |file: &str, lines: &[usize], cap: usize| {
        if requests.len() >= cap || seen_files.contains(file) {
            return;
        }
        let fallback = merge_line_windows(lines, 12, 18, 10, 60, 2);
        let before_len = requests.len();
        push_conditional_or_ranged_slice_requests(
            &mut requests,
            root,
            file,
            IMPACT_SMALL_WHOLE_FILE_MAX_BYTES,
            IMPACT_SMALL_WHOLE_FILE_MAX_LINES,
            fallback,
            false,
        );
        if requests.len() > cap {
            requests.truncate(cap);
        }
        if requests.len() > before_len {
            seen_files.insert(file.to_string());
        }
    };

    for file in external_order.iter().take(3) {
        let lines = external_lines.get(file).map(Vec::as_slice).unwrap_or_default();
        push_caller(file, lines, caller_cap);
    }
    for file in internal_order.iter().take(1) {
        let lines = internal_lines.get(file).map(Vec::as_slice).unwrap_or_default();
        push_caller(file, lines, caller_cap);
    }

    // Reserve at least one slot for an affected external test before `<module>` edges fill the 6-candidate budget.
    for test_path in &eligible_affected_tests {
        if requests.len() >= 6 {
            break;
        }
        if seen_files.insert((*test_path).to_string()) {
            requests.push(SliceRequest {
                path: (*test_path).to_string(),
                max_whole_file_lines: Some(IMPACT_SMALL_WHOLE_FILE_MAX_LINES),
                fallback_ranges: vec![(1, 60)],
                ..Default::default()
            });
            break;
        }
    }

    for file in &module_order {
        if requests.len() >= 6 {
            break;
        }
        if seen_files.contains(file) {
            continue;
        }
        let fallback = module_lines
            .get(file)
            .map(|l| merge_line_windows(l, 10, 14, 8, 40, 1))
            .unwrap_or_default();
        if is_small_file_candidate_meta(root, file, IMPACT_SMALL_WHOLE_FILE_MAX_BYTES)
            || !fallback.is_empty()
        {
            let before_len = requests.len();
            push_conditional_or_ranged_slice_requests(
                &mut requests,
                root,
                file,
                IMPACT_SMALL_WHOLE_FILE_MAX_BYTES,
                IMPACT_SMALL_WHOLE_FILE_MAX_LINES,
                fallback,
                false,
            );
            if requests.len() > 6 {
                requests.truncate(6);
            }
            if requests.len() > before_len {
                seen_files.insert(file.clone());
            }
        }
    }

    for test_path in &eligible_affected_tests {
        if requests.len() >= 6 {
            break;
        }
        if seen_files.insert((*test_path).to_string()) {
            requests.push(SliceRequest {
                path: (*test_path).to_string(),
                max_whole_file_lines: Some(IMPACT_SMALL_WHOLE_FILE_MAX_LINES),
                fallback_ranges: vec![(1, 60)],
                ..Default::default()
            });
        }
    }

    let attach_cochange_slices = req.symbols.is_empty()
        || req.symbols.iter().any(|s| {
            olem_proto::symbol_tail_name(s)
                .chars()
                .next()
                .is_some_and(|ch| ch.is_ascii_uppercase())
        })
        || resp
            .exact_edges
            .iter()
            .chain(resp.inferred_edges.iter())
            .any(|e| {
                matches!(
                    e.kind,
                    olem_proto::EdgeKind::TypeRef | olem_proto::EdgeKind::ImplementsTrait
                )
            })
        || resp.co_changes.iter().any(|c| c.examples.is_empty());

    let max_total_requests = if attach_cochange_slices { 7 } else { 6 };
    if attach_cochange_slices {
        let mut co_added = 0usize;
        for c in resp
            .co_changes
            .iter()
            .filter(|c| c.confidence >= 0.5 && c.support >= 2)
        {
            for candidate in [&c.co_file, &c.target_file] {
                if co_added >= 2 || requests.len() >= max_total_requests {
                    break;
                }
                if req.paths.iter().any(|p| p == candidate)
                    || seen_files.contains(candidate)
                    || !is_safe_rel_workspace_file(root, candidate)
                    || !is_small_file_candidate_meta(
                        root,
                        candidate,
                        IMPACT_SMALL_WHOLE_FILE_MAX_BYTES,
                    )
                {
                    continue;
                }
                seen_files.insert(candidate.clone());
                requests.push(SliceRequest {
                    path: candidate.clone(),
                    max_whole_file_lines: Some(IMPACT_SMALL_WHOLE_FILE_MAX_LINES),
                    ..Default::default()
                });
                co_added += 1;
            }
        }
    }

    requests.truncate(max_total_requests);
    requests
}

fn is_test_like_rel_path(p: &str) -> bool {
    if p.starts_with("tests/")
        || p.starts_with("test/")
        || p.contains("/tests/")
        || p.contains("/__tests__/")
    {
        return true;
    }
    let fname = Path::new(p)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(p);
    fname.starts_with("test_")
        || fname.ends_with("_test.rs")
        || fname.ends_with("_tests.rs")
        || fname.ends_with(".test.ts")
        || fname.ends_with(".test.tsx")
        || fname.ends_with(".test.js")
        || fname.ends_with(".spec.ts")
        || fname.ends_with(".spec.js")
}

fn is_warning_header_line(trimmed: &str) -> bool {
    trimmed.starts_with("warning:") || trimmed.starts_with("warning[")
}

fn is_failure_or_error_header_line(trimmed: &str) -> bool {
    trimmed.starts_with("error:")
        || trimmed.starts_with("error[")
        || trimmed.starts_with("thread '")
        || trimmed.starts_with("panicked at")
        || trimmed.contains("panicked at ")
        || trimmed.starts_with("failures:")
        || trimmed.starts_with("---- ")
        || trimmed.starts_with("FAILED")
        || trimmed.starts_with("FAIL ")
        || trimmed.starts_with("Traceback")
        || trimmed.starts_with("=== ")
        || trimmed.starts_with("Running ")
        || trimmed.starts_with("test result:")
}

fn is_diagnostic_continuation_line(raw: &str, trimmed: &str) -> bool {
    trimmed.is_empty()
        || trimmed.starts_with("-->")
        || trimmed.starts_with("|")
        || trimmed.starts_with("=")
        || trimmed.starts_with("note:")
        || trimmed.starts_with("help:")
        || raw.starts_with(' ')
        || raw.starts_with('\t')
        || trimmed
            .split_once('|')
            .is_some_and(|(lhs, _)| lhs.trim().chars().all(|c| c.is_ascii_digit()))
}

fn extract_output_file_line_sites(root: &Path, output: &str) -> Vec<(String, usize)> {
    let mut sites = Vec::new();
    let mut in_warning_block = false;
    for raw_line in output.lines() {
        let trimmed = raw_line.trim();
        if is_warning_header_line(trimmed) {
            in_warning_block = true;
            continue;
        }
        if is_failure_or_error_header_line(trimmed) {
            in_warning_block = false;
        } else if in_warning_block {
            if !is_diagnostic_continuation_line(raw_line, trimmed) {
                in_warning_block = false;
            } else {
                continue;
            }
        }
        for raw_tok in trimmed.split_whitespace() {
            let tok = raw_tok.trim_matches(|c: char| {
                matches!(
                    c,
                    '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | '"' | '\'' | ':' | '`'
                )
            });
            if tok.is_empty() || tok.contains("://") {
                continue;
            }
            let mut parts = tok.split(':');
            let Some(raw_path) = parts.next() else {
                continue;
            };
            let Some(line_part) = parts.next() else {
                continue;
            };
            let path = raw_path.strip_prefix("./").unwrap_or(raw_path);
            if !path.contains('.') {
                continue;
            }
            let Ok(line) = line_part.parse::<usize>() else {
                continue;
            };
            if line > 0 && is_safe_rel_workspace_file(root, path) {
                sites.push((path.to_string(), line));
            }
        }
    }
    sites
}

fn align_file_windows_to_symbols(
    root: &Path,
    rel: &str,
    lines: &[usize],
    max_windows: usize,
) -> Vec<(usize, usize)> {
    let full = root.join(rel);
    let grammar = olem_proto::GrammarId::from_path(&full);
    if grammar != olem_proto::GrammarId::PlainText
        && let Ok(meta) = std::fs::metadata(&full)
        && meta.is_file()
        && meta.len() <= 256 * 1024
        && let Ok(text) = std::fs::read_to_string(&full)
    {
        let outline = olem_graph::outline::extract_outline(rel, grammar, &text);
        let all_lines: Vec<&str> = text.lines().collect();
        let mut aligned: Vec<(usize, usize)> = Vec::new();
        for &line in lines {
            if let Some(sym) = outline
                .symbols
                .iter()
                .filter(|s| {
                    !matches!(s.kind.as_str(), "mod" | "imports" | "import" | "impl")
                        && s.start_line <= line
                        && line <= s.end_line
                        && s.end_line.saturating_sub(s.start_line) < 75
                })
                .min_by_key(|s| s.end_line.saturating_sub(s.start_line))
            {
                let mut s = sym.start_line;
                if s > 1
                    && all_lines
                        .get(s - 2)
                        .is_some_and(|l| l.trim_start().starts_with("#["))
                {
                    s -= 1;
                }
                let range = (s, sym.end_line);
                if !aligned.contains(&range) {
                    aligned.push(range);
                }
            }
        }
        if !aligned.is_empty() {
            aligned.sort_unstable();
            let mut merged: Vec<(usize, usize)> = Vec::new();
            for (s, e) in aligned {
                if let Some((cur_s, last_e)) = merged.last_mut()
                    && s <= last_e.saturating_add(4)
                    && e.max(*last_e).saturating_sub(*cur_s) <= 85
                {
                    *last_e = (*last_e).max(e);
                    continue;
                }
                if merged.len() >= max_windows {
                    break;
                }
                merged.push((s, e));
            }
            if !merged.is_empty() {
                return merged;
            }
        }
    }
    merge_line_windows(lines, 15, 15, 10, 45, max_windows)
}

fn is_ignorable_test_callee(ident: &str) -> bool {
    ident.len() < 3
        || matches!(
            ident,
            "assert"
                | "assert_eq"
                | "assert_ne"
                | "debug_assert"
                | "panic"
                | "println"
                | "eprintln"
                | "print"
                | "format"
                | "vec"
                | "Some"
                | "None"
                | "Ok"
                | "Err"
                | "len"
                | "is_empty"
                | "unwrap"
                | "expect"
                | "clone"
                | "into"
                | "from"
                | "iter"
                | "into_iter"
                | "collect"
                | "push"
                | "pop"
                | "get"
                | "contains"
                | "to_string"
                | "to_vec"
                | "as_str"
                | "as_slice"
                | "min"
                | "max"
                | "abs"
                | "default"
                | "new"
                | "test"
                | "fn"
                | "let"
                | "mut"
                | "for"
                | "while"
                | "match"
                | "if"
                | "else"
                | "return"
                | "true"
                | "false"
        )
}

fn extract_called_identifiers_from_slice(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let ident = &text[start..i];
            let mut j = i;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            let is_call = j < bytes.len()
                && (bytes[j] == b'('
                    || (j + 1 < bytes.len() && bytes[j] == b':' && bytes[j + 1] == b':'));
            let is_method_dot = start > 0 && bytes[start - 1] == b'.';
            if is_call
                && !is_method_dot
                && !is_ignorable_test_callee(ident)
                && !out.iter().any(|s| s == ident)
            {
                out.push(ident.to_string());
                if out.len() >= 16 {
                    break;
                }
            }
        } else {
            i += 1;
        }
    }
    out
}

fn extract_import_module_hints(file_text: &str, called: &[String]) -> Vec<String> {
    let mut modules = Vec::new();
    for line in file_text.lines().take(80) {
        let t = line.trim();
        if !(t.starts_with("use ") || t.starts_with("import ") || t.starts_with("from ")) {
            continue;
        }
        if !called.iter().any(|id| t.contains(id.as_str())) {
            continue;
        }
        for tok in t.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
            if tok.len() >= 2
                && !matches!(tok, "use" | "pub" | "crate" | "super" | "self" | "import" | "from" | "as")
                && !called.iter().any(|id| id == tok)
                && !modules.iter().any(|m| m == tok)
            {
                modules.push(tok.to_string());
            }
        }
    }
    modules
}

fn failure_hint_tokens(resp: &VerifyResponse) -> Vec<String> {
    const STOP: &[&str] = &[
        "test", "tests", "assert", "assertion", "failed", "failure", "error", "expected",
        "actual", "left", "right", "line", "must", "with", "from", "into", "that", "this",
        "true", "false", "none", "some", "thread", "panicked", "running", "result", "cargo",
        "target", "debug", "deps", "exit", "code", "status", "output", "warning",
    ];
    let mut raw = String::new();
    if let Some(ft) = resp.diagnostic_snapshot.as_ref().and_then(|d| d.failed_test.as_deref()) {
        raw.push_str(ft);
        raw.push(' ');
    }
    for line in resp.output.lines() {
        let t = line.trim();
        if t.contains("panicked at")
            || t.contains("assertion")
            || t.starts_with("left:")
            || t.starts_with("right:")
            || t.contains("FAILED")
            || (t.len() <= 220 && t.contains("must "))
        {
            raw.push_str(t);
            raw.push(' ');
            if raw.len() >= 1_200 {
                break;
            }
        }
    }
    let mut out = Vec::new();
    for tok in raw.split(|c: char| !c.is_ascii_alphanumeric()) {
        if tok.len() < 4 {
            continue;
        }
        let low = tok.to_ascii_lowercase();
        if STOP.contains(&low.as_str()) || out.contains(&low) {
            continue;
        }
        out.push(low);
        if out.len() >= 32 {
            break;
        }
    }
    out
}

fn candidate_failure_hint_hits(stem: &str, sym_name: &str, hint_tokens: &[String]) -> usize {
    if hint_tokens.is_empty() {
        return 0;
    }
    let mut words: Vec<String> = Vec::new();
    for src in [stem, sym_name] {
        for part in src.split(|c: char| !c.is_ascii_alphanumeric()) {
            if part.len() < 4 {
                continue;
            }
            let low = part.to_ascii_lowercase();
            if !words.contains(&low) {
                words.push(low);
            }
        }
    }
    words
        .iter()
        .filter(|w| {
            hint_tokens.iter().any(|t| {
                t == *w
                    || (t.len() >= 4 && w.starts_with(t.as_str()))
                    || (w.len() >= 4 && t.starts_with(w.as_str()))
            })
        })
        .count()
}

fn resolve_prod_callees_for_identifiers(
    root: &Path,
    called: &[String],
    mod_hints: &[String],
    failure_tokens: &[String],
    exclude_paths: &[String],
    limit: usize,
) -> Vec<(String, String, usize, usize)> {
    if called.is_empty() || limit == 0 {
        return Vec::new();
    }
    let mut prod_candidates: Vec<(bool, u64, String)> = Vec::new();
    for (_, path) in olem_graph::map::walk_repo_files(root, root, Some(5), true) {
        let path = path.as_path();
        if olem_proto::GrammarId::from_path(path) == olem_proto::GrammarId::PlainText
            || olem_proto::is_sensitive_path(path)
        {
            continue;
        }
        let Ok(rel_p) = path.strip_prefix(root) else {
            continue;
        };
        let rel = rel_p.to_string_lossy().replace('\\', "/");
        if is_test_like_rel_path(&rel)
            || rel.split('/').any(|seg| matches!(seg, "dist" | "build"))
            || olem_graph::map::is_aux_or_archive_rel(&rel)
            || exclude_paths.iter().any(|p| p == &rel)
        {
            continue;
        }
        let Ok(meta) = std::fs::metadata(path) else {
            continue;
        };
        if meta.len() == 0 || meta.len() > 128 * 1024 {
            continue;
        }
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        let hinted = mod_hints.iter().any(|m| m == stem);
        prod_candidates.push((!hinted, meta.len(), rel));
        if prod_candidates.len() >= 120 {
            break;
        }
    }
    prod_candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)).then_with(|| a.2.cmp(&b.2)));

    let mut matches: Vec<(usize, bool, usize, u64, String, String, usize, usize)> = Vec::new();
    for (not_hinted, byte_len, rel) in prod_candidates {
        let full = root.join(&rel);
        let Some(text) = read_text_regular_file(&full) else {
            continue;
        };
        if !called.iter().any(|id| text.contains(id.as_str())) {
            continue;
        }
        let grammar = olem_proto::GrammarId::from_path(&full);
        let outline = olem_graph::outline::extract_outline(&rel, grammar, &text);
        let hit_sym = outline.symbols.iter().find(|s| {
            let short = s.name.rsplit("::").next().unwrap_or(&s.name);
            !matches!(s.kind.as_str(), "mod" | "imports" | "import" | "impl")
                && called.iter().any(|id| id == short || id == &s.name)
        });
        let Some(sym) = hit_sym else {
            continue;
        };
        let (s, e) = (sym.start_line.max(1), sym.end_line.min(sym.start_line.max(1) + 59));
        let spec = if byte_len > 0
            && byte_len <= VERIFY_SMALL_WHOLE_FILE_MAX_BYTES
            && outline.total_lines <= VERIFY_SMALL_WHOLE_FILE_MAX_LINES
        {
            rel.clone()
        } else {
            format!("{rel}:{s}-{e}")
        };
        let stem = Path::new(&rel).file_stem().and_then(|x| x.to_str()).unwrap_or("");
        let hint_hits = candidate_failure_hint_hits(stem, &sym.name, failure_tokens);
        let span = sym.end_line.saturating_sub(sym.start_line) + 1;
        matches.push((hint_hits, not_hinted, span, byte_len, rel, spec, s, e));
    }
    matches.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.3.cmp(&b.3))
            .then_with(|| a.2.cmp(&b.2))
    });
    matches
        .into_iter()
        .take(limit)
        .map(|(_, _, _, _, rel, spec, s, e)| (rel, spec, s, e))
        .collect()
}

/// A3: Resolves up to 2 direct (1-hop) suspect production source specs called by failing tests
/// plus up to 1 secondary (2-hop) callee helper when a direct façade/pipeline delegates to
/// another production module, prioritizing callees whose names match failure/assertion context.
fn suspect_prod_specs_for_failing_tests(
    root: &Path,
    test_windows: &[(String, Vec<(usize, usize)>)],
    already_seen_prod: &[String],
    failure_tokens: &[String],
) -> Vec<String> {
    let mut called: Vec<String> = Vec::new();
    let mut mod_hints: Vec<String> = Vec::new();
    for (rel, windows) in test_windows.iter().take(2) {
        let Some(text) = read_text_regular_file(&root.join(rel)) else {
            continue;
        };
        let all_lines: Vec<&str> = text.lines().collect();
        for &(s, e) in windows.iter().take(3) {
            let from = s.saturating_sub(1).min(all_lines.len());
            let to = e.min(all_lines.len());
            if from < to {
                let body = all_lines[from..to].join("\n");
                for id in extract_called_identifiers_from_slice(&body) {
                    if !called.contains(&id) {
                        called.push(id);
                    }
                }
            }
        }
        for m in extract_import_module_hints(&text, &called) {
            if !mod_hints.contains(&m) {
                mod_hints.push(m);
            }
        }
    }
    if called.is_empty() {
        return Vec::new();
    }

    let hop1 = resolve_prod_callees_for_identifiers(
        root,
        &called,
        &mod_hints,
        failure_tokens,
        already_seen_prod,
        2,
    );
    let mut specs: Vec<String> = hop1.iter().map(|(_, spec, _, _)| spec.clone()).collect();
    if hop1.is_empty() || specs.len() >= 3 {
        return specs;
    }

    let mut hop2_exclude: Vec<String> = already_seen_prod.to_vec();
    let mut called2: Vec<String> = Vec::new();
    let mut mod_hints2: Vec<String> = Vec::new();
    for (rel, spec, s, e) in &hop1 {
        hop2_exclude.push(rel.clone());
        let Some(text) = read_text_regular_file(&root.join(rel)) else {
            continue;
        };
        let slice_body = if spec.contains(':') {
            let lines: Vec<&str> = text.lines().collect();
            let from = s.saturating_sub(1).min(lines.len());
            let to = (*e).min(lines.len());
            if from < to { lines[from..to].join("\n") } else { String::new() }
        } else {
            text.clone()
        };
        for id in extract_called_identifiers_from_slice(&slice_body) {
            if !called.contains(&id) && !called2.contains(&id) {
                called2.push(id);
            }
        }
        for m in extract_import_module_hints(&text, &called2) {
            if !mod_hints2.contains(&m) {
                mod_hints2.push(m);
            }
        }
    }
    for (_, spec, _, _) in resolve_prod_callees_for_identifiers(
        root,
        &called2,
        &mod_hints2,
        failure_tokens,
        &hop2_exclude,
        1,
    ) {
        if !specs.contains(&spec) {
            specs.push(spec);
        }
    }
    specs
}

/// Builds bounded failing production + test source specs from `VerifyResponse`, skipping
/// compiler warnings, aligning failing test slices to function boundaries, and attaching up to
/// 2 1-hop suspect production callees called by failing tests.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn verify_failure_read_specs(root: &Path, resp: &VerifyResponse) -> Vec<String> {
    let mut order: Vec<String> = Vec::new();
    let mut lines_by_file: std::collections::HashMap<String, Vec<usize>> =
        std::collections::HashMap::new();

    let mut record = |file: String, line: usize| {
        if !lines_by_file.contains_key(&file) {
            order.push(file.clone());
        }
        lines_by_file.entry(file).or_default().push(line);
    };

    if let Some(diag) = resp.diagnostic_snapshot.as_ref() {
        for f in &diag.frames {
            if let (Some(file), Some(line)) = (f.file.as_deref(), f.line)
                && line > 0
                && is_safe_rel_workspace_file(root, file)
            {
                record(file.to_string(), line);
            }
        }
    }
    for (file, line) in extract_output_file_line_sites(root, &resp.output) {
        record(file, line);
    }

    let primary_test_spec = resp
        .diagnostic_snapshot
        .as_ref()
        .and_then(failing_test_read_spec);
    let primary_file = primary_test_spec
        .as_deref()
        .and_then(|spec| spec.split_once(':').map(|(f, _)| f))
        .filter(|f| is_safe_rel_workspace_file(root, f));

    let mut prod_files: Vec<String> = Vec::new();
    let mut test_files: Vec<String> = Vec::new();
    for f in order {
        if is_test_like_rel_path(&f) {
            test_files.push(f);
        } else {
            prod_files.push(f);
        }
    }
    if let Some(pf) = primary_file {
        if is_test_like_rel_path(pf) {
            if let Some(pos) = test_files.iter().position(|f| f == pf) {
                let item = test_files.remove(pos);
                test_files.insert(0, item);
            } else {
                test_files.insert(0, pf.to_string());
            }
        } else if !prod_files.iter().any(|f| f == pf) {
            prod_files.push(pf.to_string());
        }
    }

    // Align test windows to failing test function boundaries and collect them for 1-hop callee lookup.
    let mut aligned_test_windows: Vec<(String, Vec<(usize, usize)>)> = Vec::new();
    for tf in &test_files {
        if let Some(lines) = lines_by_file.get(tf) {
            let wins = align_file_windows_to_symbols(root, tf, lines, 3);
            if !wins.is_empty() {
                aligned_test_windows.push((tf.clone(), wins));
            }
        }
    }

    let failure_tokens = failure_hint_tokens(resp);
    let suspect_prod_specs =
        suspect_prod_specs_for_failing_tests(root, &aligned_test_windows, &prod_files, &failure_tokens);

    let mut specs: Vec<String> = Vec::new();
    let mut seen_spec_files: std::collections::HashSet<String> = std::collections::HashSet::new();
    for file in prod_files.into_iter().take(2) {
        seen_spec_files.insert(file.clone());
        if is_small_whole_file(
            root,
            &file,
            VERIFY_SMALL_WHOLE_FILE_MAX_BYTES,
            VERIFY_SMALL_WHOLE_FILE_MAX_LINES,
        ) {
            specs.push(file);
        } else if let Some(lines) = lines_by_file.get(&file) {
            for (s, e) in align_file_windows_to_symbols(root, &file, lines, 2) {
                specs.push(format!("{file}:{s}-{e}"));
            }
        }
    }
    for sp in suspect_prod_specs {
        let f = sp.split_once(':').map_or(sp.as_str(), |(p, _)| p);
        if seen_spec_files.insert(f.to_string()) {
            specs.push(sp);
        }
    }
    for file in test_files.into_iter().take(2) {
        if specs.len() >= 4 {
            break;
        }
        if !seen_spec_files.insert(file.clone()) {
            continue;
        }
        if is_small_whole_file(
            root,
            &file,
            VERIFY_SMALL_WHOLE_FILE_MAX_BYTES,
            VERIFY_SMALL_WHOLE_FILE_MAX_LINES,
        ) {
            specs.push(file);
        } else if let Some((_, wins)) = aligned_test_windows.iter().find(|(tf, _)| tf == &file)
            && !wins.is_empty()
        {
            for &(s, e) in wins.iter().take(2) {
                specs.push(format!("{file}:{s}-{e}"));
            }
        } else if Some(file.as_str()) == primary_file
            && let Some(ref spec) = primary_test_spec
        {
            specs.push(spec.clone());
        } else if let Some(lines) = lines_by_file.get(&file) {
            for (s, e) in merge_line_windows(lines, 15, 15, 10, 45, 2) {
                specs.push(format!("{file}:{s}-{e}"));
            }
        }
    }
    specs.truncate(4);
    specs
}

pub(crate) fn verify_failure_slice_requests(
    root: &Path,
    resp: &VerifyResponse,
) -> Vec<SliceRequest> {
    let mut order: Vec<String> = Vec::new();
    let mut lines_by_file: std::collections::HashMap<String, Vec<usize>> =
        std::collections::HashMap::new();

    let mut record = |file: String, line: usize| {
        if !lines_by_file.contains_key(&file) {
            order.push(file.clone());
        }
        lines_by_file.entry(file).or_default().push(line);
    };

    if let Some(diag) = resp.diagnostic_snapshot.as_ref() {
        for f in &diag.frames {
            if let (Some(file), Some(line)) = (f.file.as_deref(), f.line)
                && line > 0
                && is_safe_rel_workspace_file(root, file)
            {
                record(file.to_string(), line);
            }
        }
    }
    for (file, line) in extract_output_file_line_sites(root, &resp.output) {
        record(file, line);
    }

    let primary_test_spec = resp
        .diagnostic_snapshot
        .as_ref()
        .and_then(failing_test_read_spec);
    let primary_file = primary_test_spec
        .as_deref()
        .and_then(|spec| spec.split_once(':').map(|(f, _)| f))
        .filter(|f| is_safe_rel_workspace_file(root, f));

    let mut prod_files: Vec<String> = Vec::new();
    let mut test_files: Vec<String> = Vec::new();
    for f in order {
        if is_test_like_rel_path(&f) {
            test_files.push(f);
        } else {
            prod_files.push(f);
        }
    }
    if let Some(pf) = primary_file {
        if is_test_like_rel_path(pf) {
            if let Some(pos) = test_files.iter().position(|f| f == pf) {
                let item = test_files.remove(pos);
                test_files.insert(0, item);
            } else {
                test_files.insert(0, pf.to_string());
            }
        } else if !prod_files.iter().any(|f| f == pf) {
            prod_files.push(pf.to_string());
        }
    }

    let mut aligned_test_windows: Vec<(String, Vec<(usize, usize)>)> = Vec::new();
    for tf in &test_files {
        if let Some(lines) = lines_by_file.get(tf) {
            let wins = align_file_windows_to_symbols(root, tf, lines, 3);
            if !wins.is_empty() {
                aligned_test_windows.push((tf.clone(), wins));
            }
        }
    }

    let failure_tokens = failure_hint_tokens(resp);
    let suspect_prod_specs =
        suspect_prod_specs_for_failing_tests(root, &aligned_test_windows, &prod_files, &failure_tokens);

    let mut requests: Vec<SliceRequest> = Vec::new();
    let mut seen_spec_files: std::collections::HashSet<String> = std::collections::HashSet::new();
    for file in prod_files.into_iter().take(2) {
        seen_spec_files.insert(file.clone());
        if is_small_file_candidate_meta(root, &file, VERIFY_SMALL_WHOLE_FILE_MAX_BYTES) {
            let fb = lines_by_file
                .get(&file)
                .map(|l| merge_line_windows(l, 15, 15, 10, 45, 2))
                .unwrap_or_default();
            requests.push(SliceRequest {
                path: file,
                max_whole_file_lines: Some(VERIFY_SMALL_WHOLE_FILE_MAX_LINES),
                fallback_ranges: fb,
                ..Default::default()
            });
        } else if let Some(lines) = lines_by_file.get(&file) {
            for (s, e) in align_file_windows_to_symbols(root, &file, lines, 2) {
                requests.push(SliceRequest {
                    path: file.clone(),
                    start_line: Some(s),
                    end_line: Some(e),
                    ..Default::default()
                });
            }
        }
    }
    for sp in suspect_prod_specs {
        let sr = crate::engine::parse_read_file_spec(&sp);
        if seen_spec_files.insert(sr.path.clone()) {
            requests.push(sr);
        }
    }
    for file in test_files.into_iter().take(2) {
        if requests.len() >= 4 {
            break;
        }
        if !seen_spec_files.insert(file.clone()) {
            continue;
        }
        let fallback: Vec<(usize, usize)> = if let Some((_, wins)) =
            aligned_test_windows.iter().find(|(tf, _)| tf == &file)
            && !wins.is_empty()
        {
            wins.iter().copied().take(2).collect()
        } else if Some(file.as_str()) == primary_file
            && let Some(ref spec) = primary_test_spec
        {
            let sr = crate::engine::parse_read_file_spec(spec);
            match (sr.start_line, sr.end_line) {
                (Some(s), Some(e)) => vec![(s, e)],
                _ => Vec::new(),
            }
        } else if let Some(lines) = lines_by_file.get(&file) {
            merge_line_windows(lines, 15, 15, 10, 45, 2)
        } else {
            Vec::new()
        };
        push_conditional_or_ranged_slice_requests(
            &mut requests,
            root,
            &file,
            VERIFY_SMALL_WHOLE_FILE_MAX_BYTES,
            VERIFY_SMALL_WHOLE_FILE_MAX_LINES,
            fallback,
            false,
        );
    }
    requests.truncate(4);
    requests
}

fn find_anchor_line_in_file(root: &Path, rel: &str, target: &str) -> Option<usize> {
    let anchor = target.lines().map(str::trim).find(|l| !l.is_empty())?;
    let full = root.join(rel);
    let meta = std::fs::metadata(&full).ok()?;
    if !meta.is_file() || meta.len() > 256 * 1024 {
        return None;
    }
    let content = std::fs::read_to_string(&full).ok()?;
    content
        .lines()
        .enumerate()
        .find_map(|(idx, line)| (line.trim() == anchor).then_some(idx + 1))
        .or_else(|| {
            (anchor.len() >= 12)
                .then(|| {
                    content
                        .lines()
                        .enumerate()
                        .find_map(|(idx, line)| line.contains(anchor).then_some(idx + 1))
                })
                .flatten()
        })
}

/// Builds bounded `read_files` specs for failed `olem_apply` files (with `?fresh` so current
/// numbered lines and `rev` are returned even when an earlier hash or identical file was read),
/// or falls back to `verify_failure_read_specs` when edits committed but inline verification failed.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn apply_failure_read_specs(
    root: &Path,
    req: &ApplyRequest,
    resp: &ApplyResponse,
) -> Vec<String> {
    if !resp.failed_files.is_empty() {
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut specs: Vec<String> = Vec::new();
        for ff in &resp.failed_files {
            if seen.len() >= 2 {
                break;
            }
            if !is_safe_rel_workspace_file(root, &ff.path) || !seen.insert(ff.path.clone()) {
                continue;
            }
            if is_small_whole_file(
                root,
                &ff.path,
                IMPACT_SMALL_WHOLE_FILE_MAX_BYTES,
                IMPACT_SMALL_WHOLE_FILE_MAX_LINES,
            ) {
                specs.push(format!("{}?fresh", ff.path));
                continue;
            }
            let mut focus_lines: Vec<usize> = Vec::new();
            if let Some(ad) = ff.ast_diagnostic.as_ref()
                && ad.line > 0
            {
                focus_lines.push(ad.line);
            }
            for ad in &resp.ast_diagnostics {
                if ad.path == ff.path && ad.line > 0 {
                    focus_lines.push(ad.line);
                }
            }
            for edit in &req.edits {
                match edit {
                    olem_proto::FileEdit::ReplaceLines {
                        path,
                        start_line,
                        end_line,
                        ..
                    } if path == &ff.path => {
                        if *start_line > 0 {
                            focus_lines.push(*start_line);
                        }
                        if *end_line > 0 {
                            focus_lines.push(*end_line);
                        }
                    }
                    olem_proto::FileEdit::ReplaceBlocks { path, blocks, .. } if path == &ff.path => {
                        for b in blocks {
                            if let Some(sl) = b.start_line
                                && sl > 0
                            {
                                focus_lines.push(sl);
                            }
                            if let Some(el) = b.end_line
                                && el > 0
                            {
                                focus_lines.push(el);
                            }
                            if b.start_line.is_none()
                                && b.end_line.is_none()
                                && let Some(line) = find_anchor_line_in_file(root, &ff.path, &b.target)
                            {
                                focus_lines.push(line);
                            }
                        }
                    }
                    _ => {}
                }
            }
            let windows = merge_line_windows(&focus_lines, 12, 16, 10, 55, 2);
            if windows.is_empty() {
                specs.push(format!("{}:1-60?fresh", ff.path));
            } else {
                for (s, e) in windows {
                    specs.push(format!("{}:{s}-{e}?fresh", ff.path));
                }
            }
        }
        return specs;
    }

    if let Some(ref vr) = resp.verify_report
        && !vr.passed
    {
        // Attach fresh slices of the newly edited region(s) first so the model immediately sees
        // the post-edit code & new `rev` without spending a follow-up `olem_explore` round.
        let mut specs: Vec<String> = Vec::new();
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        for f in resp.files.iter().take(2) {
            if !is_safe_rel_workspace_file(root, &f.path) || !seen.insert(f.path.clone()) {
                continue;
            }
            if is_small_whole_file(
                root,
                &f.path,
                VERIFY_SMALL_WHOLE_FILE_MAX_BYTES,
                VERIFY_SMALL_WHOLE_FILE_MAX_LINES,
            ) {
                specs.push(format!("{}?fresh", f.path));
                continue;
            }
            let mut focus_lines: Vec<usize> = Vec::new();
            for cr in &f.changed_ranges {
                for tok in cr.split('-') {
                    if let Ok(n) = tok.trim().trim_start_matches('L').parse::<usize>()
                        && n > 0
                    {
                        focus_lines.push(n);
                    }
                }
            }
            let windows = merge_line_windows(&focus_lines, 10, 12, 10, 50, 2);
            if windows.is_empty() {
                specs.push(format!("{}:1-50?fresh", f.path));
            } else {
                for (s, e) in windows {
                    specs.push(format!("{}:{s}-{e}?fresh", f.path));
                }
            }
        }
        for sp in verify_failure_read_specs(root, vr) {
            let base = sp
                .split_once('?')
                .map_or(sp.as_str(), |(p, _)| p)
                .split_once(':')
                .map_or(sp.as_str(), |(p, _)| p);
            if seen.insert(base.to_string()) {
                specs.push(sp);
            }
        }
        specs.truncate(4);
        return specs;
    }

    Vec::new()
}

pub(crate) fn apply_failure_slice_requests(
    root: &Path,
    req: &ApplyRequest,
    resp: &ApplyResponse,
) -> Vec<SliceRequest> {
    if !resp.failed_files.is_empty() {
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut requests: Vec<SliceRequest> = Vec::new();
        for ff in &resp.failed_files {
            if seen.len() >= 2 {
                break;
            }
            if !is_safe_rel_workspace_file(root, &ff.path) || !seen.insert(ff.path.clone()) {
                continue;
            }
            let is_small_cand =
                is_small_file_candidate_meta(root, &ff.path, IMPACT_SMALL_WHOLE_FILE_MAX_BYTES);
            let mut focus_lines: Vec<usize> = Vec::new();
            if let Some(ad) = ff.ast_diagnostic.as_ref()
                && ad.line > 0
            {
                focus_lines.push(ad.line);
            }
            for ad in &resp.ast_diagnostics {
                if ad.path == ff.path && ad.line > 0 {
                    focus_lines.push(ad.line);
                }
            }
            for edit in &req.edits {
                match edit {
                    olem_proto::FileEdit::ReplaceLines {
                        path,
                        start_line,
                        end_line,
                        ..
                    } if path == &ff.path => {
                        if *start_line > 0 {
                            focus_lines.push(*start_line);
                        }
                        if *end_line > 0 {
                            focus_lines.push(*end_line);
                        }
                    }
                    olem_proto::FileEdit::ReplaceBlocks { path, blocks, .. }
                        if path == &ff.path =>
                    {
                        for b in blocks {
                            if let Some(sl) = b.start_line
                                && sl > 0
                            {
                                focus_lines.push(sl);
                            }
                            if let Some(el) = b.end_line
                                && el > 0
                            {
                                focus_lines.push(el);
                            }
                            if !is_small_cand
                                && b.start_line.is_none()
                                && b.end_line.is_none()
                                && let Some(line) =
                                    find_anchor_line_in_file(root, &ff.path, &b.target)
                            {
                                focus_lines.push(line);
                            }
                        }
                    }
                    _ => {}
                }
            }
            let mut windows = merge_line_windows(&focus_lines, 12, 16, 10, 55, 2);
            if windows.is_empty() {
                windows.push((1, 60));
            }
            push_conditional_or_ranged_slice_requests(
                &mut requests,
                root,
                &ff.path,
                IMPACT_SMALL_WHOLE_FILE_MAX_BYTES,
                IMPACT_SMALL_WHOLE_FILE_MAX_LINES,
                windows,
                true,
            );
        }
        return requests;
    }

    if let Some(ref vr) = resp.verify_report
        && !vr.passed
    {
        let mut requests: Vec<SliceRequest> = Vec::new();
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        for f in resp.files.iter().take(2) {
            if !is_safe_rel_workspace_file(root, &f.path) || !seen.insert(f.path.clone()) {
                continue;
            }
            let mut focus_lines: Vec<usize> = Vec::new();
            for cr in &f.changed_ranges {
                for tok in cr.split('-') {
                    if let Ok(n) = tok.trim().trim_start_matches('L').parse::<usize>()
                        && n > 0
                    {
                        focus_lines.push(n);
                    }
                }
            }
            let mut windows = merge_line_windows(&focus_lines, 10, 12, 10, 50, 2);
            if windows.is_empty() {
                windows.push((1, 50));
            }
            push_conditional_or_ranged_slice_requests(
                &mut requests,
                root,
                &f.path,
                VERIFY_SMALL_WHOLE_FILE_MAX_BYTES,
                VERIFY_SMALL_WHOLE_FILE_MAX_LINES,
                windows,
                true,
            );
        }
        for sr in verify_failure_slice_requests(root, vr) {
            if seen.insert(sr.path.clone()) {
                requests.push(sr);
            }
        }
        requests.truncate(4);
        return requests;
    }

    Vec::new()
}

pub(crate) fn attachable_slices(resp: ExploreResponse) -> Vec<FileSliceResult> {
    resp.results
        .into_iter()
        .filter_map(|item| match item {
            ExploreResultItem::Slices { slices } => Some(slices),
            _ => None,
        })
        .flatten()
        .filter(|slice| {
            !slice.cache_hit
                && !slice.content.is_empty()
                && !["[Error]", "[Redirect]", "[Cache Hit]"].iter().any(|p| slice.content.starts_with(p))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use olem_proto::{EditStatus, VerifyStatus};
    use tempfile::tempdir;

    fn synthetic_impact(inferred: usize) -> ImpactResponse {
        ImpactResponse {
            exact_edges: vec![],
            inferred_edges: (0..inferred)
                .map(|i| olem_proto::SemanticEdge {
                    from_symbol: format!("caller_{i}"),
                    from_file: format!("src/caller_{i}.rs"),
                    from_line: i + 1,
                    to_symbol: format!("target_{i}"),
                    to_file: "src/mcp.rs".into(),
                    to_line: 10,
                    kind: olem_proto::EdgeKind::Calls,
                    source: olem_proto::EdgeSource::SyntaxInferred,
                    detail: String::new(),
                })
                .collect(),
            dynamic_candidates: vec![],
            co_changes: vec![],
            signature_changes: vec![],
            slice: None,
            affected_tests: vec!["tests/a.rs::t1".into(), "tests/b.rs::t2".into()],
            suggested_checks: vec![olem_proto::SuggestedCheck {
                kind: "test".into(),
                target: "olem-host".into(),
                command: Some("cargo test -p olem-host".into()),
                reason: "callers".into(),
            }],
            historical_hints: vec![],
            verify_report: None,
            warnings: Vec::new(),
            duration_ms: 1,
            caller_slices: vec![],
        }
    }

    #[test]
    fn failing_test_read_spec_derives_enclosing_range() {
        let frame = |file: Option<&str>, line: Option<usize>| olem_proto::DapFrameView {
            function: "f".into(),
            file: file.map(String::from),
            line,
            locals: vec![],
        };
        let diag = |frames: Vec<olem_proto::DapFrameView>, slice: &[&str]| {
            olem_proto::FailureDiagnosticSnapshot {
                diagnostic_source: olem_proto::DiagnosticSource::FallbackBacktraceSlice,
                adapter: None,
                fallback_reason: None,
                failed_test: None,
                reason: String::new(),
                frames,
                source_slice: slice.iter().map(|s| s.to_string()).collect(),
                source_file: None,
                source_start_line: None,
                source_end_line: None,
                source_total_lines: None,
                source_rev: None,
                redacted_fields: 0,
                serialized_bytes: 0,
                truncated: false,
            }
        };
        let both = diag(
            vec![
                frame(Some("tests/t.rs"), Some(204)),
                frame(Some("tests/t.rs"), Some(184)),
            ],
            &[],
        );
        assert_eq!(
            failing_test_read_spec(&both).as_deref(),
            Some("tests/t.rs:184-209")
        );
        let sliced = diag(
            vec![frame(Some("tests/t.rs"), Some(204))],
            &["L184: fn t() {", "L204: assert_eq!("],
        );
        assert_eq!(
            failing_test_read_spec(&sliced).as_deref(),
            Some("tests/t.rs:184-209")
        );
        let abs = diag(vec![frame(Some("/x/t.rs"), Some(10))], &["L2: fn t() {"]);
        assert_eq!(failing_test_read_spec(&abs), None);
        let wide = diag(vec![frame(Some("t.rs"), Some(204))], &["L100: fn t() {"]);
        assert_eq!(failing_test_read_spec(&wide), None);
        let lone = diag(vec![frame(Some("t.rs"), Some(204))], &[]);
        assert_eq!(failing_test_read_spec(&lone), None);
    }


    #[test]
    fn impact_followup_read_specs_selects_external_callers_and_cochanges() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("crates/core/src")).unwrap();
        std::fs::create_dir_all(root.join("crates/api/src")).unwrap();
        std::fs::create_dir_all(root.join("crates/worker/src")).unwrap();
        std::fs::create_dir_all(root.join("web/types")).unwrap();
        std::fs::write(
            root.join("crates/core/src/settlement.rs"),
            "pub fn compute_net() -> i64 { 42 }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("crates/api/src/handlers.rs"),
            "pub fn handle() -> i64 { compute_net() }\n",
        )
        .unwrap();
        let mut big_worker = String::new();
        for i in 1..=140 {
            big_worker.push_str(&format!("pub fn worker_line_{i}() {{}}\n"));
        }
        std::fs::write(root.join("crates/worker/src/batch.rs"), big_worker).unwrap();
        std::fs::write(
            root.join("web/types/settlement.ts"),
            "export interface Settlement { net: number; }\n",
        )
        .unwrap();

        let req = ImpactRequest {
            symbols: vec!["compute_net".into()],
            paths: vec!["crates/core/src/settlement.rs".into()],
            ..Default::default()
        };
        let mut resp = synthetic_impact(0);
        resp.exact_edges = vec![
            olem_proto::SemanticEdge {
                from_symbol: "handle".into(),
                from_file: "crates/api/src/handlers.rs".into(),
                from_line: 1,
                to_symbol: "compute_net".into(),
                to_file: "crates/core/src/settlement.rs".into(),
                to_line: 1,
                kind: olem_proto::EdgeKind::Calls,
                source: olem_proto::EdgeSource::SyntaxInferred,
                detail: String::new(),
            },
            olem_proto::SemanticEdge {
                from_symbol: "run_batch".into(),
                from_file: "crates/worker/src/batch.rs".into(),
                from_line: 80,
                to_symbol: "compute_net".into(),
                to_file: "crates/core/src/settlement.rs".into(),
                to_line: 1,
                kind: olem_proto::EdgeKind::Calls,
                source: olem_proto::EdgeSource::SyntaxInferred,
                detail: String::new(),
            },
        ];
        resp.co_changes = vec![olem_proto::CoChangeMatch {
            target_file: "crates/core/src/settlement.rs".into(),
            co_file: "web/types/settlement.ts".into(),
            support: 3,
            total_target_commits: 4,
            confidence: 0.75,
            examples: vec![],
        }];

        let specs = impact_followup_read_specs(root, &req, &resp);
        assert_eq!(
            specs,
            vec![
                "crates/core/src/settlement.rs".to_string(),
                "crates/api/src/handlers.rs".to_string(),
                "crates/worker/src/batch.rs:68-98".to_string(),
                "web/types/settlement.ts".to_string(),
            ]
        );
    }

    #[test]
    fn verify_failure_read_specs_prioritizes_production_and_test_files() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join("tests")).unwrap();
        std::fs::write(
            root.join("src/pagination.rs"),
            "pub fn paginate() -> usize { 0 }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/rollup.rs"),
            "pub fn rollup(v: &[i32]) -> i32 { v[10] }\n",
        )
        .unwrap();
        let mut suite = String::new();
        for i in 1..=150 {
            suite.push_str(&format!("// suite line {i}\n"));
        }
        std::fs::write(root.join("tests/suite.rs"), suite).unwrap();

        let output = "thread 't_page' panicked at tests/suite.rs:118:9:\nassertion failed\n\
            thread 't_rollup' panicked at src/rollup.rs:34:21:\nindex out of bounds\n\
            error: bad type\n  --> src/pagination.rs:18:5\n"
            .to_string();
        let resp = VerifyResponse {
            passed: false,
            commands_succeeded: false,
            exit_code: 101,
            scope: olem_proto::VerifyScope::Full,
            verified_scope: olem_proto::VerifiedCoverage::Uncovered,
            toolchain: "cargo".into(),
            executed_targets: vec!["cargo test".into()],
            executed_test_count: Some(3),
            zero_tests_executed: false,
            selection_rationale: "full".into(),
            uncovered_scope: vec![],
            shell_checks: vec![],
            raw_bytes: output.len(),
            folded_bytes: output.len(),
            output,
            spill_id: None,
            input_snapshot_id: String::new(),
            plan_id: String::new(),
            sandbox_backend: String::new(),
            tainted_by_concurrent_edit: false,
            workspace_cloned: true,
            write_fenced: false,
            network_isolated: false,
            snapshot_isolated: true,
            queue_wait_ms: 0,
            duration_ms: 10,
            diagnostic_snapshot: None,
            mutation_report: None,
            persistence_warning: None,
            phase_timings: None,
        };

        let specs = verify_failure_read_specs(root, &resp);
        assert_eq!(
            specs,
            vec![
                "src/rollup.rs".to_string(),
                "src/pagination.rs".to_string(),
                "tests/suite.rs:103-133".to_string(),
            ]
        );
    }

    #[test]
    fn apply_failure_read_specs_attaches_fresh_slices_for_failed_edits_and_inline_verify_failures() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/small.rs"), "pub fn ok() -> i32 { 1 }\n").unwrap();
        let mut big = String::new();
        for i in 1..=140 {
            if i == 80 {
                big.push_str("pub fn target_anchor_fn() -> i32 { 80 }\n");
            } else {
                big.push_str(&format!("// line {i}\n"));
            }
        }
        std::fs::write(root.join("src/big.rs"), big).unwrap();

        let req = ApplyRequest {
            edits: vec![
                olem_proto::FileEdit::ReplaceLines {
                    path: "src/small.rs".into(),
                    start_line: 1,
                    end_line: 1,
                    replacement: "pub fn ok() -> i32 { 2 }".into(),
                    rev: Some("deadbe".into()),
                },
                olem_proto::FileEdit::ReplaceBlocks {
                    path: "src/big.rs".into(),
                    blocks: vec![olem_proto::TextBlock {
                        target: "pub fn target_anchor_fn() -> i32 { 80 }\n// stale".into(),
                        replacement: "pub fn target_anchor_fn() -> i32 { 81 }".into(),
                        start_line: None,
                        end_line: None,
                        replace_all: false,
                    }],
                    rev: None,
                },
            ],
            ..Default::default()
        };
        let failed_resp = ApplyResponse {
            op_id: Some("op-1".into()),
            edit_status: EditStatus::AbortedConflict,
            verify_status: VerifyStatus::SkippedEditAborted,
            files: vec![],
            failed_files: vec![
                olem_proto::FailedFileEdit {
                    path: "src/small.rs".into(),
                    error: "stale rev".into(),
                    ast_diagnostic: None,
                },
                olem_proto::FailedFileEdit {
                    path: "src/big.rs".into(),
                    error: "target not found".into(),
                    ast_diagnostic: None,
                },
            ],
            ast_diagnostics: vec![],
            error: None,
            verify_report: None,
        };
        assert_eq!(
            apply_failure_read_specs(root, &req, &failed_resp),
            vec![
                "src/small.rs?fresh".to_string(),
                "src/big.rs:68-96?fresh".to_string(),
            ]
        );

        // Case B: edits committed cleanly, inline verify failed -> delegates to verify_failure_read_specs
        let verify_failed_resp = ApplyResponse {
            op_id: Some("op-2".into()),
            edit_status: EditStatus::Committed,
            verify_status: VerifyStatus::Failed,
            files: vec![],
            failed_files: vec![],
            ast_diagnostics: vec![],
            error: None,
            verify_report: Some(VerifyResponse {
                passed: false,
                commands_succeeded: false,
                exit_code: 101,
                scope: olem_proto::VerifyScope::Affected,
                verified_scope: olem_proto::VerifiedCoverage::Uncovered,
                toolchain: "cargo".into(),
                executed_targets: vec!["cargo test".into()],
                executed_test_count: Some(1),
                zero_tests_executed: false,
                selection_rationale: "affected".into(),
                uncovered_scope: vec![],
                shell_checks: vec![],
                raw_bytes: 50,
                folded_bytes: 50,
                output: "thread 't' panicked at src/small.rs:1:1:\nfailed".into(),
                spill_id: None,
                input_snapshot_id: String::new(),
                plan_id: String::new(),
                sandbox_backend: String::new(),
                tainted_by_concurrent_edit: false,
                workspace_cloned: true,
                write_fenced: false,
                network_isolated: false,
                snapshot_isolated: true,
                queue_wait_ms: 0,
                duration_ms: 5,
                diagnostic_snapshot: None,
                mutation_report: None,
                persistence_warning: None,
            phase_timings: None,
            }),
        };
        assert_eq!(
            apply_failure_read_specs(root, &ApplyRequest::default(), &verify_failed_resp),
            vec!["src/small.rs".to_string()]
        );
    }

    #[test]
    fn b3_a3_verify_failure_skips_warnings_aligns_tests_and_attaches_suspect_prod() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join("tests")).unwrap();
        std::fs::write(
            root.join("src/telemetry_legacy.rs"),
            "pub fn unused_metric() -> usize {\n    42\n}\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/pagination.rs"),
            "pub fn paginate_items(items: &[i32], page: usize, size: usize) -> &[i32] {\n    let start = page * size;\n    let end = (start + size).min(items.len());\n    &items[start..end]\n}\n",
        )
        .unwrap();
        let mut suite = String::from("use mycrate::pagination::paginate_items;\n\n");
        for i in 0..18 {
            suite.push_str(&format!(
                "#[test]\nfn ok_test_{i}() {{\n    assert_eq!(1, 1);\n}}\n"
            ));
        }
        suite.push_str("\n#[test]\nfn pagination_first_page_fails() {\n    let got = paginate_items(&[1, 2, 3, 4], 1, 2);\n    assert_eq!(got, &[1, 2]);\n}\n");
        std::fs::write(root.join("tests/suite.rs"), &suite).unwrap();
        let output = "\
warning: function `unused_metric` is never used
  --> src/telemetry_legacy.rs:1:8
   |
 1 | pub fn unused_metric() -> usize {
   |        ^^^^^^^^^^^^^
   |
   = note: `#[warn(dead_code)]` on by default

thread 'pagination_first_page_fails' panicked at tests/suite.rs:79:5:
assertion `left == right` failed
  left: [3, 4]
 right: [1, 2]
";
        let resp = VerifyResponse {
            passed: false,
            commands_succeeded: false,
            exit_code: 101,
            scope: olem_proto::VerifyScope::Full,
            verified_scope: olem_proto::VerifiedCoverage::Uncovered,
            toolchain: "cargo".into(),
            executed_targets: vec!["cargo test".into()],
            executed_test_count: Some(2),
            zero_tests_executed: false,
            selection_rationale: "full".into(),
            uncovered_scope: vec![],
            shell_checks: vec![],
            raw_bytes: output.len(),
            folded_bytes: output.len(),
            output: output.into(),
            spill_id: None,
            input_snapshot_id: String::new(),
            plan_id: String::new(),
            sandbox_backend: String::new(),
            tainted_by_concurrent_edit: false,
            workspace_cloned: true,
            write_fenced: false,
            network_isolated: false,
            snapshot_isolated: true,
            queue_wait_ms: 0,
            duration_ms: 10,
            diagnostic_snapshot: None,
            mutation_report: None,
            persistence_warning: None,
            phase_timings: None,
        };
        let specs = verify_failure_read_specs(root, &resp);
        assert!(
            !specs.iter().any(|s| s.contains("telemetry_legacy.rs")),
            "warning-only file must not be attached: {specs:?}"
        );
        assert!(
            specs.iter().any(|s| s == "src/pagination.rs" || s.starts_with("src/pagination.rs:")),
            "1-hop suspect production file must be attached: {specs:?}"
        );
        assert!(
            specs.iter().any(|s| s.starts_with("tests/suite.rs:")),
            "failing test slice must be attached: {specs:?}"
        );
    }

    #[test]
    fn b5_impact_followup_includes_small_module_edge() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/core.rs"), "pub fn fee() -> i64 { 1 }\n").unwrap();
        std::fs::write(
            root.join("src/audit.rs"),
            "use crate::core::fee;\npub fn log_fee() -> i64 { fee() }\n",
        )
        .unwrap();
        let req = ImpactRequest {
            paths: vec!["src/core.rs".into()],
            run_checks: false,
            ..Default::default()
        };
        let resp = ImpactResponse {
            exact_edges: vec![olem_proto::SemanticEdge {
                from_file: "src/audit.rs".into(),
                from_symbol: "<module>".into(),
                from_line: 1,
                to_file: "src/core.rs".into(),
                to_symbol: "fee".into(),
                to_line: 1,
                kind: olem_proto::EdgeKind::References,
                source: olem_proto::EdgeSource::SyntaxInferred,
                detail: String::new(),
            }],
            inferred_edges: vec![],
            dynamic_candidates: vec![],
            co_changes: vec![],
            signature_changes: vec![],
            slice: None,
            affected_tests: vec![],
            suggested_checks: vec![olem_proto::SuggestedCheck {
                kind: "test".into(),
                target: "cargo".into(),
                command: Some("cargo test".into()),
                reason: "unit test".into(),
            }],
            historical_hints: vec![],
            verify_report: None,
            warnings: Vec::new(),
            duration_ms: 2,
            caller_slices: vec![],
        };
        let specs = impact_followup_read_specs(root, &req, &resp);
        assert!(
            specs.iter().any(|s| s == "src/audit.rs"),
            "small <module>-edge file must be attached: {specs:?}"
        );
        assert_eq!(specs.first().map(String::as_str), Some("src/core.rs"), "small edit target must come first: {specs:?}");
    }

    #[test]
    fn impact_followup_balances_s3_type_cochange_and_s7_fn_signature_compression() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("crates/core/src")).unwrap();
        std::fs::create_dir_all(root.join("crates/api/src")).unwrap();
        std::fs::create_dir_all(root.join("tests")).unwrap();
        std::fs::create_dir_all(root.join("web/types")).unwrap();
        std::fs::write(root.join("crates/core/src/settlement.rs"), "pub struct SettlementRecord { pub id: i64 }\npub fn build_settlement_record() -> SettlementRecord { SettlementRecord { id: 1 } }\n").unwrap();
        std::fs::write(root.join("crates/api/src/handlers.rs"), "pub fn h() { let _ = build_settlement_record(); }\n").unwrap();
        std::fs::write(root.join("tests/api_test.rs"), "#[test] fn t() {}\n").unwrap();
        std::fs::write(root.join("web/types/settlement.ts"), "export interface SettlementRecordDto { id: number; }\n").unwrap();

        let mut resp = synthetic_impact(0);
        resp.exact_edges = vec![olem_proto::SemanticEdge {
            from_file: "crates/api/src/handlers.rs".into(),
            from_symbol: "h".into(),
            from_line: 1,
            to_file: "crates/core/src/settlement.rs".into(),
            to_symbol: "build_settlement_record".into(),
            to_line: 2,
            kind: olem_proto::EdgeKind::Calls,
            source: olem_proto::EdgeSource::SyntaxInferred,
            detail: String::new(),
        }];
        resp.affected_tests = vec!["tests/api_test.rs".into()];
        resp.co_changes = vec![olem_proto::CoChangeMatch {
            target_file: "crates/core/src/settlement.rs".into(),
            co_file: "web/types/settlement.ts".into(),
            support: 6,
            total_target_commits: 6,
            confidence: 1.0,
            examples: vec![olem_proto::CoChangeExample {
                commit: "ee75013".into(),
                subject: "feat: init".into(),
                lines: vec!["+ id: number;".into()],
            }],
        }];

        // S7-style function-only signature change with commit examples -> target + caller + test attached, co-change TS body skipped
        let s7_req = ImpactRequest {
            symbols: vec!["build_settlement_record".into()],
            paths: vec!["crates/core/src/settlement.rs".into()],
            ..Default::default()
        };
        let s7_specs = impact_followup_read_specs(root, &s7_req, &resp);
        assert_eq!(
            s7_specs,
            vec![
                "crates/core/src/settlement.rs".to_string(),
                "crates/api/src/handlers.rs".to_string(),
                "tests/api_test.rs".to_string(),
            ]
        );

        // S3-style struct/data change -> co-change TS body IS attached after target + caller + test
        let s3_req = ImpactRequest {
            symbols: vec!["build_settlement_record".into(), "SettlementRecord".into()],
            paths: vec!["crates/core/src/settlement.rs".into()],
            ..Default::default()
        };
        let s3_specs = impact_followup_read_specs(root, &s3_req, &resp);
        assert!(s3_specs.contains(&"web/types/settlement.ts".to_string()), "{s3_specs:?}");
    }

    #[test]
    fn inline_verify_failure_attaches_committed_edited_region_fresh() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join("tests")).unwrap();
        let mut prod = String::new();
        for i in 1..=120 {
            prod.push_str(&format!("pub fn f_{i}() -> i32 {{ {i} }}\n"));
        }
        std::fs::write(root.join("src/firewall.rs"), prod).unwrap();
        std::fs::write(
            root.join("tests/fw_test.rs"),
            "#[test]\nfn blocks_secret() {\n    assert_eq!(1, 2);\n}\n",
        )
        .unwrap();

        let req = ApplyRequest {
            edits: vec![olem_proto::FileEdit::ReplaceLines {
                path: "src/firewall.rs".into(),
                start_line: 40,
                end_line: 45,
                replacement: "pub fn f_40() -> i32 { 400 }".into(),
                rev: Some("abc123".into()),
            }],
            ..Default::default()
        };
        let resp = ApplyResponse {
            op_id: Some("op-inline".into()),
            edit_status: EditStatus::Committed,
            verify_status: VerifyStatus::Failed,
            files: vec![olem_proto::EditedFileSummary {
                path: "src/firewall.rs".into(),
                encoding: String::new(),
                line_ending: String::new(),
                old_hash: "0".into(),
                new_hash: "1".into(),
                bytes_before: 1000,
                bytes_after: 1005,
                changed_ranges: vec!["L40-L45".into()],
                modified_symbols: vec![],
                notes: vec![],
            }],
            failed_files: vec![],
            ast_diagnostics: vec![],
            error: None,
            verify_report: Some(VerifyResponse {
                passed: false,
                commands_succeeded: false,
                exit_code: 101,
                scope: olem_proto::VerifyScope::Affected,
                verified_scope: olem_proto::VerifiedCoverage::Uncovered,
                toolchain: "cargo".into(),
                executed_targets: vec!["cargo test".into()],
                executed_test_count: Some(1),
                zero_tests_executed: false,
                selection_rationale: "affected".into(),
                uncovered_scope: vec![],
                shell_checks: vec![],
                raw_bytes: 60,
                folded_bytes: 60,
                output: "thread 'blocks_secret' panicked at tests/fw_test.rs:3:5:\nfailed".into(),
                spill_id: None,
                input_snapshot_id: String::new(),
                plan_id: String::new(),
                sandbox_backend: String::new(),
                tainted_by_concurrent_edit: false,
                workspace_cloned: true,
                write_fenced: false,
                network_isolated: false,
                snapshot_isolated: true,
                queue_wait_ms: 0,
                duration_ms: 5,
                diagnostic_snapshot: None,
                mutation_report: None,
                persistence_warning: None,
            phase_timings: None,
            }),
        };
        let specs = apply_failure_read_specs(root, &req, &resp);
        assert!(
            specs
                .iter()
                .any(|s| s.starts_with("src/firewall.rs:") && s.ends_with("?fresh")),
            "committed edited region must be attached with ?fresh: {specs:?}"
        );
        assert!(
            specs.iter().any(|s| s.starts_with("tests/fw_test.rs")),
            "failing test must also be attached: {specs:?}"
        );
    }

    #[test]
    fn verify_failure_attaches_two_hop_helper_callee_from_wrapper_pipeline() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join("tests")).unwrap();
        std::fs::write(
            root.join("src/cap.rs"),
            "pub fn clamp_val(v: i64) -> i64 { v }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/rounding.rs"),
            "pub fn round_half_even(v: i64) -> i64 {\n    let q = v / 2;\n    q * 2\n}\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/pipeline.rs"),
            "use crate::cap::clamp_val;\nuse crate::rounding::round_half_even;\npub fn process_batch(v: i64) -> i64 {\n    clamp_val(round_half_even(v))\n}\n",
        )
        .unwrap();
        std::fs::write(
            root.join("tests/noisy.rs"),
            "use demo::pipeline::process_batch;\n#[test]\nfn checks_credit_memo() {\n    assert_eq!(process_batch(-5), -2, \"must round half-to-even\");\n}\n",
        )
        .unwrap();
        let resp = VerifyResponse {
            passed: false,
            commands_succeeded: false,
            exit_code: 101,
            scope: olem_proto::VerifyScope::Full,
            verified_scope: olem_proto::VerifiedCoverage::Uncovered,
            toolchain: "cargo".into(),
            executed_targets: vec!["cargo test".into()],
            executed_test_count: Some(1),
            zero_tests_executed: false,
            selection_rationale: "full".into(),
            uncovered_scope: vec![],
            shell_checks: vec![],
            raw_bytes: 120,
            folded_bytes: 120,
            output: "thread 'checks_credit_memo' panicked at tests/noisy.rs:4:5:\nassertion `left == right` failed: must round half-to-even".into(),
            spill_id: None,
            input_snapshot_id: String::new(),
            plan_id: String::new(),
            sandbox_backend: String::new(),
            tainted_by_concurrent_edit: false,
            workspace_cloned: true,
            write_fenced: false,
            network_isolated: false,
            snapshot_isolated: true,
            queue_wait_ms: 0,
            duration_ms: 5,
            diagnostic_snapshot: None,
            mutation_report: None,
            persistence_warning: None,
            phase_timings: None,
        };
        let specs = verify_failure_read_specs(root, &resp);
        assert!(specs.iter().any(|s| s == "src/pipeline.rs"), "1-hop pipeline missing: {specs:?}");
        assert!(specs.iter().any(|s| s == "src/rounding.rs"), "2-hop rounding helper must outrank smaller cap.rs via failure context: {specs:?}");
        assert!(specs.iter().any(|s| s.starts_with("tests/noisy.rs")), "failing test missing: {specs:?}");
    }
}
