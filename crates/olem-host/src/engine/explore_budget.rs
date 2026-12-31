use super::explore::{ExploreDocuments, format_and_redact_prefix, format_and_redact_slice_lines};
use super::*;
use crate::followup::is_real_slice;
use crate::mcp::{
    explore_item_text_len, explore_response_text_len, format_not_shown_list, outline_text_len,
    slice_section_len, text_len, write_matches, write_outline_section, write_outline_symbol_line,
};
use olem_graph::rank::ranked_match_indices;
use olem_proto::SymbolEntry;
use olem_proto::query_args::{read_range, read_request};

const JOIN_BYTES: usize = 2;
pub(super) const MIN_TOTAL_BUDGET_BYTES: usize = 2048;
const OUTLINE_CONVERSION_BUDGET_BYTES: usize = 2_500;
const OUTLINE_CONVERSION_SOLO_BUDGET_BYTES: usize = 4_500;
const OUTLINE_CONVERSION_MIN_REMAINING_BYTES: usize = 300;
const PARTIAL_TRIM_MIN_REMAINING_BYTES: usize = 950;
const OVERFLOW_SHRINK_MIN_LINES: usize = 8;
const SOFT_CO_OUTLINE_PER_FILE_BYTES: usize = 1_500;
const SOFT_CO_OUTLINE_TOTAL_BYTES: usize = 4_000;
const SOFT_SOLO_OUTLINE_PER_FILE_BYTES: usize = 3_500;
const SOFT_SOLO_OUTLINE_TOTAL_BYTES: usize = 12_000;
const SOFT_MIXED_WHOLE_FILE_BYTES: usize = 8 * 1024;
const SOFT_MIXED_WHOLE_TOTAL_BYTES: usize = 16 * 1024;
const SOFT_BATCH_WHOLE_TOTAL_MAX_BYTES: usize = 36 * 1024;
const SOFT_SOLO_WHOLE_FILE_BYTES: usize = 24 * 1024;
const SOFT_CONVERTED_OUTLINE_BUDGET_BYTES: usize = 1_800;
// Automatic source slices need concrete search evidence. The threshold is kept
// as an integer percentage so the decision is deterministic across platforms.
const AUTO_SLICE_MIN_CONFIDENCE: u8 = 70;
const AUTO_SLICE_NEAR_FULL_NUMERATOR: usize = 4;
const AUTO_SLICE_NEAR_FULL_DENOMINATOR: usize = 5;

/// Returns `(single_file_limit, batch_total_limit)` for unranged whole-file soft outline conversion.
/// Solo reads keep the `24 KB` guard; mixed discovery+read calls keep tight `8 KB / 16 KB` limits;
/// pure multi-file batch reads scale with `slice_budget` up to `36 KB` total (`<= 24 KB` per file)
/// so large-window hosts avoid unnecessary pagination while small-window hosts stay unchanged.
fn whole_file_soft_limits(has_qo: bool, real_count: usize, slice_budget: usize) -> (usize, usize) {
    if !has_qo && real_count <= 1 {
        return (SOFT_SOLO_WHOLE_FILE_BYTES, SOFT_SOLO_WHOLE_FILE_BYTES);
    }
    if has_qo {
        return (SOFT_MIXED_WHOLE_FILE_BYTES, SOFT_MIXED_WHOLE_TOTAL_BYTES);
    }
    let total_limit = (slice_budget.saturating_mul(3) / 4)
        .min(SOFT_BATCH_WHOLE_TOTAL_MAX_BYTES)
        .max(SOFT_MIXED_WHOLE_TOTAL_BYTES.min(slice_budget));
    let single_limit = (total_limit.saturating_mul(2) / 3)
        .clamp(SOFT_MIXED_WHOLE_FILE_BYTES, SOFT_SOLO_WHOLE_FILE_BYTES)
        .min(total_limit);
    (single_limit, total_limit)
}

fn suggested_outline_read_end(total_lines: usize, raw_bytes: usize, follow_budget: usize) -> usize {
    let total = total_lines.max(1);
    let avg_line_bytes = (raw_bytes / total).max(24);
    let target_bytes = (follow_budget.saturating_mul(3) / 4).max(1_600);
    (target_bytes / avg_line_bytes).clamp(20, 600).min(total)
}

fn outline_prefix_mask_text_len(o: &FileOutline, keep_prefix: usize, pinned: &[bool]) -> usize {
    let symbols = o
        .symbols
        .iter()
        .zip(pinned)
        .enumerate()
        .filter_map(|(i, (s, pin))| (i < keep_prefix || *pin).then_some(s));
    text_len(|out| write_outline_section(out, o, symbols, &mut false))
}

fn effective_slice_section_len(s: &FileSliceResult, shortcut: Option<&DeferredSource>) -> usize {
    match shortcut {
        Some(sc) => slice_section_len(s) + 1 + sc.estimated_content_bytes,
        None => slice_section_len(s),
    }
}

pub(super) struct BudgetReport {
    pub raw_bytes: u64,
    pub folded_bytes: u64,
}

fn slice_len(s: &FileSliceResult) -> usize {
    slice_section_len(s) + JOIN_BYTES
}

fn section_total(item: &ExploreResultItem) -> usize {
    match item {
        ExploreResultItem::Slices { slices } => slices.iter().map(slice_len).sum(),
        ExploreResultItem::Outlines { outlines } if outlines.is_empty() => 0,
        other => explore_item_text_len(other) + JOIN_BYTES,
    }
}

fn spill_bytes(results: &[ExploreResultItem]) -> usize {
    results
        .iter()
        .filter(|item| matches!(item, ExploreResultItem::Spill(_)))
        .map(section_total)
        .sum()
}

/// Reserve empty answers and retry offsets first. Otherwise a full batch can
/// lose its last pages and count the dropped retry instructions as savings.
fn fit_spill_pages(results: &mut [ExploreResultItem], capacity: usize, other: usize) -> Result<()> {
    let single = results.len() == 1;
    let mut remaining = capacity;
    let mut reserved = 0;
    let mut pages = Vec::new();
    for item in results {
        let ExploreResultItem::Spill(page) = item else {
            continue;
        };
        if page.chunks.is_empty() {
            remaining = remaining.saturating_sub(section_total(item));
            continue;
        }
        let first = text_len(|out| crate::mcp::write_spill_page(out, page, 1)) + JOIN_BYTES;
        let retry = if first > capacity {
            let needed = first - JOIN_BYTES;
            anyhow::ensure!(
                !single,
                "stage=explore_budget: one spill chunk requires max_inline_bytes >= {needed}"
            );
            format!(
                "[Retry {} offset={} with max_inline_bytes >= {needed}]",
                page.spill_id, page.offset
            )
        } else {
            format!("[Retry {} offset={}]", page.spill_id, page.offset)
        };
        reserved += retry.len() + JOIN_BYTES;
        pages.push((item, retry, first));
    }
    // Leave up to half for co-requested source before dividing the rest in query order.
    remaining -= other
        .min(capacity / 2)
        .min(remaining.saturating_sub(reserved));
    let count = pages.len();
    for (index, (item, retry, first)) in pages.into_iter().enumerate() {
        let ExploreResultItem::Spill(page) = item else {
            unreachable!()
        };
        let share = remaining / (count - index);
        reserved -= retry.len() + JOIN_BYTES;
        let available = remaining.saturating_sub(reserved);
        let size =
            |count| text_len(|out| crate::mcp::write_spill_page(out, page, count)) + JOIN_BYTES;
        let full = page.chunks.len();
        let used = size(full);
        if used <= share.min(available) {
            remaining -= used;
            continue;
        }
        let allot = share.max(first).min(available);
        if let Some(count) = largest_fitting(1, full, |n| size(n) <= allot) {
            remaining -= size(count);
            if count < full {
                page.chunks.truncate(count);
                page.next_offset = Some(page.offset + count);
            }
        } else {
            remaining = remaining.saturating_sub(retry.len() + JOIN_BYTES);
            *item = ExploreResultItem::Note { text: retry };
        }
    }
    Ok(())
}

fn results_total(results: &[ExploreResultItem]) -> usize {
    results.iter().map(section_total).sum()
}

fn is_discovery_item(item: &ExploreResultItem) -> bool {
    matches!(
        item,
        ExploreResultItem::Matches { .. }
            | ExploreResultItem::Git { .. }
            | ExploreResultItem::Svn { .. }
            | ExploreResultItem::Outlines { .. }
            | ExploreResultItem::Note { .. }
    )
}

fn has_queries_or_outlines(items: &[ExploreResultItem]) -> bool {
    items.iter().any(|item| {
        matches!(
            item,
            ExploreResultItem::Matches { .. }
                | ExploreResultItem::Git { .. }
                | ExploreResultItem::Svn { .. }
                | ExploreResultItem::Outlines { .. }
        )
    })
}

fn response_overhead(resp: &ExploreResponse, root: Option<&Path>) -> usize {
    let header = resp
        .snapshot_id()
        .map_or(0, |id| crate::mcp::snapshot_header(id).len());
    header
        + crate::mcp::explore_problem_header(resp).map_or(0, |text| text.len())
        + crate::mcp::redacted_section(resp, root).map_or(0, |text| text.len() + JOIN_BYTES)
}

// Every discovery result normally retains at least one match or heading. A large
// batch can exceed the limit even after the last source preview has been deferred.
fn fit_remaining_sections(resp: &mut ExploreResponse, budget: usize) -> Result<()> {
    const NOTICE: &str = "[Results shortened for budget. Request fewer files or queries, or increase max_inline_bytes.]";
    let failed = resp.all_failed();
    let mut remaining = budget.saturating_sub(NOTICE.len() + JOIN_BYTES);
    resp.results.retain_mut(|item| {
        let size = section_total(item);
        if charge(&mut remaining, size) {
            return true;
        }
        match item {
            ExploreResultItem::Outlines { outlines } => {
                outlines.retain(|o| charge(&mut remaining, outline_text_len(o) + JOIN_BYTES));
                !outlines.is_empty()
            }
            ExploreResultItem::Slices { slices } => {
                slices.retain(|s| charge(&mut remaining, slice_len(s)));
                !slices.is_empty()
            }
            ExploreResultItem::Error { message, .. } => {
                let avail = remaining.saturating_sub(size - message.len());
                if avail < 64 {
                    return false;
                }
                // The message begins with the offending input and ends with the parser's reason.
                let side = (avail - 3) / 2;
                message.replace_range(
                    message.floor_char_boundary(side)
                        ..message.ceil_char_boundary(message.len() - side),
                    "…",
                );
                remaining = 0;
                true
            }
            _ => false,
        }
    });
    if failed {
        anyhow::ensure!(
            !resp.results.is_empty(),
            "stage=explore_budget: file errors exceed max_inline_bytes; request fewer files or shorter paths"
        );
        // A Note item would make all_failed() report success.
        resp.summary = Some(NOTICE.to_owned());
    } else {
        resp.results.push(ExploreResultItem::Note {
            text: NOTICE.to_owned(),
        });
    }
    Ok(())
}

fn largest_fitting(lo: usize, hi: usize, mut fits: impl FnMut(usize) -> bool) -> Option<usize> {
    if lo > hi || !fits(lo) {
        return None;
    }
    let (mut good, mut bad) = (lo, hi + 1);
    while bad - good > 1 {
        let mid = good + (bad - good) / 2;
        if fits(mid) {
            good = mid;
        } else {
            bad = mid;
        }
    }
    Some(good)
}

fn water_fill(sizes: &[usize], budget: usize) -> Vec<usize> {
    let mut order: Vec<usize> = (0..sizes.len()).collect();
    order.sort_by_key(|&i| sizes[i]);
    let (mut remaining, mut out) = (budget, vec![0usize; sizes.len()]);
    for (rank, &i) in order.iter().enumerate() {
        let allot = sizes[i].min(remaining / (sizes.len() - rank));
        out[i] = allot;
        remaining -= allot;
    }
    out
}

fn degrade_matches(
    item: &ExploreResultItem,
    target: usize,
) -> (ExploreResultItem, Option<ExploreResultItem>) {
    let ExploreResultItem::Matches {
        query_index,
        total_matches,
        matches,
        files,
        not_shown: prior_not_shown,
        pattern,
        count_truncated,
    } = item
    else {
        return (item.clone(), None);
    };
    let qi = *query_index;
    let with = |matches: Vec<SearchMatch>, files: Vec<String>| ExploreResultItem::Matches {
        query_index: qi,
        pattern: pattern.clone(),
        total_matches: *total_matches,
        count_truncated: *count_truncated,
        matches,
        files,
        not_shown: Vec::new(),
    };

    let fits = |files: &[String], indices: &[usize]| {
        text_len(|out| {
            write_matches(
                out,
                qi,
                pattern,
                *total_matches,
                *count_truncated,
                files,
                indices.iter().map(|&i| &matches[i]),
            )
        }) <= target
    };
    if !files.is_empty() {
        let k = largest_fitting(1, files.len(), |k| fits(&files[..k], &[])).unwrap_or(1);
        if k >= files.len() {
            return (item.clone(), None);
        }
        return (
            with(Vec::new(), files[..k].to_vec()),
            Some(ExploreResultItem::Note {
                text: format!("[q#{qi}: +{} more files (budget)]", files.len() - k),
            }),
        );
    }
    if matches.is_empty() {
        return (item.clone(), None);
    }

    let mut ranked = ranked_match_indices(matches);
    let mut probe = Vec::with_capacity(matches.len());
    let n = largest_fitting(1, matches.len(), |n| {
        probe.clear();
        probe.extend_from_slice(&ranked[..n]);
        probe.sort_unstable();
        fits(&[], &probe)
    })
    .unwrap_or(1);
    if n == matches.len() {
        return (item.clone(), None);
    }
    ranked.truncate(n);
    ranked.sort_unstable();

    // Preserve first-seen file order when omitted counts tie.
    let mut kept = Vec::with_capacity(n);
    let mut positions = HashMap::new();
    let mut omitted = Vec::new();
    for (i, m) in matches.iter().enumerate() {
        let pos = *positions.entry(m.path.as_str()).or_insert_with(|| {
            omitted.push((m.path.as_str(), 0usize));
            omitted.len() - 1
        });
        if ranked.get(kept.len()) == Some(&i) {
            kept.push(m.clone());
        } else {
            omitted[pos].1 += 1;
        }
    }
    omitted.retain(|&(_, count)| count != 0);
    for (path, n) in prior_not_shown {
        match omitted.iter_mut().find(|(p, _)| *p == path.as_str()) {
            Some(entry) => entry.1 += n,
            None => omitted.push((path.as_str(), *n)),
        }
    }
    omitted.sort_by_key(|&(_, n)| std::cmp::Reverse(n));
    let note = ExploreResultItem::Note {
        text: format!(
            "[q#{qi}: showing {}/{} matches (budget). Not shown: {}. Narrow with path/glob or a more specific pattern.]",
            kept.len(),
            (*total_matches).max(matches.len()),
            format_not_shown_list(&omitted)
        ),
    };
    (with(kept, Vec::new()), Some(note))
}

fn charge(available: &mut usize, size: usize) -> bool {
    if size > *available {
        return false;
    }
    *available -= size;
    true
}

fn fitting_lines(lines: &[&str], mut available: usize) -> usize {
    lines
        .iter()
        .take_while(|line| charge(&mut available, line.len() + 1))
        .count()
}

fn degrade_vcs(item: &ExploreResultItem, target: usize) -> ExploreResultItem {
    if let ExploreResultItem::Svn {
        query_index,
        args,
        output,
    } = item
    {
        let notice = "… [svn output truncated; narrow the revision range or path]";
        let lines: Vec<_> = output.lines().collect();
        let overhead = explore_item_text_len(item) - output.len() + notice.len() + 1;
        let kept = fitting_lines(&lines, target.saturating_sub(overhead));
        return ExploreResultItem::Svn {
            query_index: *query_index,
            args: args.clone(),
            output: format!("{}\n{notice}", lines[..kept].join("\n")),
        };
    }
    let ExploreResultItem::Git {
        query_index,
        args,
        output,
        file,
    } = item
    else {
        return item.clone();
    };
    let lines: Vec<&str> = output.lines().collect();
    if let Some(file) = file {
        let mut view = file.clone();
        view.end_line = 0;
        let header = explore_item_text_len(&ExploreResultItem::Git {
            query_index: *query_index,
            args: args.clone(),
            output: String::new(),
            file: Some(view.clone()),
        });
        // Both the end line and the continuation start may gain digits.
        let reserve = file.total_lines.to_string().len() * 2;
        let kept = fitting_lines(&lines, target.saturating_sub(header + reserve));
        view.end_line = kept;
        return ExploreResultItem::Git {
            query_index: *query_index,
            args: args.clone(),
            output: lines[..kept].join("\n"),
            file: Some(view),
        };
    }
    let header = explore_item_text_len(&ExploreResultItem::Git {
        query_index: *query_index,
        args: args.clone(),
        output: String::new(),
        file: None,
    });
    let trailer = |hidden: usize| {
        format!("… [git output truncated: +{hidden} lines; narrow with -n/--stat/pathspec]")
    };
    let avail = target.saturating_sub(header + trailer(lines.len()).len() + 1);
    let kept = fitting_lines(&lines, avail);
    if kept >= lines.len() {
        return item.clone();
    }
    let mut out = lines[..kept].join("\n");
    if kept > 0 {
        out.push('\n');
    }
    out.push_str(&trailer(lines.len() - kept));
    ExploreResultItem::Git {
        query_index: *query_index,
        args: args.clone(),
        output: out,
        file: None,
    }
}

fn test_container_of(name: &str) -> Option<String> {
    let segs: Vec<&str> = name.split("::").collect();
    let idx = segs.iter().enumerate().position(|(i, seg)| {
        i + 1 < segs.len()
            && ((i == 0 && matches!(*seg, "tests" | "test")) || (i > 0 && *seg == "tests"))
    })?;
    Some(segs[..=idx].join("::"))
}

#[derive(Default)]
struct OutlineTrim {
    folded: usize,
    hidden: usize,
}

#[derive(Default)]
struct OutlinePinHints {
    query_tokens: Vec<String>,
    matched_lines_by_path: HashMap<String, Vec<usize>>,
}

impl OutlinePinHints {
    fn from_results(items: &[ExploreResultItem]) -> Self {
        const STOP: &[&str] = &[
            "pub", "async", "const", "mut", "let", "use", "mod", "impl", "for", "str", "self",
            "super", "crate", "true", "false", "some", "none", "err", "vec", "box", "arc",
        ];
        let (mut hints, mut seen) = (Self::default(), HashSet::new());
        for item in items {
            let ExploreResultItem::Matches {
                pattern, matches, ..
            } = item
            else {
                continue;
            };
            for raw in pattern.split(|c: char| !c.is_alphanumeric() && c != '_') {
                if raw.len() >= 3 && hints.query_tokens.len() < 16 {
                    let tok = raw.to_ascii_lowercase();
                    if !STOP.contains(&tok.as_str()) && seen.insert(tok.clone()) {
                        hints.query_tokens.push(tok);
                    }
                }
            }
            for m in matches {
                hints
                    .matched_lines_by_path
                    .entry(m.path.clone())
                    .or_default()
                    .push(m.line);
            }
        }
        for ls in hints.matched_lines_by_path.values_mut() {
            ls.sort_unstable();
            ls.dedup();
        }
        hints
    }

    fn is_query_relevant(&self, path: &str, s: &SymbolEntry) -> bool {
        if s.kind == "impl" {
            return false;
        }
        if self.matched_lines_by_path.get(path).is_some_and(|ls| {
            ls.get(ls.partition_point(|&l| l < s.start_line))
                .is_some_and(|&l| l <= s.end_line)
        }) {
            return true;
        }
        !self.query_tokens.is_empty() && {
            let lower = s.name.to_ascii_lowercase();
            self.query_tokens.iter().any(|t| lower.contains(t))
        }
    }

    /// Automatic source slicing is allowed only when the query produced an
    /// actual hit in this file. Symbol-name hints alone remain outline hints.
    fn slice_confidence(&self, path: &str) -> u8 {
        if self
            .matched_lines_by_path
            .get(path)
            .is_some_and(|lines| !lines.is_empty())
        {
            100
        } else {
            0
        }
    }
}

fn is_folded_test_container(s: &SymbolEntry) -> bool {
    s.signature.contains(" nested symbols folded */")
}

fn degrade_outline(
    o: &FileOutline,
    target: usize,
    hints: &OutlinePinHints,
) -> (FileOutline, OutlineTrim) {
    let mut trim = OutlineTrim::default();
    if outline_text_len(o) <= target {
        return (o.clone(), trim);
    }
    let mut out = o.clone();
    let mut folded_per_container: HashMap<String, usize> = HashMap::new();
    out.symbols.retain(|s| match test_container_of(&s.name) {
        Some(c) => {
            *folded_per_container.entry(c).or_insert(0) += 1;
            trim.folded += 1;
            false
        }
        None => true,
    });
    for s in &mut out.symbols {
        if let Some(n) = folded_per_container.get(&s.name) {
            let sig = s
                .signature
                .trim_end()
                .strip_suffix('{')
                .unwrap_or(s.signature.trim_end())
                .trim_end();
            s.signature = format!("{sig} /* {n} nested symbols folded */");
        }
    }
    if outline_text_len(&out) <= target {
        return (out, trim);
    }

    let (after_fold, grammar, out_path) = (out.symbols.len(), out.grammar, out.path.clone());
    out.symbols.retain(|s| {
        is_folded_test_container(s)
            || hints.is_query_relevant(&out_path, s)
            || !(matches!(
                s.kind.as_str(),
                "const" | "static" | "mod" | "imports" | "import"
            ) || (s.kind == "type" && grammar != GrammarId::Go))
    });
    if outline_text_len(&out) > target {
        for s in &mut out.symbols {
            if !is_folded_test_container(s) && !hints.is_query_relevant(&out_path, s) {
                s.signature.clear();
            }
        }
    }
    if outline_text_len(&out) > target {
        for s in &mut out.symbols {
            if !is_folded_test_container(s) {
                s.signature.clear();
            }
        }
    }
    if outline_text_len(&out) > target {
        out.symbols
            .retain(|s| is_folded_test_container(s) || s.kind != "impl");
    }
    if outline_text_len(&out) > target {
        let mut pinned: Vec<bool> = out
            .symbols
            .iter()
            .map(|s| is_folded_test_container(s) || hints.is_query_relevant(&out_path, s))
            .collect();
        let line_costs: Vec<usize> = out
            .symbols
            .iter()
            .map(|s| text_len(|line| write_outline_symbol_line(line, s)) + 1)
            .collect();
        let fixed = outline_prefix_mask_text_len(&out, 0, &[]);
        let mut pinned_cost: usize = line_costs
            .iter()
            .zip(&pinned)
            .filter(|(_, p)| **p)
            .map(|(c, _)| c)
            .sum();
        for unpin_folded in [false, true] {
            for i in (0..out.symbols.len()).rev() {
                if fixed + pinned_cost <= target {
                    break;
                }
                if pinned[i] && (unpin_folded || !is_folded_test_container(&out.symbols[i])) {
                    pinned[i] = false;
                    pinned_cost -= line_costs[i];
                }
            }
        }
        let mut k = 0usize;
        if fixed + pinned_cost <= target {
            let mut used = fixed + pinned_cost;
            for (i, cost) in line_costs.iter().enumerate() {
                if !pinned[i] {
                    if used + cost > target {
                        break;
                    }
                    used += cost;
                }
                k = i + 1;
            }
        }
        let mut idx = 0usize;
        out.symbols.retain(|_| {
            let keep = idx < k || pinned[idx];
            idx += 1;
            keep
        });
    }
    trim.hidden = after_fold - out.symbols.len();
    (out, trim)
}

fn outlines_trim_note(entries: &[(String, OutlineTrim)]) -> Option<ExploreResultItem> {
    let parts: Vec<String> = entries
        .iter()
        .filter(|(_, t)| t.folded > 0 || t.hidden > 0)
        .map(|(path, t)| {
            let mut bits = Vec::new();
            if t.folded > 0 {
                bits.push(format!("{} test symbols folded", t.folded));
            }
            if t.hidden > 0 {
                bits.push(format!("+{} symbols not shown", t.hidden));
            }
            format!("{path}: {}", bits.join(", "))
        })
        .collect();
    (!parts.is_empty()).then(|| ExploreResultItem::Note {
        text: format!(
            "[outlines trimmed (budget): {} — read \"path#Symbol\" or \"path:start-end\"]",
            parts.join("; ")
        ),
    })
}

fn degrade_outlines_slice(
    outlines: &[FileOutline],
    sizes: &[usize],
    allots: &[usize],
    cursor: &mut usize,
    pin_hints: &OutlinePinHints,
) -> (ExploreResultItem, Option<ExploreResultItem>) {
    let mut new_outlines = Vec::with_capacity(outlines.len());
    let mut trims = Vec::new();
    for o in outlines {
        let (size, allot) = (sizes[*cursor], allots[*cursor]);
        *cursor += 1;
        if allot >= size {
            new_outlines.push(o.clone());
        } else {
            let (degraded, trim) = degrade_outline(o, allot.saturating_sub(JOIN_BYTES), pin_hints);
            trims.push((o.path.clone(), trim));
            new_outlines.push(degraded);
        }
    }
    (
        ExploreResultItem::Outlines {
            outlines: new_outlines,
        },
        outlines_trim_note(&trims),
    )
}

fn discovery_sizes(items: &[ExploreResultItem], outlines_only: bool) -> Vec<usize> {
    let mut sizes = Vec::new();
    for item in items {
        match item {
            ExploreResultItem::Matches { .. }
            | ExploreResultItem::Git { .. }
            | ExploreResultItem::Svn { .. }
                if !outlines_only =>
            {
                sizes.push(section_total(item))
            }
            ExploreResultItem::Outlines { outlines } => {
                sizes.extend(outlines.iter().map(|o| outline_text_len(o) + JOIN_BYTES));
            }
            _ => {}
        }
    }
    sizes
}

fn degrade_discovery(
    items: &[ExploreResultItem],
    sizes: &[usize],
    n: usize,
    pin_hints: &OutlinePinHints,
    outlines_only: bool,
) -> Vec<ExploreResultItem> {
    let allots = water_fill(sizes, n);
    let (mut cursor, mut out) = (0usize, Vec::with_capacity(items.len() + 4));
    for item in items {
        match item {
            ExploreResultItem::Matches { .. }
            | ExploreResultItem::Git { .. }
            | ExploreResultItem::Svn { .. }
                if !outlines_only =>
            {
                let (size, allot) = (sizes[cursor], allots[cursor]);
                cursor += 1;
                if allot >= size {
                    out.push(item.clone());
                } else if matches!(
                    item,
                    ExploreResultItem::Git { .. } | ExploreResultItem::Svn { .. }
                ) {
                    out.push(degrade_vcs(item, allot.saturating_sub(JOIN_BYTES)));
                } else {
                    let (degraded, note) = degrade_matches(item, allot.saturating_sub(JOIN_BYTES));
                    out.push(degraded);
                    out.extend(note);
                }
            }
            ExploreResultItem::Outlines { outlines } => {
                let (o_item, note) =
                    degrade_outlines_slice(outlines, sizes, &allots, &mut cursor, pin_hints);
                out.push(o_item);
                out.extend(note);
            }
            other => out.push(other.clone()),
        }
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fate {
    Keep,
    Deferred,
    Converted,
}

struct SliceState {
    slice: FileSliceResult,
    shortcut: Option<DeferredSource>,
    orig_end: usize,
    real: bool,
    unranged_whole_file: bool,
    fate: Fate,
}

impl SliceState {
    fn effective_len(&self) -> usize {
        effective_slice_section_len(&self.slice, self.shortcut.as_ref()) + JOIN_BYTES
    }

    fn keep_source(&self) -> bool {
        self.real && self.fate == Fate::Keep
    }

    fn can_outline(&self) -> bool {
        self.unranged_whole_file && is_whole_file(&self.slice, self.orig_end)
    }

    async fn trim_head(
        &mut self,
        documents: &Arc<ExploreDocuments>,
        available: usize,
        min_lines: usize,
    ) -> Result<bool> {
        if let Some(sc) = self.shortcut.take() {
            let (start, end) = (self.slice.start_line, self.orig_end);
            self.slice.content = documents
                .run(move |_| {
                    Ok(format_and_redact_prefix(
                        &sc.document,
                        start,
                        end,
                        available,
                    ))
                })
                .await?;
            if self.effective_len() <= available && self.slice.content.lines().count() > end - start
            {
                return Ok(true);
            }
        }
        if let Some((content, end)) =
            trim_slice_head(&self.slice, self.orig_end, available, min_lines)
        {
            self.slice.content = content;
            self.slice.end_line = end;
            return Ok(true);
        }
        Ok(false)
    }

    fn defer(&mut self) {
        self.fate = Fate::Deferred;
        self.shortcut = None;
    }

    fn report_blocked_line(&mut self, commit: Option<&str>) {
        let s = &mut self.slice;
        let start = s.start_line;
        let mut message = format!(
            "[Error] L{start} cannot fit in this response. Increase max_inline_bytes if supported or use a text search."
        );
        if start < self.orig_end {
            let tail = read_range(&s.path, start + 1, self.orig_end);
            let request = read_request(commit, &[tail]);
            message.push_str(&format!(" Read the remaining lines with {request}"));
        }
        *s = super::explore::immediate_slice(std::mem::take(&mut s.path), s.total_lines, message);
        self.real = false;
    }
}

fn is_whole_file(s: &FileSliceResult, orig_end: usize) -> bool {
    s.total_lines > 0 && s.start_line == 1 && orig_end == s.total_lines
}

fn oversized_files(states: &[SliceState], has_queries: bool, budget: usize) -> Vec<usize> {
    let count = states.iter().filter(|s| s.real).count();
    // A pure batch asks for source. When there is room for a preview per
    // file, share the actual inline budget before considering outlines.
    if !has_queries && count > 1 && budget / count >= OUTLINE_CONVERSION_MIN_REMAINING_BYTES {
        return Vec::new();
    }
    let (single, total) = whole_file_soft_limits(has_queries, count, budget);
    let mut used = 0;
    let mut oversized = Vec::new();
    for (index, state) in states.iter().enumerate() {
        if state.keep_source() && state.can_outline() {
            let size = state.effective_len();
            if size > single || used + size > total {
                oversized.push(index);
            } else {
                used += size;
            }
        }
    }
    oversized
}

fn trim_slice_head(
    s: &FileSliceResult,
    orig_end: usize,
    avail_total: usize,
    min_lines: usize,
) -> Option<(String, usize)> {
    let base = s
        .content
        .rfind("\n... [truncated:")
        .map_or(s.content.as_str(), |p| &s.content[..p]);
    let hdr =
        slice_section_len(s).saturating_sub(s.content.len() + usize::from(!s.content.is_empty()));
    // Definitions printed below the numbered source are optional. They must
    // never advance end_line or claim that the next source line was delivered.
    let base = if let Some((body, _)) = base.split_once("\n[same-file ") {
        if JOIN_BYTES + hdr + 1 + body.len() <= avail_total {
            return Some((body.to_owned(), orig_end));
        }
        body
    } else {
        base
    };
    let lines: Vec<&str> = base.lines().collect();
    let marker = |next: usize| format!("... [truncated: L{next}-L{orig_end} not shown (budget)]");
    let marker_len = marker(s.start_line + lines.len()).len();
    let avail = avail_total.saturating_sub(JOIN_BYTES + hdr + 1 + marker_len + 1);
    let kept = fitting_lines(&lines, avail);
    if kept < min_lines.min(lines.len()).max(1)
        || (kept >= lines.len() && s.start_line + kept > orig_end)
    {
        return None;
    }
    let next = s.start_line + kept;
    let content = format!("{}\n{}", lines[..kept].join("\n"), marker(next));
    Some((content, next - 1))
}

fn intra_batch_hit(s: &FileSliceResult) -> bool {
    s.cache_hit && s.content == super::explore::INTRA_BATCH_NOTICE
}

// A preview around a search hit can leave unread lines on both sides.
// Subtract only source actually delivered, never an outline or a cache notice.
fn deferred_note(plan: &SlicePlan, available: usize) -> Option<ExploreResultItem> {
    let batch = plan.states.iter().filter(|s| s.real).nth(1).is_some();
    let mut visible = HashMap::<&str, Vec<(usize, usize)>>::new();
    for slice in plan
        .states
        .iter()
        .filter(|s| s.keep_source())
        .map(|s| &s.slice)
        .chain(&plan.extra_slices)
    {
        visible
            .entry(&slice.path)
            .or_default()
            .push((slice.start_line, slice.end_line));
    }
    for ranges in visible.values_mut() {
        super::explore::merge_ranges(ranges, 1, usize::MAX);
    }
    // When all the first lines are close to the limit, the continuation
    // itself may prevent even one row from fitting. Request one row alone.
    let one_line = visible.is_empty() && plan.included_len() == 0;
    let mut seen = HashSet::new();
    let mut entries = Vec::new();
    for state in &plan.states {
        if !state.real || (state.fate == Fate::Converted && !batch) {
            continue;
        }
        let path = state.slice.path.as_str();
        let shown = visible.get(path).map_or(&[][..], Vec::as_slice);
        super::explore::for_each_gap(
            state.slice.start_line,
            state.orig_end,
            shown,
            |start, end| {
                if seen.insert((path, start, end)) {
                    if one_line && entries.is_empty() && start < end {
                        entries.push(read_range(path, start, start));
                        entries.push(read_range(path, start + 1, end));
                    } else {
                        entries.push(read_range(path, start, end));
                    }
                }
            },
        );
    }
    if entries.is_empty() {
        return None;
    }
    let note = |count: usize| {
        let skipped = if count == entries.len() {
            String::new()
        } else {
            format!(" ({} more ranges omitted)", entries.len() - count)
        };
        let (next, rest) = entries[..count].split_at(if one_line { 1 } else { count });
        let request = read_request(plan.git_commit.as_deref(), next);
        let mut text = format!("[deferred (budget){skipped}: continue with {request}]");
        if !rest.is_empty() {
            let request = read_request(plan.git_commit.as_deref(), rest);
            text.push_str(&format!("\n[after that, use {request}]"));
        }
        text
    };
    let mut text = note(entries.len());
    if text.len() + JOIN_BYTES > available {
        // Keep complete JSON even when the file names alone exceed the budget.
        text = largest_fitting(1, entries.len() - 1, |n| {
            note(n).len() + JOIN_BYTES <= available
        })
        .map(note)
        .unwrap_or_else(|| {
            format!(
                "[deferred (budget): {} ranges omitted; request fewer files or shorter ranges]",
                entries.len()
            )
        });
    }
    Some(ExploreResultItem::Note { text })
}

fn estimate_deferred_reserve(plan: &SlicePlan, slice_budget: usize) -> usize {
    let specs: Vec<_> = plan
        .states
        .iter()
        .filter(|s| s.keep_source() || intra_batch_hit(&s.slice))
        .map(|s| format!("{}:{}-{}", s.slice.path, s.orig_end, s.orig_end))
        .collect();
    (81 + JOIN_BYTES + read_request(plan.git_commit.as_deref(), &specs).len()).min(slice_budget / 3)
}

fn prune_redundant_whole_file_outlines(results: &mut Vec<ExploreResultItem>) {
    let full_slice_paths: HashSet<String> = results
        .iter()
        .filter_map(|i| match i {
            ExploreResultItem::Slices { slices } => Some(slices),
            _ => None,
        })
        .flatten()
        .filter(|s| is_real_slice(s) && is_whole_file(s, s.end_line))
        .map(|s| s.path.clone())
        .collect();
    if full_slice_paths.is_empty() {
        return;
    }
    for item in results.iter_mut() {
        if let ExploreResultItem::Outlines { outlines } = item {
            outlines.retain(|o| !full_slice_paths.contains(&o.path));
        }
    }
    results
        .retain(|i| !matches!(i, ExploreResultItem::Outlines { outlines } if outlines.is_empty()));
}

fn merge_match_windows(lines: &[usize], total_lines: usize) -> Vec<(usize, usize)> {
    let mut windows: Vec<_> = lines
        .iter()
        .copied()
        .filter(|&line| (1..=total_lines).contains(&line))
        .map(|line| {
            (
                line.saturating_sub(8).max(1),
                line.saturating_add(8).min(total_lines),
            )
        })
        .collect();
    super::explore::merge_ranges(&mut windows, 6, 36);
    windows.truncate(2);
    windows
}

fn windows_cover_at_least(
    windows: &[(usize, usize)],
    total_lines: usize,
    numerator: usize,
    denominator: usize,
) -> bool {
    if total_lines == 0 || denominator == 0 || numerator > denominator {
        return false;
    }
    let covered = windows.iter().fold(0usize, |sum, &(start, end)| {
        sum.saturating_add(end.saturating_sub(start).saturating_add(1))
    });
    covered.min(total_lines).saturating_mul(denominator) >= total_lines.saturating_mul(numerator)
}

struct ConvertedOutline {
    source: usize,
    outline: Option<FileOutline>,
    notes: Vec<ExploreResultItem>,
    bytes: usize,
}

struct SlicePlan {
    git_commit: Option<String>,
    base: Vec<ExploreResultItem>,
    base_bytes: usize,
    slices_pos: usize,
    states: Vec<SliceState>,
    converted: Vec<ConvertedOutline>,
    extra_slices: Vec<FileSliceResult>,
    batch_budget: usize,
}

impl SlicePlan {
    fn extras_len(&self) -> usize {
        self.extra_slices.iter().map(slice_len).sum::<usize>()
            + self.converted.iter().map(|c| c.bytes).sum::<usize>()
    }

    fn included_len(&self) -> usize {
        self.base_bytes
            + self.extras_len()
            + self
                .states
                .iter()
                .filter(|s| s.fate == Fate::Keep)
                .map(SliceState::effective_len)
                .sum::<usize>()
    }

    fn size_upper_bound(&self) -> usize {
        self.included_len()
            + deferred_note(self, usize::MAX)
                .as_ref()
                .map_or(0, section_total)
    }

    fn assemble(mut self) -> Vec<ExploreResultItem> {
        let deferred = deferred_note(&self, self.batch_budget.saturating_sub(self.included_len()));
        let trailing = self.base.split_off(self.slices_pos + 1);
        let mut out = self.base;
        out.pop(); // The empty Slices placeholder.
        let fresh: Vec<_> = self
            .converted
            .iter_mut()
            .filter_map(|c| c.outline.take())
            .collect();
        if !fresh.is_empty() {
            if let Some(ExploreResultItem::Outlines { outlines }) = out
                .iter_mut()
                .rev()
                .find(|i| matches!(i, ExploreResultItem::Outlines { .. }))
            {
                outlines.extend(fresh);
            } else {
                out.push(ExploreResultItem::Outlines { outlines: fresh });
            }
        }
        let mut extras_by_path: HashMap<String, Vec<FileSliceResult>> = HashMap::new();
        let mut extra_paths = Vec::new();
        for slice in self.extra_slices {
            let path = slice.path.clone();
            if !extras_by_path.contains_key(&path) {
                extra_paths.push(path.clone());
            }
            extras_by_path.entry(path).or_default().push(slice);
        }
        let mut emitted_paths = HashSet::new();
        let mut slices = Vec::new();
        for state in self.states {
            let path = state.slice.path.clone();
            if emitted_paths.insert(path.clone())
                && let Some(extra) = extras_by_path.remove(&path)
            {
                slices.extend(extra);
            }
            if state.fate == Fate::Keep {
                slices.push(state.slice);
            }
        }
        for path in extra_paths {
            if let Some(extra) = extras_by_path.remove(&path) {
                slices.extend(extra);
            }
        }
        if !slices.is_empty() {
            out.push(ExploreResultItem::Slices { slices });
        }
        out.extend(self.converted.into_iter().flat_map(|c| c.notes));
        out.extend(deferred);
        out.extend(trailing);
        prune_redundant_whole_file_outlines(&mut out);
        out
    }
}

impl OlemEngine {
    async fn try_outline(
        &self,
        plan: &mut SlicePlan,
        idx: usize,
        remaining: Option<usize>,
        documents: &Arc<ExploreDocuments>,
        pin_hints: &OutlinePinHints,
    ) -> Result<Option<usize>> {
        let path = plan.states[idx].slice.path.clone();
        let (outlines, ..) = self
            .resolve_cached_outlines(std::slice::from_ref(&path), documents, true)
            .await?;
        let Some(outline) = outlines
            .into_iter()
            .next()
            .filter(|o| !o.symbols.is_empty())
        else {
            return Ok(None);
        };
        let st = &plan.states[idx];
        let raw_bytes = st
            .shortcut
            .as_ref()
            .map_or(st.slice.content.len(), |sc| sc.estimated_content_bytes);
        let follow_budget = plan.batch_budget.min(DEFAULT_SLICE_INLINE_CAP_BYTES);
        let fits_single_followup = st.effective_len() <= follow_budget;
        let sample_end = if fits_single_followup {
            st.slice.total_lines.max(1)
        } else {
            suggested_outline_read_end(st.slice.total_lines, raw_bytes, follow_budget)
        };
        let note = ExploreResultItem::Note {
            text: if fits_single_followup {
                format!(
                    "[{path}: full file is {}L ({raw_bytes} B) > soft cap — outline shown instead; read \"{path}#Symbol\", \"{path}:1-{sample_end}\", or \"{path}?full\"]",
                    st.slice.total_lines
                )
            } else {
                format!(
                    "[{path}: full file is {}L ({raw_bytes} B) > inline budget — outline shown instead; read spans with \"{path}:1-{sample_end}\" or \"{path}#Symbol\"]",
                    st.slice.total_lines
                )
            },
        };
        let note_cost = explore_item_text_len(&note) + JOIN_BYTES;
        let (trimmed, trim) = degrade_outline(
            &outline,
            remaining.map_or(SOFT_CONVERTED_OUTLINE_BUDGET_BYTES, |n| {
                n.saturating_sub(note_cost + JOIN_BYTES)
            }),
            pin_hints,
        );
        let shown = plan.base[..plan.slices_pos].iter().any(|item| {
            matches!(item,
            ExploreResultItem::Outlines {outlines} if outlines.iter().any(|o| o.path == path))
        }) || plan
            .converted
            .iter()
            .any(|c| c.outline.as_ref().is_some_and(|o| o.path == path));
        let mut notes = vec![note];
        notes.extend(outlines_trim_note(&[(path, trim)]));
        let outline = (!shown).then_some(trimmed);
        let spent = results_total(&notes)
            + outline
                .as_ref()
                .map_or(0, |o| outline_text_len(o) + JOIN_BYTES);
        plan.converted.push(ConvertedOutline {
            source: idx,
            outline,
            notes,
            bytes: spent,
        });
        plan.states[idx].fate = Fate::Converted;
        plan.states[idx].shortcut = None;
        Ok(Some(spent))
    }

    pub(super) async fn apply_explore_budget(
        &self,
        root: &Path,
        resp: &mut ExploreResponse,
        pending: &mut Option<SessionReadPlan>,
        total_cap: usize,
        economic_budget: bool,
        documents: &Arc<ExploreDocuments>,
    ) -> Result<Option<BudgetReport>> {
        let t = total_cap.max(MIN_TOTAL_BUDGET_BYTES);
        let root = Some(root);
        // Shortcuts have a rendered header but defer the newline and full body.
        let deferred_bytes: usize = pending
            .iter()
            .flat_map(|plan| plan.deferred_sources.values())
            .map(|sc| sc.estimated_content_bytes + 1)
            .sum();
        let mut raw_bytes = explore_response_text_len(resp, root) + deferred_bytes;
        if raw_bytes > t
            && resp
                .results
                .iter()
                .any(|item| matches!(item, ExploreResultItem::Spill(_)))
        {
            let other = (raw_bytes + JOIN_BYTES).saturating_sub(spill_bytes(&resp.results));
            fit_spill_pages(&mut resp.results, t + JOIN_BYTES, other)?;
            // Pagination is not compression. The delivered payload is charged separately.
            raw_bytes = explore_response_text_len(resp, root) + deferred_bytes;
        }
        if raw_bytes > t
            && let Some(section) = &mut resp.redacted_section
            && section.len() > t / 2
        {
            let suffix = format!(
                "… ({} sensitive paths; details omitted for budget)]",
                resp.redacted_paths.len()
            );
            section.truncate(section.floor_char_boundary((t / 2).saturating_sub(suffix.len())));
            section.push_str(&suffix);
        }
        let t_eff = t.saturating_sub(response_overhead(resp, root));
        let budget = t_eff.saturating_add(JOIN_BYTES);
        let pin_hints = OutlinePinHints::from_results(&resp.results);

        let mut soft_trimmed = raw_bytes > t;
        if economic_budget {
            let sizes = discovery_sizes(&resp.results, true);
            let mixed = resp.results.iter().any(|item| {
                matches!(
                    item,
                    ExploreResultItem::Matches { .. }
                        | ExploreResultItem::Git { .. }
                        | ExploreResultItem::Svn { .. }
                        | ExploreResultItem::Slices { .. }
                )
            });
            let cap = if mixed {
                (SOFT_CO_OUTLINE_PER_FILE_BYTES * sizes.len()).min(SOFT_CO_OUTLINE_TOTAL_BYTES)
            } else {
                (SOFT_SOLO_OUTLINE_PER_FILE_BYTES * sizes.len()).min(SOFT_SOLO_OUTLINE_TOTAL_BYTES)
            };
            if sizes.iter().sum::<usize>() > cap {
                resp.results = degrade_discovery(&resp.results, &sizes, cap, &pin_hints, true);
                soft_trimmed = true;
            }
        }

        // Take the bodies once. Repricing discovery results must not clone the source files.
        let mut states = Vec::new();
        let mut fixed = 0;
        let mut source_bytes = 0;
        for item in &mut resp.results {
            match item {
                ExploreResultItem::Slices { slices } => {
                    let plan = pending.as_mut().expect("slices have a pending read plan");
                    for (idx, slice) in slices.drain(..).enumerate() {
                        let shortcut = plan.deferred_sources.remove(&idx);
                        let state = SliceState {
                            orig_end: slice.end_line,
                            real: shortcut.is_some() || is_real_slice(&slice),
                            unranged_whole_file: plan.unranged_whole_file_indices.contains(&idx),
                            fate: Fate::Keep,
                            slice,
                            shortcut,
                        };
                        if state.real {
                            source_bytes += state.effective_len();
                        } else {
                            fixed += state.effective_len();
                        }
                        states.push(state);
                    }
                }
                ExploreResultItem::Matches { .. }
                | ExploreResultItem::Git { .. }
                | ExploreResultItem::Svn { .. }
                | ExploreResultItem::Outlines { .. } => {}
                _ => fixed += section_total(item),
            }
        }
        let sizes = discovery_sizes(&resp.results, false);
        let discovery = sizes.iter().sum::<usize>();
        // Sacrifice optional definition previews before paginating requested lines.
        if fixed + discovery + source_bytes > budget {
            for state in states.iter_mut().filter(|s| s.keep_source()) {
                if let Some(end) = state.slice.content.find("\n[same-file ") {
                    source_bytes -= state.slice.content.len() - end;
                    state.slice.content.truncate(end);
                    if fixed + discovery + source_bytes <= budget {
                        break;
                    }
                }
            }
            if let Some(p) = pending.as_mut() {
                p.single_request = None;
            }
        }
        let slice_budget = budget
            .saturating_sub(fixed + discovery)
            .min(DEFAULT_SLICE_INLINE_CAP_BYTES);
        if fixed + discovery + source_bytes <= budget
            && discovery <= FIREWALL_SPILL_THRESHOLD_BYTES
            && (!economic_budget
                || oversized_files(
                    &states,
                    has_queries_or_outlines(&resp.results),
                    slice_budget,
                )
                .is_empty())
        {
            if let Some(slices) = resp.results.iter_mut().find_map(|item| match item {
                ExploreResultItem::Slices { slices } => Some(slices),
                _ => None,
            }) {
                slices.extend(states.into_iter().map(|s| s.slice));
            }
            prune_redundant_whole_file_outlines(&mut resp.results);
            return Ok(soft_trimmed.then(|| BudgetReport {
                raw_bytes: raw_bytes as u64,
                folded_bytes: explore_response_text_len(resp, root) as u64,
            }));
        }

        let n_cap = if source_bytes > 0 {
            (t_eff / 2).max(budget.saturating_sub(fixed + source_bytes))
        } else {
            budget.saturating_sub(fixed)
        };
        let n = discovery.min(FIREWALL_SPILL_THRESHOLD_BYTES).min(n_cap);
        if discovery > n {
            let original = std::mem::take(&mut resp.results);
            let mut allot = n;
            let mut degraded = degrade_discovery(&original, &sizes, allot, &pin_hints, false);
            for _ in 0..3 {
                let actual: usize = degraded
                    .iter()
                    .filter(|i| is_discovery_item(i))
                    .map(section_total)
                    .sum();
                if actual <= n || allot == 0 {
                    break;
                }
                allot = allot.saturating_sub(actual - n);
                degraded = degrade_discovery(&original, &sizes, allot, &pin_hints, false);
            }
            resp.results = degraded;
        }

        if let Some(p) = pending {
            // A trimmed section may omit annotations and cannot price a later full read.
            p.single_request = None;
            self.fit_slices(resp, states, budget, economic_budget, documents, &pin_hints)
                .await?;
        }
        let mut folded = explore_response_text_len(resp, root);
        if folded > t {
            let page_bytes = spill_bytes(&resp.results);
            fit_remaining_sections(resp, budget)?;
            raw_bytes =
                raw_bytes.saturating_sub(page_bytes.saturating_sub(spill_bytes(&resp.results)));
            folded = explore_response_text_len(resp, root);
        }
        Ok(Some(BudgetReport {
            raw_bytes: raw_bytes as u64,
            folded_bytes: folded as u64,
        }))
    }

    async fn fit_slices(
        &self,
        resp: &mut ExploreResponse,
        mut states: Vec<SliceState>,
        budget: usize,
        economic_budget: bool,
        documents: &Arc<ExploreDocuments>,
        pin_hints: &OutlinePinHints,
    ) -> Result<()> {
        let mut base = std::mem::take(&mut resp.results);
        let slices_pos = base
            .iter()
            .position(|i| matches!(i, ExploreResultItem::Slices { .. }))
            .expect("a pending read plan has one slice section");
        let fixed = results_total(&base)
            + states
                .iter()
                .filter(|s| !s.real && !s.slice.cache_hit)
                .map(SliceState::effective_len)
                .sum::<usize>();
        // Long paths can make the notices alone larger than the response.
        // Reserve space for new source before admitting optional notices.
        let available = budget.saturating_sub(fixed);
        let source_bytes = states
            .iter()
            .filter(|s| s.real)
            .map(SliceState::effective_len)
            .sum::<usize>();
        let notice_budget = available - source_bytes.min(available / 2);
        let mut notice_bytes = states
            .iter()
            .filter(|s| s.slice.cache_hit)
            .map(SliceState::effective_len)
            .sum::<usize>();
        if notice_bytes > notice_budget {
            let note = ExploreResultItem::Note {
                text: "[Some cache notices omitted (budget)]".into(),
            };
            let mut left = notice_budget;
            if charge(&mut left, section_total(&note)) {
                base.push(note);
            }
            states.retain(|st| !st.slice.cache_hit || charge(&mut left, st.effective_len()));
            notice_bytes = notice_budget - left;
        }
        let slice_budget = available
            .saturating_sub(notice_bytes)
            .min(DEFAULT_SLICE_INLINE_CAP_BYTES);

        let mut plan = SlicePlan {
            git_commit: resp.snapshot_id().map(str::to_owned),
            base_bytes: results_total(&base),
            base,
            slices_pos,
            states,
            converted: Vec::new(),
            extra_slices: Vec::new(),
            batch_budget: budget,
        };

        if economic_budget {
            let count = plan.states.iter().filter(|s| s.real).count();
            let discovery = has_queries_or_outlines(&plan.base);
            let per_file = (count > 1 && discovery).then(|| {
                slice_budget.saturating_sub(estimate_deferred_reserve(&plan, slice_budget)) / count
            });
            let per_outline = per_file.map(|n| (n / 2).min(SOFT_CONVERTED_OUTLINE_BUDGET_BYTES));
            for i in oversized_files(&plan.states, discovery, slice_budget) {
                documents.check_cancelled()?;
                let full_bytes = plan.states[i].effective_len();
                let path = plan.states[i].slice.path.clone();
                // Larger mixed batches retain one source window per file for
                // coverage, while files with concrete hits still get evidence
                // slices interleaved at their original path position.
                let allow_early_outline = count <= 3;
                if pin_hints.slice_confidence(&path) < AUTO_SLICE_MIN_CONFIDENCE {
                    if allow_early_outline && plan.states[i].can_outline() {
                        let _ = self
                            .try_outline(&mut plan, i, per_outline, documents, pin_hints)
                            .await?;
                    }
                    continue;
                }
                let total_lines = plan.states[i].slice.total_lines;
                if total_lines == 0 {
                    let _ = self
                        .try_outline(&mut plan, i, per_outline, documents, pin_hints)
                        .await?;
                    continue;
                }
                let matched_lines = pin_hints
                    .matched_lines_by_path
                    .get(&path)
                    .map(Vec::as_slice)
                    .expect("slice confidence requires matched lines");
                let mut windows = merge_match_windows(matched_lines, total_lines);
                if windows.is_empty() {
                    continue;
                }
                // When the evidence would expose almost the whole file, keep the
                // original source whenever the current per-file share can hold it.
                // This preserves context and avoids an outline parse plus two slices.
                if windows_cover_at_least(
                    &windows,
                    total_lines,
                    AUTO_SLICE_NEAR_FULL_NUMERATOR,
                    AUTO_SLICE_NEAR_FULL_DENOMINATOR,
                ) && full_bytes <= per_file.unwrap_or(slice_budget)
                {
                    continue;
                }
                let Some(spent) = self
                    .try_outline(&mut plan, i, per_outline, documents, pin_hints)
                    .await?
                else {
                    continue;
                };
                let rev = plan.states[i].slice.rev.clone();
                if let Some(share) = per_file {
                    let space = share
                        .saturating_sub(spent + path.len() + 80)
                        .min(SOFT_MIXED_WHOLE_TOTAL_BYTES / count);
                    let rows = space / full_bytes.div_ceil(total_lines);
                    if rows < 2 || windows.len() <= 1 {
                        let start = matched_lines[0].saturating_sub(rows / 2).max(1);
                        windows = vec![(start, (start + rows.saturating_sub(1)).min(total_lines))];
                    } else {
                        for (start, end) in &mut windows {
                            let center = (*start + *end) / 2;
                            *start = (*start).max(center.saturating_sub(rows / 4));
                            *end = (*end).min(*start + rows / 2 - 1);
                        }
                    }
                }
                let doc = documents.get(Path::new(&path))?;
                let extra = documents
                    .run(move |_| {
                        Ok(windows
                            .into_iter()
                            .map(|(start, end)| FileSliceResult {
                                path: path.clone(),
                                start_line: start,
                                end_line: end,
                                total_lines,
                                content: format_and_redact_slice_lines(&doc, start, end),
                                rev: rev.clone(),
                                ..Default::default()
                            })
                            .collect::<Vec<_>>())
                    })
                    .await?;
                plan.extra_slices.extend(extra);
            }
        }

        let remaining_real_total: usize = plan
            .states
            .iter()
            .filter(|s| s.keep_source())
            .map(SliceState::effective_len)
            .sum();
        let eff_slice_budget = slice_budget.saturating_sub(plan.extras_len());

        if remaining_real_total > eff_slice_budget || plan.size_upper_bound() > budget {
            self.plan_slice_fates(&mut plan, eff_slice_budget, documents, pin_hints)
                .await?;
            Self::settle_intra_batch_hits(&mut plan);
            loop {
                let size = plan.size_upper_bound();
                if size <= budget {
                    break;
                }
                let overflow = size - budget;
                let Some(idx) = plan.states.iter().rposition(SliceState::keep_source) else {
                    if plan.extra_slices.pop().is_some() {
                        continue;
                    }
                    if let Some(conversion) = plan.converted.pop() {
                        plan.states[conversion.source].defer();
                        continue;
                    }
                    break;
                };
                let state = &mut plan.states[idx];
                let target = state.effective_len().saturating_sub(overflow + 8);
                if target < 256
                    || !state
                        .trim_head(documents, target, OVERFLOW_SHRINK_MIN_LINES)
                        .await?
                {
                    state.defer();
                }
                Self::settle_intra_batch_hits(&mut plan);
            }
        }
        Self::settle_intra_batch_hits(&mut plan);
        for st in &mut plan.states {
            if st.fate == Fate::Keep
                && let Some(sc) = st.shortcut.take()
            {
                let (start, end) = (st.slice.start_line, st.slice.end_line);
                st.slice.content = documents
                    .run(move |_| Ok(format_and_redact_slice_lines(&sc.document, start, end)))
                    .await?;
            }
        }
        resp.results = plan.assemble();
        Ok(())
    }

    async fn plan_slice_fates(
        &self,
        plan: &mut SlicePlan,
        slice_budget: usize,
        documents: &Arc<ExploreDocuments>,
        pin_hints: &OutlinePinHints,
    ) -> Result<()> {
        let remaining = slice_budget.saturating_sub(estimate_deferred_reserve(plan, slice_budget));
        let pending: Vec<_> = plan
            .states
            .iter()
            .enumerate()
            .filter_map(|(i, s)| s.keep_source().then_some(i))
            .collect();
        // Keep small requests whole and divide the rest among the large ones.
        // If even a header and one line per file won't fit, page the batch too.
        let slots = pending
            .len()
            .min((remaining / OUTLINE_CONVERSION_MIN_REMAINING_BYTES).max(1));
        let sizes: Vec<_> = pending[..slots]
            .iter()
            .map(|&i| plan.states[i].effective_len())
            .collect();
        let shares = water_fill(&sizes, remaining);
        // A wide first line may not fit its share. Give unused bytes to the
        // next range so retrying the same batch always makes progress.
        let mut unused = 0;
        for (rank, &i) in pending.iter().enumerate() {
            documents.check_cancelled()?;
            let Some(&share) = shares.get(rank) else {
                plan.states[i].defer();
                continue;
            };
            let share = share + unused;
            if sizes[rank] <= share
                || (slots > 1 && plan.states[i].trim_head(documents, share, 1).await?)
            {
                unused = share.saturating_sub(plan.states[i].effective_len());
                continue;
            }
            if plan.states[i].can_outline() && share >= OUTLINE_CONVERSION_MIN_REMAINING_BYTES {
                let cap = if slots > 1 {
                    OUTLINE_CONVERSION_BUDGET_BYTES
                } else {
                    OUTLINE_CONVERSION_SOLO_BUDGET_BYTES
                };
                if let Some(spent) = self
                    .try_outline(plan, i, Some(share.min(cap)), documents, pin_hints)
                    .await?
                {
                    unused = share.saturating_sub(spent);
                    continue;
                }
            }
            if slots > 1
                || share < PARTIAL_TRIM_MIN_REMAINING_BYTES
                || !plan.states[i].trim_head(documents, share, 1).await?
            {
                let state = &mut plan.states[i];
                // Distinguish a small share from a line that cannot be paged,
                // even if the caller retries this range by itself.
                let header = state.effective_len() - state.slice.content.len();
                if state
                    .slice
                    .content
                    .lines()
                    .next()
                    .is_some_and(|line| header + line.len() > plan.batch_budget)
                {
                    state.report_blocked_line(plan.git_commit.as_deref());
                    unused = share.saturating_sub(state.effective_len());
                } else {
                    state.defer();
                    unused = share;
                }
            }
        }
        Ok(())
    }

    fn settle_intra_batch_hits(plan: &mut SlicePlan) {
        let delivered: Vec<(String, usize, usize)> = plan
            .states
            .iter()
            .filter(|s| s.keep_source())
            .map(|s| (s.slice.path.clone(), s.slice.start_line, s.slice.end_line))
            .collect();
        for st in &mut plan.states {
            if st.fate == Fate::Keep
                && intra_batch_hit(&st.slice)
                && !delivered.iter().any(|(p, s, e)| {
                    *p == st.slice.path && *s <= st.slice.start_line && *e >= st.slice.end_line
                })
            {
                st.defer();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn automatic_slice_confidence_requires_query_hit() {
        let empty = OutlinePinHints::default();
        assert_eq!(empty.slice_confidence("src/lib.rs"), 0);
        let matched = OutlinePinHints {
            matched_lines_by_path: HashMap::from([("src/lib.rs".to_owned(), vec![42])]),
            ..Default::default()
        };
        assert_eq!(matched.slice_confidence("src/lib.rs"), 100);
        assert_eq!(matched.slice_confidence("src/other.rs"), 0);
        assert!(matched.slice_confidence("src/lib.rs") >= AUTO_SLICE_MIN_CONFIDENCE);
    }

    #[test]
    fn near_full_match_windows_trigger_whole_file_fallback() {
        assert!(windows_cover_at_least(
            &[(1, 40), (41, 80)],
            100,
            AUTO_SLICE_NEAR_FULL_NUMERATOR,
            AUTO_SLICE_NEAR_FULL_DENOMINATOR,
        ));
        assert!(!windows_cover_at_least(
            &[(1, 20), (41, 60)],
            100,
            AUTO_SLICE_NEAR_FULL_NUMERATOR,
            AUTO_SLICE_NEAR_FULL_DENOMINATOR,
        ));
        assert!(!windows_cover_at_least(&[], 100, 4, 0));
    }

    #[tokio::test]
    async fn single_file_near_full_match_retains_whole_file_within_slice_budget() {
        let dir = tempfile::tempdir().unwrap();
        let root = olem_proto::normalize_canon_path(dir.path());
        let pad = "x".repeat(120);
        let mut src = String::new();
        for i in 1..=60 {
            src.push_str(&format!("pub fn func_{i:02}() {{ let _payload = \"{pad}_{i:02}\"; }}\n"));
        }
        std::fs::write(root.join("solo.rs"), &src).unwrap();
        let engine = OlemEngine::open(&root).unwrap();
        let matches: Vec<_> = [12usize, 32, 48]
            .into_iter()
            .map(|line| olem_proto::SearchMatch {
                path: "solo.rs".into(),
                line,
                column: 1,
                text: "match".into(),
                scope: None,
            })
            .collect();
        let doc = ExploreDocuments::for_test(&engine, root.clone());
        let loaded = doc.get(Path::new("solo.rs")).unwrap();
        let content = super::super::explore::format_and_redact_slice_lines(&loaded, 1, 60);
        let full_slice = FileSliceResult {
            path: "solo.rs".into(),
            start_line: 1,
            end_line: 60,
            total_lines: 60,
            content,
            rev: Some("deadbe".into()),
            ..Default::default()
        };
        assert!(full_slice.content.len() > SOFT_MIXED_WHOLE_FILE_BYTES);
        assert!(full_slice.content.len() < DEFAULT_SLICE_INLINE_CAP_BYTES);
        let mut resp = ExploreResponse {
            results: vec![
                ExploreResultItem::Matches {
                    query_index: 0,
                    pattern: "func_".into(),
                    total_matches: 3,
                    count_truncated: false,
                    files: vec![],
                    not_shown: vec![],
                    matches,
                },
                ExploreResultItem::Slices {
                    slices: vec![full_slice],
                },
            ],
            ..Default::default()
        };
        let mut pending = Some(SessionReadPlan {
            shard: SessionReadState::shared(0),
            observed_clear_epoch: 0,
            repeated_fresh: false,
            single_request: None,
            deferred_sources: HashMap::new(),
            unranged_whole_file_indices: HashSet::from([0]),
        });
        let doc_arc = Arc::new(doc);
        let _ = engine
            .apply_explore_budget(
                &root,
                &mut resp,
                &mut pending,
                olem_proto::CODEX_TOTAL_INLINE_CAP_BYTES,
                true,
                &doc_arc,
            )
            .await
            .unwrap();
        let slices: Vec<_> = resp
            .results
            .iter()
            .filter_map(|item| match item {
                ExploreResultItem::Slices { slices } => Some(slices.iter()),
                _ => None,
            })
            .flatten()
            .collect();
        assert!(
            slices
                .iter()
                .any(|s| s.path == "solo.rs" && s.start_line == 1 && s.end_line == 60),
            "expected whole solo.rs to be retained, got {:?}",
            resp.results
        );
        engine.shutdown().await;
    }

    #[test]
    fn match_window_generation_scales_to_large_hit_lists() {
        let lines: Vec<_> = (1..=100_000).collect();
        let started = Instant::now();
        let windows = merge_match_windows(&lines, 100_000);
        assert!(windows.len() <= 2);
        assert!(
            started.elapsed().as_secs() < 5,
            "took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn scoped_matches_respect_the_rendered_byte_boundary() {
        let item = ExploreResultItem::Matches {
            query_index: 2,
            pattern: "查找".into(),
            total_matches: 2,
            count_truncated: true,
            files: vec![],
            not_shown: vec![],
            matches: [42, 43]
                .into_iter()
                .map(|line| SearchMatch {
                    path: "src/查找.rs".into(),
                    line,
                    column: 3,
                    text: format!("  查找({line})"),
                    scope: Some(olem_proto::MatchScope {
                        name: "索引::查询".into(),
                        start_line: 40,
                        end_line: 52,
                    }),
                })
                .collect(),
        };
        let rendered = crate::mcp::render_explore_item_text(&item).unwrap();
        assert!(rendered.contains("索引::查询 (def L40, L40-52)"));
        assert!(degrade_matches(&item, rendered.len()).1.is_none());
        let (kept, note) = degrade_matches(&item, rendered.len() - 1);
        assert!(note.is_some());
        assert!(matches!(kept, ExploreResultItem::Matches { matches, .. } if matches.len() == 1));
    }

    fn degrade_outline_reference(
        o: &FileOutline,
        target: usize,
        hints: &OutlinePinHints,
    ) -> (FileOutline, OutlineTrim) {
        let mut trim = OutlineTrim::default();
        if outline_text_len(o) <= target {
            return (o.clone(), trim);
        }
        let mut out = o.clone();
        let mut folded_per_container: HashMap<String, usize> = HashMap::new();
        out.symbols.retain(|s| match test_container_of(&s.name) {
            Some(c) => {
                *folded_per_container.entry(c).or_insert(0) += 1;
                trim.folded += 1;
                false
            }
            None => true,
        });
        for s in &mut out.symbols {
            if let Some(n) = folded_per_container.get(&s.name) {
                let sig = s
                    .signature
                    .trim_end()
                    .strip_suffix('{')
                    .unwrap_or(s.signature.trim_end())
                    .trim_end();
                s.signature = format!("{sig} /* {n} nested symbols folded */");
            }
        }
        if outline_text_len(&out) <= target {
            return (out, trim);
        }

        let (after_fold, grammar, out_path) = (out.symbols.len(), out.grammar, out.path.clone());
        out.symbols.retain(|s| {
            is_folded_test_container(s)
                || hints.is_query_relevant(&out_path, s)
                || !(matches!(
                    s.kind.as_str(),
                    "const" | "static" | "mod" | "imports" | "import"
                ) || (s.kind == "type" && grammar != GrammarId::Go))
        });
        if outline_text_len(&out) > target {
            for s in &mut out.symbols {
                if !is_folded_test_container(s) && !hints.is_query_relevant(&out_path, s) {
                    s.signature.clear();
                }
            }
        }
        if outline_text_len(&out) > target {
            for s in &mut out.symbols {
                if !is_folded_test_container(s) {
                    s.signature.clear();
                }
            }
        }
        if outline_text_len(&out) > target {
            out.symbols
                .retain(|s| is_folded_test_container(s) || s.kind != "impl");
        }
        if outline_text_len(&out) > target {
            let mut pinned: Vec<bool> = out
                .symbols
                .iter()
                .map(|s| is_folded_test_container(s) || hints.is_query_relevant(&out_path, s))
                .collect();
            while outline_prefix_mask_text_len(&out, 0, &pinned) > target {
                if let Some(pos) = (0..out.symbols.len())
                    .rev()
                    .find(|&i| pinned[i] && !is_folded_test_container(&out.symbols[i]))
                    .or_else(|| (0..out.symbols.len()).rev().find(|&i| pinned[i]))
                {
                    pinned[pos] = false;
                } else {
                    break;
                }
            }
            let k = largest_fitting(0, out.symbols.len(), |k| {
                outline_prefix_mask_text_len(&out, k, &pinned) <= target
            })
            .unwrap_or(0);
            let mut idx = 0usize;
            out.symbols.retain(|_| {
                let keep = idx < k || pinned[idx];
                idx += 1;
                keep
            });
        }
        trim.hidden = after_fold - out.symbols.len();
        (out, trim)
    }

    struct Lcg(u64);

    impl Lcg {
        fn next(&mut self, n: usize) -> usize {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            ((self.0 >> 33) as usize) % n
        }
    }

    fn sym(name: &str, kind: &str, start: usize, end: usize, signature: &str) -> SymbolEntry {
        SymbolEntry {
            name: name.to_string(),
            kind: kind.to_string(),
            start_line: start,
            end_line: end,
            signature: signature.to_string(),
        }
    }

    fn synthetic_outline(seed: u64, count: usize) -> FileOutline {
        let mut rng = Lcg(seed);
        let kinds = ["fn", "impl", "const", "mod", "type", "static"];
        let mut symbols = Vec::new();
        let mut line = 1usize;
        for i in 0..count {
            let kind = kinds[rng.next(kinds.len())];
            let name = match rng.next(4) {
                0 => format!("tests::case_{i}"),
                1 => format!("Widget::method_{i}"),
                _ => format!("item_{i}"),
            };
            let signature = match rng.next(4) {
                0 => String::new(),
                1 => format!("fn {name}() {{"),
                2 => format!("pub fn {name}(a: usize, b: &str) -> Result<Vec<u8>, String> {{"),
                _ => format!("{kind} {name}"),
            };
            let span = rng.next(12);
            symbols.push(sym(&name, kind, line, line + span, &signature));
            line += 1 + rng.next(5);
        }
        FileOutline {
            path: "src/synthetic.rs".to_string(),
            grammar: GrammarId::Rust,
            total_lines: if seed.is_multiple_of(2) { 300 } else { 120 },
            symbols,
        }
    }

    fn signature_of(o: &FileOutline) -> Vec<(String, String, usize, usize, String)> {
        o.symbols
            .iter()
            .map(|s| {
                (
                    s.name.clone(),
                    s.kind.clone(),
                    s.start_line,
                    s.end_line,
                    s.signature.clone(),
                )
            })
            .collect()
    }

    #[test]
    fn degrade_outline_matches_reference_algorithm() {
        let mut compared = 0usize;
        for seed in 0..6u64 {
            for count in 0..=40usize {
                let o = synthetic_outline(seed * 101 + count as u64, count);
                let full = outline_text_len(&o);
                let hint_variants = [
                    OutlinePinHints::default(),
                    OutlinePinHints {
                        query_tokens: vec!["item_1".to_string()],
                        matched_lines_by_path: HashMap::new(),
                    },
                    OutlinePinHints {
                        query_tokens: vec!["_".to_string()],
                        matched_lines_by_path: HashMap::new(),
                    },
                    OutlinePinHints {
                        query_tokens: vec!["zzz".to_string()],
                        matched_lines_by_path: HashMap::from([(
                            o.path.clone(),
                            vec![3, 10, 11, 40, 77],
                        )]),
                    },
                    OutlinePinHints {
                        query_tokens: vec!["method".to_string()],
                        matched_lines_by_path: HashMap::from([(
                            o.path.clone(),
                            vec![2, 5, 9, 14, 30, 31, 60, 90],
                        )]),
                    },
                ];
                let step = (full / 40).max(1);
                for hints in &hint_variants {
                    let mut target = 0usize;
                    loop {
                        let (got, got_trim) = degrade_outline(&o, target, hints);
                        let (want, want_trim) = degrade_outline_reference(&o, target, hints);
                        assert_eq!(
                            signature_of(&got),
                            signature_of(&want),
                            "seed={seed} count={count} target={target}"
                        );
                        assert_eq!(got_trim.folded, want_trim.folded);
                        assert_eq!(got_trim.hidden, want_trim.hidden);
                        compared += 1;
                        if target > full {
                            break;
                        }
                        target += step;
                    }
                }
            }
        }
        assert!(compared > 1000);
    }

    #[test]
    fn query_relevance_binary_search_matches_linear_scan() {
        let lines = vec![3usize, 10, 11, 40, 77];
        let hints = OutlinePinHints {
            query_tokens: Vec::new(),
            matched_lines_by_path: HashMap::from([("a.rs".to_string(), lines.clone())]),
        };
        for start in 0..90usize {
            for len in 0..10usize {
                let s = sym("f", "fn", start, start + len, "");
                let want = lines.iter().any(|&l| s.start_line <= l && l <= s.end_line);
                assert_eq!(hints.is_query_relevant("a.rs", &s), want, "{start}+{len}");
            }
        }
    }

    #[test]
    fn degrade_outline_scales_linearly_when_every_symbol_is_pinned() {
        let symbols: Vec<SymbolEntry> = (0..20_000)
            .map(|i| {
                sym(
                    &format!("handler_{i}"),
                    "fn",
                    i + 1,
                    i + 1,
                    "fn handler() {",
                )
            })
            .collect();
        let o = FileOutline {
            path: "src/big.rs".to_string(),
            grammar: GrammarId::Rust,
            total_lines: 20_000,
            symbols,
        };
        let hints = OutlinePinHints {
            query_tokens: vec!["handler".to_string()],
            matched_lines_by_path: HashMap::new(),
        };
        let target = 3_600;
        let started = Instant::now();
        let (result, _) = degrade_outline(&o, target, &hints);
        assert!(
            started.elapsed().as_secs() < 5,
            "took {:?}",
            started.elapsed()
        );
        assert!(result.symbols.is_empty() || outline_text_len(&result) <= target);
    }

    #[test]
    fn whole_file_soft_limits_scale_only_for_pure_batch_reads() {
        // Solo reads keep 24 KB across all hosts
        assert_eq!(
            whole_file_soft_limits(false, 1, olem_proto::CLAUDE_TOTAL_INLINE_CAP_BYTES),
            (SOFT_SOLO_WHOLE_FILE_BYTES, SOFT_SOLO_WHOLE_FILE_BYTES)
        );
        // Mixed discovery + read keeps tight 8 KB / 16 KB across all hosts
        assert_eq!(
            whole_file_soft_limits(true, 3, olem_proto::CLAUDE_TOTAL_INLINE_CAP_BYTES),
            (SOFT_MIXED_WHOLE_FILE_BYTES, SOFT_MIXED_WHOLE_TOTAL_BYTES)
        );
        // Pure batch read on small hosts stays bounded by host slice budget
        let (dsh_single, dsh_total) =
            whole_file_soft_limits(false, 3, olem_proto::DSH_TOTAL_INLINE_CAP_BYTES);
        assert_eq!(dsh_total, olem_proto::DSH_TOTAL_INLINE_CAP_BYTES);
        assert_eq!(dsh_single, olem_proto::DSH_TOTAL_INLINE_CAP_BYTES);

        let (agy_single, agy_total) =
            whole_file_soft_limits(false, 3, olem_proto::AGY_TOTAL_INLINE_CAP_BYTES);
        assert_eq!(agy_total, olem_proto::AGY_TOTAL_INLINE_CAP_BYTES);
        assert_eq!(agy_single, SOFT_MIXED_WHOLE_FILE_BYTES);

        // Pure batch read on large hosts scales up smoothly
        let (codex_single, codex_total) =
            whole_file_soft_limits(false, 3, olem_proto::CODEX_TOTAL_INLINE_CAP_BYTES);
        assert_eq!(codex_total, 22_500);
        assert_eq!(codex_single, 15_000);

        let (claude_single, claude_total) =
            whole_file_soft_limits(false, 3, olem_proto::CLAUDE_TOTAL_INLINE_CAP_BYTES);
        assert_eq!(claude_total, 34_500);
        assert_eq!(claude_single, 23_000);

        let (auto_single, auto_total) =
            whole_file_soft_limits(false, 3, olem_proto::DEFAULT_SLICE_INLINE_CAP_BYTES);
        assert_eq!(auto_total, SOFT_BATCH_WHOLE_TOTAL_MAX_BYTES);
        assert_eq!(auto_single, SOFT_SOLO_WHOLE_FILE_BYTES);
    }

    #[test]
    fn suggested_outline_read_end_scales_with_host_budget_and_line_width() {
        // Normal 60 B/line file on Claude (46 KB) suggests ~575 lines, not 80
        let claude_page =
            suggested_outline_read_end(1_500, 90_000, olem_proto::CLAUDE_TOTAL_INLINE_CAP_BYTES);
        assert!((500..=600).contains(&claude_page), "got {claude_page}");

        // Normal 40 B/line file on AGY (9.5 KB) suggests ~178 lines (< 9.5 KB)
        let agy_page =
            suggested_outline_read_end(400, 16_000, olem_proto::AGY_TOTAL_INLINE_CAP_BYTES);
        assert!((150..=200).contains(&agy_page), "got {agy_page}");

        // Wide 200 B/line file on AGY shrinks safely instead of overshooting
        let wide_agy_page =
            suggested_outline_read_end(400, 80_000, olem_proto::AGY_TOTAL_INLINE_CAP_BYTES);
        assert!((20..=45).contains(&wide_agy_page), "got {wide_agy_page}");
    }
}
