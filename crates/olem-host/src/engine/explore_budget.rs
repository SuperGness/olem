use super::explore::{
    ExploreDocuments, format_and_redact_head_prefix, format_and_redact_slice_lines,
};
use super::*;
use crate::mcp::{
    explore_item_text_len, format_not_shown_list, outline_text_len, slice_section_len,
};
use olem_graph::rank::ranked_match_indices;
use olem_proto::SymbolEntry;
use std::fmt::{self, Write as _};

const JOIN_BYTES: usize = 2;
pub(super) const MIN_TOTAL_BUDGET_BYTES: usize = 2048;
const OUTLINE_CONVERSION_BUDGET_BYTES: usize = 2_500;
const OUTLINE_CONVERSION_SOLO_BUDGET_BYTES: usize = 4_500;
const OUTLINE_CONVERSION_MIN_REMAINING_BYTES: usize = 300;
const PARTIAL_TRIM_MIN_REMAINING_BYTES: usize = 950;
const SMALL_SLICE_FAST_ADMIT_BYTES: usize = 1_600;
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

#[derive(Default)]
struct ByteCounter(usize);

impl fmt::Write for ByteCounter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.0 += s.len();
        Ok(())
    }
}

fn write_archive_capped_lines<'a, 'p, T, W, FPath, FRender>(
    out: &mut W,
    items: &'a [T],
    path_fn: FPath,
    mut render_fn: FRender,
) -> fmt::Result
where
    W: fmt::Write + ?Sized,
    FPath: Fn(&'a T) -> &'p str,
    FRender: FnMut(&mut W, &'a T) -> fmt::Result,
{
    let is_aux = |item: &&'a T| olem_graph::map::is_aux_or_archive_rel(path_fn(item));
    let aux_count = items.iter().filter(is_aux).count();
    if aux_count < items.len() && aux_count > 2 {
        for item in items.iter().filter(|i| !is_aux(i)) {
            render_fn(out, item)?;
        }
        for item in items.iter().filter(is_aux).take(2) {
            render_fn(out, item)?;
        }
        let mut dirs = Vec::new();
        for item in items.iter().filter(is_aux).skip(2) {
            let p = path_fn(item);
            let top = p.split('/').next().unwrap_or(p);
            if !dirs.contains(&top) {
                dirs.push(top);
                if dirs.len() == 3 {
                    break;
                }
            }
        }
        write!(
            out,
            "\n  ... [+{} more in archive/fixture dirs ({}); pass path=\"{}/\" to inspect]",
            aux_count - 2,
            dirs.join(", "),
            dirs.first().copied().unwrap_or("legacy")
        )?;
    } else {
        for item in items {
            render_fn(out, item)?;
        }
    }
    Ok(())
}

fn matches_files_text_len(
    qi: usize,
    pattern: &str,
    total_matches: usize,
    count_truncated: bool,
    files: &[String],
) -> usize {
    let mut out = ByteCounter::default();
    let plus = if count_truncated { "+" } else { "" };
    let _ = write!(
        out,
        "=== Matches [q#{qi} pattern=\"{pattern}\" total={total_matches}{plus}] ==="
    );
    let _ = write_archive_capped_lines(&mut out, files, |f| f.as_str(), |o, f| write!(o, "\n{f}"));
    out.0
}

fn matches_by_indices_text_len(
    qi: usize,
    pattern: &str,
    total_matches: usize,
    count_truncated: bool,
    matches: &[SearchMatch],
    indices: &[usize],
) -> usize {
    let mut out = ByteCounter::default();
    let plus = if count_truncated { "+" } else { "" };
    let _ = write!(
        out,
        "=== Matches [q#{qi} pattern=\"{pattern}\" total={total_matches}{plus}] ==="
    );
    let mut last_path = "";
    let mut last_scope: Option<&olem_proto::MatchScope> = None;
    let _ = write_archive_capped_lines(
        &mut out,
        indices,
        |&idx| matches[idx].path.as_str(),
        |out, &idx| {
            let m = &matches[idx];
            if last_path != m.path {
                write!(out, "\n{}", m.path)?;
                last_path = &m.path;
                last_scope = None;
            }
            let trimmed = m.text.trim_start();
            let (mut suffix_container, mut suffix_end) = (None, None);
            match &m.scope {
                Some(sc) if m.line == sc.start_line => {
                    suffix_container = sc
                        .name
                        .rsplit_once("::")
                        .map(|(c, _)| c)
                        .filter(|c| !c.is_empty() && !trimmed.contains(c));
                    suffix_end = (sc.end_line > sc.start_line).then_some(sc.end_line);
                    last_scope = Some(sc);
                }
                Some(sc) => {
                    if last_scope != Some(sc) {
                        write!(out, "\n  @ {} L{}-{}", sc.name, sc.start_line, sc.end_line)?;
                        last_scope = Some(sc);
                    }
                }
                None => last_scope = None,
            }
            write!(out, "\n  {}: {}", m.line, trimmed)?;
            match (suffix_container, suffix_end) {
                (Some(c), Some(end)) => write!(out, " [in {c} →L{end}]"),
                (Some(c), None) => write!(out, " [in {c}]"),
                (None, Some(end)) => write!(out, " [→L{end}]"),
                (None, None) => Ok(()),
            }
        },
    );
    out.0
}

fn write_outline_symbol_line<W: fmt::Write + ?Sized>(out: &mut W, s: &SymbolEntry) -> fmt::Result {
    write!(out, "  L{}", s.start_line)?;
    if s.start_line != s.end_line {
        write!(out, "-{}", s.end_line)?;
    }
    let sig = s
        .signature
        .trim_end()
        .strip_suffix('{')
        .unwrap_or(s.signature.trim_end())
        .trim_end();
    let last_seg = s.name.rsplit("::").next().unwrap_or(&s.name);
    if sig.is_empty() || !sig.contains(last_seg) {
        write!(out, " [{}] {}", s.kind, s.name)?;
        if !sig.is_empty() {
            write!(out, ": {sig}")?;
        }
    } else {
        out.write_char(' ')?;
        for _ in s.name.matches("::") {
            out.write_str("  ")?;
        }
        out.write_str(sig)?;
    }
    Ok(())
}

fn outline_prefix_mask_text_len(
    path: &str,
    grammar: GrammarId,
    total_lines: usize,
    symbols: &[SymbolEntry],
    keep_prefix: usize,
    pinned_mask: &[bool],
) -> usize {
    let mut out = ByteCounter::default();
    let _ = write!(
        out,
        "=== Outline {path} ({}, {total_lines}L) ===",
        grammar.as_str()
    );
    for (i, s) in symbols.iter().enumerate() {
        if i < keep_prefix || pinned_mask.get(i).copied().unwrap_or(false) {
            let _ = out.write_char('\n');
            let _ = write_outline_symbol_line(&mut out, s);
        }
    }
    if total_lines >= 200 {
        let sample_end = total_lines.clamp(1, 200);
        let _ = write!(
            out,
            "\n  [Tip: read spans via read_files \"{path}#Symbol\", \"{path}:1-{sample_end}\", or \"{path}?full\"]"
        );
    }
    out.0
}

fn redacted_paths_section_len(redacted_paths: &[String], root: Option<&Path>) -> usize {
    crate::mcp::format_redacted_paths_section(redacted_paths, root).map_or(0, |s| s.len())
}

fn effective_slice_section_len(s: &FileSliceResult, shortcut: Option<&WholeFileShortcut>) -> usize {
    match shortcut {
        Some(sc) => slice_section_len(s) + 1 + sc.estimated_content_bytes,
        None => slice_section_len(s),
    }
}

fn explore_response_text_len(
    resp: &ExploreResponse,
    shortcuts: Option<&HashMap<usize, WholeFileShortcut>>,
    root: Option<&Path>,
) -> usize {
    let (mut total, mut parts) = (0usize, 0usize);
    let mut add = |len: usize| {
        if parts > 0 {
            total += JOIN_BYTES;
        }
        total += len;
        parts += 1;
    };
    if let Some(ref sid) = resp.spill_id {
        add("[Spill spill_id=]\n".len() + sid.len() + resp.summary.as_deref().map_or(0, str::len));
    } else if let Some(ref body) = resp.summary {
        add(body.len());
    }
    for item in &resp.results {
        match item {
            ExploreResultItem::Outlines { outlines } if outlines.is_empty() => {}
            ExploreResultItem::Slices { slices } if slices.is_empty() => {}
            ExploreResultItem::Slices { slices } => {
                let sec_len = slices.iter().enumerate().fold(0usize, |acc, (idx, s)| {
                    acc + usize::from(idx > 0) * JOIN_BYTES
                        + effective_slice_section_len(s, shortcuts.and_then(|m| m.get(&idx)))
                });
                add(sec_len);
            }
            other => add(explore_item_text_len(other)),
        }
    }
    if !resp.redacted_paths.is_empty() {
        let len = resp.redacted_section.as_ref().map_or_else(
            || redacted_paths_section_len(&resp.redacted_paths, root),
            String::len,
        );
        if len > 0 {
            add(len);
        }
    }
    if parts == 0 {
        "[No explore results]".len()
    } else {
        total
    }
}

pub(super) struct BudgetReport {
    pub raw_bytes: u64,
    pub folded_bytes: u64,
}

fn is_real_slice(s: &FileSliceResult) -> bool {
    !s.cache_hit
        && !s.content.is_empty()
        && !s.content.starts_with("[Error]")
        && !s.content.starts_with("[Redirect]")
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

fn results_total(results: &[ExploreResultItem]) -> usize {
    results.iter().map(section_total).sum()
}

fn is_discovery_item(item: &ExploreResultItem) -> bool {
    matches!(
        item,
        ExploreResultItem::Matches { .. }
            | ExploreResultItem::Git { .. }
            | ExploreResultItem::Outlines { .. }
            | ExploreResultItem::Note { .. }
    )
}

fn has_queries_or_outlines(items: &[ExploreResultItem], skip_pos: Option<usize>) -> bool {
    items.iter().enumerate().any(|(i, item)| {
        Some(i) != skip_pos
            && matches!(
                item,
                ExploreResultItem::Matches { .. }
                    | ExploreResultItem::Git { .. }
                    | ExploreResultItem::Outlines { .. }
            )
    })
}

fn redacted_overhead(resp: &ExploreResponse, root: Option<&Path>) -> usize {
    if resp.redacted_paths.is_empty() {
        return 0;
    }
    let len = resp.redacted_section.as_ref().map_or_else(
        || redacted_paths_section_len(&resp.redacted_paths, root),
        String::len,
    );
    if len == 0 { 0 } else { len + JOIN_BYTES }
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

    if !files.is_empty() {
        let k = largest_fitting(1, files.len(), |k| {
            matches_files_text_len(qi, pattern, *total_matches, *count_truncated, &files[..k])
                <= target
        })
        .unwrap_or(1);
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

    let (mut paths, mut totals) = (Vec::new(), HashMap::new());
    for m in matches {
        let c = totals.entry(m.path.as_str()).or_insert(0usize);
        if *c == 0 {
            paths.push(m.path.as_str());
        }
        *c += 1;
    }
    let ranked = ranked_match_indices(matches);
    let mut probe = Vec::with_capacity(matches.len());
    let mut fits = |n: usize| {
        probe.clear();
        probe.extend_from_slice(&ranked[..n.min(ranked.len())]);
        probe.sort_unstable();
        matches_by_indices_text_len(
            qi,
            pattern,
            *total_matches,
            *count_truncated,
            matches,
            &probe,
        ) <= target
    };
    let mut n = largest_fitting(1, matches.len(), &mut fits).unwrap_or(1);
    while n > 1 && !fits(n) {
        n -= 1;
    }
    probe.clear();
    probe.extend_from_slice(&ranked[..n.min(ranked.len())]);
    probe.sort_unstable();
    let kept: Vec<SearchMatch> = probe.iter().map(|&i| matches[i].clone()).collect();
    if kept.len() >= matches.len() {
        return (item.clone(), None);
    }

    let mut kept_per_path: HashMap<&str, usize> = HashMap::new();
    for m in &kept {
        *kept_per_path.entry(m.path.as_str()).or_insert(0) += 1;
    }
    let mut omitted: Vec<(&str, usize)> = paths
        .iter()
        .filter_map(|p| {
            let n = totals[p] - kept_per_path.get(p).copied().unwrap_or(0);
            (n > 0).then_some((*p, n))
        })
        .collect();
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

fn degrade_git(item: &ExploreResultItem, target: usize) -> ExploreResultItem {
    let ExploreResultItem::Git {
        query_index,
        args,
        output,
    } = item
    else {
        return item.clone();
    };
    let lines: Vec<&str> = output.lines().collect();
    let header = explore_item_text_len(&ExploreResultItem::Git {
        query_index: *query_index,
        args: args.clone(),
        output: String::new(),
    });
    let trailer = |hidden: usize| {
        format!("… [git output truncated: +{hidden} lines; narrow with -n/--stat/pathspec]")
    };
    let avail = target.saturating_sub(header + trailer(lines.len()).len() + 1);
    let (mut acc, mut kept) = (0usize, 0usize);
    for line in &lines {
        if acc + line.len() + 1 > avail {
            break;
        }
        acc += line.len() + 1;
        kept += 1;
    }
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
            .map(|s| {
                let mut line = ByteCounter::default();
                let _ = write_outline_symbol_line(&mut line, s);
                line.0 + 1
            })
            .collect();
        let fixed =
            outline_prefix_mask_text_len(&out.path, out.grammar, out.total_lines, &[], 0, &[]);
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

fn degrade_discovery(
    items: &[ExploreResultItem],
    n: usize,
    pin_hints: &OutlinePinHints,
) -> Vec<ExploreResultItem> {
    let mut sizes = Vec::new();
    for item in items {
        match item {
            ExploreResultItem::Matches { .. } | ExploreResultItem::Git { .. } => {
                sizes.push(section_total(item))
            }
            ExploreResultItem::Outlines { outlines } => {
                sizes.extend(outlines.iter().map(|o| outline_text_len(o) + JOIN_BYTES));
            }
            _ => {}
        }
    }
    let allots = water_fill(&sizes, n);
    let (mut cursor, mut out) = (0usize, Vec::with_capacity(items.len() + 4));
    for item in items {
        match item {
            ExploreResultItem::Matches { .. } | ExploreResultItem::Git { .. } => {
                let (size, allot) = (sizes[cursor], allots[cursor]);
                cursor += 1;
                if allot >= size {
                    out.push(item.clone());
                } else if matches!(item, ExploreResultItem::Git { .. }) {
                    out.push(degrade_git(item, allot.saturating_sub(JOIN_BYTES)));
                } else {
                    let (degraded, note) = degrade_matches(item, allot.saturating_sub(JOIN_BYTES));
                    out.push(degraded);
                    out.extend(note);
                }
            }
            ExploreResultItem::Outlines { outlines } => {
                let (o_item, note) =
                    degrade_outlines_slice(outlines, &sizes, &allots, &mut cursor, pin_hints);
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
    Trimmed,
    Deferred,
    Converted,
}

struct SliceState {
    slice: FileSliceResult,
    shortcut: Option<WholeFileShortcut>,
    orig_end: usize,
    real: bool,
    unranged_whole_file: bool,
    fate: Fate,
}

impl SliceState {
    fn spec(&self) -> String {
        format!(
            "{}:{}-{}",
            self.slice.path, self.slice.start_line, self.orig_end
        )
    }

    fn effective_len(&self) -> usize {
        effective_slice_section_len(&self.slice, self.shortcut.as_ref()) + JOIN_BYTES
    }
}

fn is_whole_file(s: &FileSliceResult, orig_end: usize) -> bool {
    s.total_lines > 0 && s.start_line == 1 && orig_end == s.total_lines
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
    let marker_len = format!(
        "... [truncated: L{}-L{orig_end} not shown (budget); continue with read_files=[\"{}:{}-{orig_end}\"]]",
        s.start_line + lines.len(),
        s.path,
        s.start_line + lines.len()
    )
    .len();
    let avail = avail_total.saturating_sub(JOIN_BYTES + hdr + 1 + marker_len + 1);
    let (mut acc, mut kept) = (0usize, 0usize);
    for line in &lines {
        if acc + line.len() + 1 > avail {
            break;
        }
        acc += line.len() + 1;
        kept += 1;
    }
    if kept < min_lines.min(lines.len()).max(1)
        || (kept >= lines.len() && s.start_line + kept > orig_end)
    {
        return None;
    }
    let next = s.start_line + kept;
    let content = format!(
        "{}\n... [truncated: L{next}-L{orig_end} not shown (budget); continue with read_files=[\"{}:{next}-{orig_end}\"]]",
        lines[..kept].join("\n"),
        s.path
    );
    Some((content, next - 1))
}

fn intra_batch_hit(s: &FileSliceResult) -> bool {
    s.cache_hit && s.content == super::explore::INTRA_BATCH_NOTICE
}

fn deferred_note(states: &[SliceState], batch_budget: usize) -> Option<ExploreResultItem> {
    let mut entries: Vec<(String, usize)> = Vec::new();
    for st in states.iter().filter(|s| s.fate == Fate::Deferred) {
        let spec = st.spec();
        if !entries.iter().any(|(sp, _)| sp == &spec) {
            entries.push((spec, st.effective_len()));
        }
    }
    if entries.is_empty() {
        return None;
    }
    let fmt_list = |b: &[String]| {
        b.iter()
            .map(|s| format!("\"{s}\""))
            .collect::<Vec<_>>()
            .join(",")
    };
    let total_est: usize = entries.iter().map(|(_, sz)| *sz).sum();
    if entries.len() >= 3 && total_est > batch_budget && batch_budget >= MIN_TOTAL_BUDGET_BYTES {
        let target_per_batch = batch_budget.saturating_sub(400).max(1_600);
        let (mut batches, mut cur_batch, mut cur_bytes) = (Vec::new(), Vec::new(), 0usize);
        for (spec, sz) in entries {
            if !cur_batch.is_empty() && cur_bytes + sz > target_per_batch && batches.len() < 2 {
                batches.push(std::mem::take(&mut cur_batch));
                cur_bytes = 0;
            }
            cur_batch.push(spec);
            cur_bytes += sz;
        }
        if !cur_batch.is_empty() {
            batches.push(cur_batch);
        }
        let first = fmt_list(&batches[0]);
        let text = if batches.len() >= 2 {
            let rest = batches[1..]
                .iter()
                .map(|b| format!("[{}]", fmt_list(b)))
                .collect::<Vec<_>>()
                .join(", ");
            format!(
                "[deferred (budget): call olem_explore again with read_files=[{first}] (then: {rest})]"
            )
        } else {
            format!("[deferred (budget): call olem_explore again with read_files=[{first}]]")
        };
        return Some(ExploreResultItem::Note { text });
    }
    let all: Vec<String> = entries.into_iter().map(|(s, _)| s).collect();
    Some(ExploreResultItem::Note {
        text: format!(
            "[deferred (budget): call olem_explore again with read_files=[{}]]",
            fmt_list(&all)
        ),
    })
}

fn estimate_deferred_reserve(states: &[SliceState], slice_budget: usize) -> usize {
    let (mut specs_len, mut count) = (0usize, 0usize);
    for st in states.iter().filter(|s| s.real) {
        specs_len += st.spec().len() + 3;
        count += 1;
    }
    if count == 0 {
        0
    } else {
        (92 + specs_len + JOIN_BYTES).min(slice_budget / 3)
    }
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
    let mut sorted: Vec<usize> = lines
        .iter()
        .copied()
        .filter(|&l| l >= 1 && l <= total_lines)
        .collect();
    sorted.sort_unstable();
    sorted.dedup();
    let mut out: Vec<(usize, usize)> = Vec::new();
    for line in sorted {
        let (s, e) = (line.saturating_sub(8).max(1), (line + 8).min(total_lines));
        if let Some((cur_s, last_e)) = out.last_mut()
            && s <= last_e.saturating_add(6)
            && e.saturating_sub(*cur_s) <= 36
        {
            *last_e = (*last_e).max(e);
            continue;
        }
        if out.len() >= 2 {
            break;
        }
        out.push((s, e));
    }
    out
}

struct SlicePlan {
    base: Vec<ExploreResultItem>,
    slices_pos: usize,
    states: Vec<SliceState>,
    new_outlines: Vec<FileOutline>,
    conversion_notes: Vec<ExploreResultItem>,
    extra_slices: Vec<FileSliceResult>,
    batch_budget: usize,
}

impl SlicePlan {
    fn size_upper_bound(&self) -> usize {
        let mut paths: HashSet<&str> = self.base[..self.slices_pos]
            .iter()
            .filter_map(|i| match i {
                ExploreResultItem::Outlines { outlines } => Some(outlines),
                _ => None,
            })
            .flatten()
            .map(|o| o.path.as_str())
            .collect();
        results_total(&self.base)
            + self
                .states
                .iter()
                .filter(|s| matches!(s.fate, Fate::Keep | Fate::Trimmed))
                .map(SliceState::effective_len)
                .sum::<usize>()
            + self.extra_slices.iter().map(slice_len).sum::<usize>()
            + self
                .new_outlines
                .iter()
                .filter(|o| paths.insert(&o.path))
                .map(|o| outline_text_len(o) + JOIN_BYTES)
                .sum::<usize>()
            + results_total(&self.conversion_notes)
            + deferred_note(&self.states, self.batch_budget)
                .as_ref()
                .map_or(0, section_total)
    }

    fn assemble(&self) -> Vec<ExploreResultItem> {
        let mut out = Vec::with_capacity(self.base.len() + 4);
        out.extend(self.base[..self.slices_pos].iter().cloned());
        let existing: HashSet<&str> = out
            .iter()
            .filter_map(|i| match i {
                ExploreResultItem::Outlines { outlines } => Some(outlines),
                _ => None,
            })
            .flatten()
            .map(|o| o.path.as_str())
            .collect();
        let mut fresh: Vec<FileOutline> = Vec::new();
        for o in &self.new_outlines {
            if !existing.contains(o.path.as_str()) && !fresh.iter().any(|f| f.path == o.path) {
                fresh.push(o.clone());
            }
        }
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
        let mut shown: Vec<FileSliceResult> = self
            .states
            .iter()
            .filter(|s| matches!(s.fate, Fate::Keep | Fate::Trimmed))
            .map(|s| s.slice.clone())
            .collect();
        shown.extend(self.extra_slices.iter().cloned());
        if !shown.is_empty() {
            out.push(ExploreResultItem::Slices { slices: shown });
        }
        out.extend(self.conversion_notes.iter().cloned());
        out.extend(deferred_note(&self.states, self.batch_budget));
        out.extend(self.base[self.slices_pos + 1..].iter().cloned());
        prune_redundant_whole_file_outlines(&mut out);
        out
    }
}

impl OlemEngine {
    #[allow(clippy::too_many_arguments)]
    async fn try_convert_whole_slice_to_outline(
        &self,
        _root: &Path,
        plan: &mut SlicePlan,
        idx: usize,
        outline_budget_fn: impl FnOnce(usize) -> usize,
        documents: &Arc<ExploreDocuments>,
        pin_hints: &OutlinePinHints,
    ) -> Result<Option<(usize, Option<WholeFileShortcut>)>> {
        let path = plan.states[idx].slice.path.clone();
        let (outlines, _) = self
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
        let (trimmed, trim) = degrade_outline(&outline, outline_budget_fn(note_cost), pin_hints);
        let mut spent = outline_text_len(&trimmed) + JOIN_BYTES + note_cost;
        plan.conversion_notes.push(note);
        if let Some(trim_note) = outlines_trim_note(&[(path, trim)]) {
            spent += explore_item_text_len(&trim_note) + JOIN_BYTES;
            plan.conversion_notes.push(trim_note);
        }
        plan.new_outlines.push(trimmed);
        plan.states[idx].fate = Fate::Converted;
        Ok(Some((spent, plan.states[idx].shortcut.take())))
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
        let t_eff = t.saturating_sub(redacted_overhead(resp, Some(root)));
        let budget = t_eff + JOIN_BYTES;
        let raw_bytes = explore_response_text_len(
            resp,
            pending.as_ref().map(|p| &p.whole_file_shortcuts),
            Some(root),
        );
        let pin_hints = OutlinePinHints::from_results(&resp.results);

        let mut soft_trimmed = false;
        if economic_budget {
            let has_non_outline = resp.results.iter().any(|i| {
                matches!(
                    i,
                    ExploreResultItem::Matches { .. }
                        | ExploreResultItem::Git { .. }
                        | ExploreResultItem::Slices { .. }
                )
            });
            let sizes: Vec<usize> = resp
                .results
                .iter()
                .filter_map(|i| match i {
                    ExploreResultItem::Outlines { outlines } => Some(outlines),
                    _ => None,
                })
                .flatten()
                .map(|o| outline_text_len(o) + JOIN_BYTES)
                .collect();
            let soft_outline_cap = if has_non_outline {
                (SOFT_CO_OUTLINE_PER_FILE_BYTES * sizes.len()).min(SOFT_CO_OUTLINE_TOTAL_BYTES)
            } else {
                (SOFT_SOLO_OUTLINE_PER_FILE_BYTES * sizes.len()).min(SOFT_SOLO_OUTLINE_TOTAL_BYTES)
            };
            if !sizes.is_empty() && sizes.iter().sum::<usize>() > soft_outline_cap {
                let allots = water_fill(&sizes, soft_outline_cap);
                let mut cursor = 0usize;
                let original = std::mem::take(&mut resp.results);
                let mut out = Vec::with_capacity(original.len() + 2);
                for item in original {
                    if let ExploreResultItem::Outlines { outlines } = item {
                        let (o_item, note) = degrade_outlines_slice(
                            &outlines,
                            &sizes,
                            &allots,
                            &mut cursor,
                            &pin_hints,
                        );
                        out.push(o_item);
                        out.extend(note);
                        soft_trimmed = true;
                    } else {
                        out.push(item);
                    }
                }
                resp.results = out;
            }
        }

        let shortcuts_ref = pending.as_ref().map(|p| &p.whole_file_shortcuts);
        let unranged_ref = pending.as_ref().map(|p| &p.unranged_whole_file_indices);
        let (mut fixed, mut d_n, mut d_s) = (0usize, 0usize, 0usize);
        let has_qo = has_queries_or_outlines(&resp.results, None);
        for item in &resp.results {
            match item {
                ExploreResultItem::Matches { .. } | ExploreResultItem::Git { .. } => {
                    d_n += section_total(item)
                }
                ExploreResultItem::Outlines { outlines } => {
                    d_n += outlines
                        .iter()
                        .map(|o| outline_text_len(o) + JOIN_BYTES)
                        .sum::<usize>();
                }
                ExploreResultItem::Slices { slices } => {
                    for (idx, s) in slices.iter().enumerate() {
                        let sc = shortcuts_ref.and_then(|m| m.get(&idx));
                        let len = effective_slice_section_len(s, sc) + JOIN_BYTES;
                        if sc.is_some() || is_real_slice(s) {
                            d_s += len;
                        } else {
                            fixed += len;
                        }
                    }
                }
                other => fixed += section_total(other),
            }
        }
        let mut has_soft_oversized_whole_file = false;
        if economic_budget {
            let est_slice_budget = budget
                .saturating_sub(fixed + d_n)
                .min(DEFAULT_SLICE_INLINE_CAP_BYTES);
            for item in &resp.results {
                if let ExploreResultItem::Slices { slices } = item {
                    let real_count = slices
                        .iter()
                        .enumerate()
                        .filter(|(idx, s)| {
                            shortcuts_ref.and_then(|m| m.get(idx)).is_some() || is_real_slice(s)
                        })
                        .count();
                    let (single_limit, total_limit) =
                        whole_file_soft_limits(has_qo, real_count, est_slice_budget);
                    let mut cum_whole = 0usize;
                    for (idx, s) in slices.iter().enumerate() {
                        let sc = shortcuts_ref.and_then(|m| m.get(&idx));
                        if (sc.is_some() || is_real_slice(s))
                            && unranged_ref.is_some_and(|set| set.contains(&idx))
                            && is_whole_file(s, s.end_line)
                        {
                            let len = effective_slice_section_len(s, sc) + JOIN_BYTES;
                            cum_whole += len;
                            if len > single_limit || cum_whole > total_limit {
                                has_soft_oversized_whole_file = true;
                                break;
                            }
                        }
                    }
                }
            }
        }
        if !has_soft_oversized_whole_file
            && fixed + d_n + d_s <= budget
            && d_n <= FIREWALL_SPILL_THRESHOLD_BYTES
        {
            prune_redundant_whole_file_outlines(&mut resp.results);
            return Ok(soft_trimmed.then(|| BudgetReport {
                raw_bytes: raw_bytes as u64,
                folded_bytes: explore_response_text_len(resp, None, Some(root)) as u64,
            }));
        }

        let n_cap = if d_s > 0 {
            (t_eff / 2).max(budget.saturating_sub(fixed + d_s))
        } else {
            budget.saturating_sub(fixed)
        };
        let n = d_n.min(FIREWALL_SPILL_THRESHOLD_BYTES).min(n_cap);
        if d_n > n {
            let original = std::mem::take(&mut resp.results);
            let mut allot = n;
            let mut degraded = degrade_discovery(&original, allot, &pin_hints);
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
                degraded = degrade_discovery(&original, allot, &pin_hints);
            }
            resp.results = degraded;
        }

        self.fit_slices(
            root,
            resp,
            pending,
            budget,
            economic_budget,
            documents,
            &pin_hints,
        )
        .await?;
        Ok(Some(BudgetReport {
            raw_bytes: raw_bytes as u64,
            folded_bytes: explore_response_text_len(resp, None, Some(root)) as u64,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    async fn fit_slices(
        &self,
        root: &Path,
        resp: &mut ExploreResponse,
        pending: &mut Option<SessionReadPlan>,
        budget: usize,
        economic_budget: bool,
        documents: &Arc<ExploreDocuments>,
        pin_hints: &OutlinePinHints,
    ) -> Result<()> {
        let Some(slices_pos) = resp
            .results
            .iter()
            .position(|i| matches!(i, ExploreResultItem::Slices { .. }))
        else {
            return Ok(());
        };
        // A trimmed section may omit optional annotations even if all lines
        // fit. Its length cannot price a later untrimmed request.
        if let Some(p) = pending.as_mut() {
            p.single_request = None;
        }
        let mut base = std::mem::take(&mut resp.results);
        let ExploreResultItem::Slices { slices } = &mut base[slices_pos] else {
            unreachable!()
        };
        let mut shortcuts = pending
            .as_mut()
            .map(|p| std::mem::take(&mut p.whole_file_shortcuts))
            .unwrap_or_default();
        let unranged = pending
            .as_mut()
            .map(|p| std::mem::take(&mut p.unranged_whole_file_indices))
            .unwrap_or_default();
        let mut states: Vec<SliceState> = std::mem::take(slices)
            .into_iter()
            .enumerate()
            .map(|(idx, s)| {
                let shortcut = shortcuts.remove(&idx);
                SliceState {
                    orig_end: s.end_line,
                    real: shortcut.is_some() || is_real_slice(&s),
                    unranged_whole_file: unranged.contains(&idx),
                    fate: Fate::Keep,
                    slice: s,
                    shortcut,
                }
            })
            .collect();

        let has_qo = has_queries_or_outlines(&base, Some(slices_pos));
        let real_count = states.iter().filter(|s| s.real).count();
        let fixed = base
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != slices_pos)
            .map(|(_, item)| section_total(item))
            .sum::<usize>()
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
            let note_bytes = section_total(&note);
            notice_bytes = if note_bytes <= notice_budget {
                note_bytes
            } else {
                0
            };
            states.retain(|st| {
                if !st.slice.cache_hit {
                    return true;
                }
                let len = st.effective_len();
                if notice_bytes + len > notice_budget {
                    return false;
                }
                notice_bytes += len;
                true
            });
            if note_bytes <= notice_budget {
                base.push(note);
            }
        }
        let slice_budget = available
            .saturating_sub(notice_bytes)
            .min(DEFAULT_SLICE_INLINE_CAP_BYTES);

        let mut plan = SlicePlan {
            base,
            slices_pos,
            states,
            new_outlines: Vec::new(),
            conversion_notes: Vec::new(),
            extra_slices: Vec::new(),
            batch_budget: budget,
        };

        if economic_budget {
            let (single_limit, total_limit) =
                whole_file_soft_limits(has_qo, real_count, slice_budget);
            let mut cum_whole = 0usize;
            for i in 0..plan.states.len() {
                documents.check_cancelled()?;
                let st = &plan.states[i];
                if !st.real || !st.unranged_whole_file || !is_whole_file(&st.slice, st.orig_end) {
                    continue;
                }
                let eff = st.effective_len();
                if eff <= single_limit && cum_whole + eff <= total_limit {
                    cum_whole += eff;
                    continue;
                }
                let (path, total_lines, rev) = (
                    st.slice.path.clone(),
                    st.slice.total_lines,
                    st.slice.rev.clone(),
                );
                if let Some((_, shortcut_opt)) = self
                    .try_convert_whole_slice_to_outline(
                        root,
                        &mut plan,
                        i,
                        |_| SOFT_CONVERTED_OUTLINE_BUDGET_BYTES,
                        documents,
                        pin_hints,
                    )
                    .await?
                    && let Some(matched_lines) = pin_hints.matched_lines_by_path.get(&path)
                {
                    let windows = merge_match_windows(matched_lines, total_lines);
                    let doc_opt = shortcut_opt
                        .map(|sc| sc.document)
                        .or_else(|| documents.get(Path::new(&path)).ok());
                    if !windows.is_empty()
                        && let Some(doc) = doc_opt
                    {
                        for (ws, we) in windows {
                            let doc_c = Arc::clone(&doc);
                            if let Ok(content) = self
                                .run_explore_blocking(documents, move || {
                                    format_and_redact_slice_lines(&doc_c, ws, we)
                                })
                                .await
                            {
                                plan.extra_slices.push(FileSliceResult {
                                    path: path.clone(),
                                    start_line: ws,
                                    end_line: we,
                                    total_lines,
                                    cache_hit: false,
                                    saved_bytes: 0,
                                    content,
                                    rev: rev.clone(),
                                    scope: None,
                                });
                            }
                        }
                    }
                }
            }
        }

        let remaining_real_total: usize = plan
            .states
            .iter()
            .filter(|s| s.real && matches!(s.fate, Fate::Keep | Fate::Trimmed))
            .map(SliceState::effective_len)
            .sum();
        let extra_overhead: usize = plan.extra_slices.iter().map(slice_len).sum::<usize>()
            + plan
                .new_outlines
                .iter()
                .map(|o| outline_text_len(o) + JOIN_BYTES)
                .sum::<usize>()
            + results_total(&plan.conversion_notes);
        let eff_slice_budget = slice_budget.saturating_sub(extra_overhead);

        if remaining_real_total > eff_slice_budget || plan.size_upper_bound() > budget {
            self.plan_slice_fates(root, &mut plan, eff_slice_budget, documents, pin_hints)
                .await?;
            Self::settle_intra_batch_hits(&mut plan);
            while plan.size_upper_bound() > budget {
                let overflow = plan.size_upper_bound() - budget;
                let Some(idx) = plan
                    .states
                    .iter()
                    .rposition(|s| s.real && matches!(s.fate, Fate::Keep | Fate::Trimmed))
                else {
                    if !plan.extra_slices.is_empty() {
                        plan.extra_slices.pop();
                        continue;
                    }
                    break;
                };
                if let Some(sc) = plan.states[idx].shortcut.take() {
                    let cur_avail = plan.states[idx]
                        .effective_len()
                        .saturating_sub(overflow + 8)
                        .max(256);
                    plan.states[idx].slice.content = self
                        .run_explore_blocking(documents, move || {
                            format_and_redact_head_prefix(&sc.document, cur_avail)
                        })
                        .await?;
                }
                let target_len = plan.states[idx]
                    .effective_len()
                    .saturating_sub(overflow + 8);
                if target_len >= 256
                    && let Some((content, new_end)) = trim_slice_head(
                        &plan.states[idx].slice,
                        plan.states[idx].orig_end,
                        target_len,
                        OVERFLOW_SHRINK_MIN_LINES,
                    )
                {
                    let st = &mut plan.states[idx];
                    st.slice.content = content;
                    st.slice.end_line = new_end;
                    st.fate = Fate::Trimmed;
                } else {
                    plan.states[idx].fate = Fate::Deferred;
                    plan.states[idx].shortcut = None;
                }
                Self::settle_intra_batch_hits(&mut plan);
            }
        }
        Self::settle_intra_batch_hits(&mut plan);
        for st in &mut plan.states {
            if matches!(st.fate, Fate::Keep | Fate::Trimmed)
                && let Some(sc) = st.shortcut.take()
            {
                let (start, end) = (st.slice.start_line, st.slice.end_line);
                st.slice.content = self
                    .run_explore_blocking(documents, move || {
                        format_and_redact_slice_lines(&sc.document, start, end)
                    })
                    .await?;
            }
        }
        resp.results = plan.assemble();
        Ok(())
    }

    async fn plan_slice_fates(
        &self,
        root: &Path,
        plan: &mut SlicePlan,
        slice_budget: usize,
        documents: &Arc<ExploreDocuments>,
        pin_hints: &OutlinePinHints,
    ) -> Result<()> {
        let mut remaining =
            slice_budget.saturating_sub(estimate_deferred_reserve(&plan.states, slice_budget));
        let sizes: Vec<usize> = plan.states.iter().map(SliceState::effective_len).collect();
        let mut admitted = vec![false; plan.states.len()];
        let mut by_size: Vec<usize> = (0..plan.states.len())
            .filter(|&i| plan.states[i].real && plan.states[i].fate == Fate::Keep)
            .collect();
        by_size.sort_by_key(|&i| sizes[i]);
        let (mut left, mut fair_open) = (by_size.len(), true);
        for &i in &by_size {
            let size = sizes[i];
            if fair_open && left > 0 && size <= remaining / left {
                admitted[i] = true;
                remaining -= size;
                left -= 1;
            } else {
                fair_open = false;
                if size <= SMALL_SLICE_FAST_ADMIT_BYTES
                    && (remaining >= size + PARTIAL_TRIM_MIN_REMAINING_BYTES
                        || (left <= 1 && size <= remaining))
                {
                    admitted[i] = true;
                    remaining -= size;
                    left = left.saturating_sub(1);
                }
            }
        }

        let mut partial_done = false;
        for i in 0..plan.states.len() {
            documents.check_cancelled()?;
            if !plan.states[i].real || plan.states[i].fate != Fate::Keep || admitted[i] {
                continue;
            }
            if sizes[i] <= remaining {
                remaining -= sizes[i];
                continue;
            }
            let whole = plan.states[i].unranged_whole_file
                && is_whole_file(&plan.states[i].slice, plan.states[i].orig_end);
            if whole && remaining >= OUTLINE_CONVERSION_MIN_REMAINING_BYTES {
                let has_more = (i + 1..plan.states.len()).any(|j| {
                    plan.states[j].real && plan.states[j].fate == Fate::Keep && !admitted[j]
                });
                let conv_cap = if has_more {
                    OUTLINE_CONVERSION_BUDGET_BYTES
                } else {
                    OUTLINE_CONVERSION_SOLO_BUDGET_BYTES
                };
                if let Some((spent, _)) = self
                    .try_convert_whole_slice_to_outline(
                        root,
                        plan,
                        i,
                        |note_cost| {
                            remaining
                                .min(conv_cap)
                                .saturating_sub(note_cost + JOIN_BYTES)
                        },
                        documents,
                        pin_hints,
                    )
                    .await?
                {
                    remaining = remaining.saturating_sub(spent);
                    continue;
                }
            }
            if !partial_done && remaining >= PARTIAL_TRIM_MIN_REMAINING_BYTES {
                let mut materialized = false;
                if let Some(sc) = plan.states[i].shortcut.take() {
                    plan.states[i].slice.content = self
                        .run_explore_blocking(documents, move || {
                            format_and_redact_head_prefix(&sc.document, remaining)
                        })
                        .await?;
                    materialized = true;
                }
                let span_lines = plan.states[i]
                    .orig_end
                    .saturating_sub(plan.states[i].slice.start_line)
                    + 1;
                let min_preview_lines = if span_lines >= 16 && remaining >= 1_000 {
                    8
                } else {
                    1
                };
                if let Some((content, new_end)) = trim_slice_head(
                    &plan.states[i].slice,
                    plan.states[i].orig_end,
                    remaining,
                    min_preview_lines,
                )
                .or_else(|| {
                    trim_slice_head(&plan.states[i].slice, plan.states[i].orig_end, remaining, 1)
                }) {
                    let st = &mut plan.states[i];
                    st.slice.content = content;
                    st.slice.end_line = new_end;
                    st.fate = Fate::Trimmed;
                    remaining = remaining.saturating_sub(slice_len(&st.slice));
                    partial_done = true;
                    continue;
                } else if materialized
                    && slice_len(&plan.states[i].slice) <= remaining
                    && plan.states[i].slice.content.lines().count() >= plan.states[i].orig_end
                {
                    remaining = remaining.saturating_sub(slice_len(&plan.states[i].slice));
                    continue;
                }
            }
            plan.states[i].fate = Fate::Deferred;
            plan.states[i].shortcut = None;
        }
        Ok(())
    }

    fn settle_intra_batch_hits(plan: &mut SlicePlan) {
        let delivered: Vec<(String, usize, usize)> = plan
            .states
            .iter()
            .filter(|s| s.real && matches!(s.fate, Fate::Keep | Fate::Trimmed))
            .map(|s| (s.slice.path.clone(), s.slice.start_line, s.slice.end_line))
            .collect();
        for st in &mut plan.states {
            if st.fate == Fate::Keep
                && intra_batch_hit(&st.slice)
                && !delivered.iter().any(|(p, s, e)| {
                    *p == st.slice.path && *s <= st.slice.start_line && *e >= st.slice.end_line
                })
            {
                st.fate = Fate::Deferred;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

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
            while outline_prefix_mask_text_len(
                &out.path,
                out.grammar,
                out.total_lines,
                &out.symbols,
                0,
                &pinned,
            ) > target
            {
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
                outline_prefix_mask_text_len(
                    &out.path,
                    out.grammar,
                    out.total_lines,
                    &out.symbols,
                    k,
                    &pinned,
                ) <= target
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
