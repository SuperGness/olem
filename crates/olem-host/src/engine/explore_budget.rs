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
const PARTIAL_TRIM_MIN_REMAINING_BYTES: usize = 1_200;
const SMALL_SLICE_FAST_ADMIT_BYTES: usize = 1_600;
const OVERFLOW_SHRINK_MIN_LINES: usize = 8;
const SOFT_CO_OUTLINE_PER_FILE_BYTES: usize = 1_500;
const SOFT_CO_OUTLINE_TOTAL_BYTES: usize = 4_000;
const SOFT_SOLO_OUTLINE_PER_FILE_BYTES: usize = 3_500;
const SOFT_SOLO_OUTLINE_TOTAL_BYTES: usize = 12_000;
const SOFT_MIXED_WHOLE_FILE_BYTES: usize = 8 * 1024;
const SOFT_MIXED_WHOLE_TOTAL_BYTES: usize = 16 * 1024;
const SOFT_SOLO_WHOLE_FILE_BYTES: usize = 24 * 1024;
const SOFT_CONVERTED_OUTLINE_BUDGET_BYTES: usize = 1_800;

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
        for item in items.iter().filter(|item| !is_aux(item)) {
            render_fn(out, item)?;
        }
        for item in items.iter().filter(is_aux).take(2) {
            render_fn(out, item)?;
        }
        let mut dirs: [&str; 3] = [""; 3];
        let mut dir_len = 0usize;
        for item in items.iter().filter(is_aux).skip(2) {
            let p = path_fn(item);
            let top = p.split('/').next().unwrap_or(p);
            if !dirs[..dir_len].contains(&top) {
                dirs[dir_len] = top;
                dir_len += 1;
                if dir_len == 3 {
                    break;
                }
            }
        }
        write!(
            out,
            "\n  ... [+{} more in archive/fixture dirs (",
            aux_count - 2
        )?;
        for (i, dir) in dirs[..dir_len].iter().enumerate() {
            if i > 0 {
                out.write_str(", ")?;
            }
            out.write_str(dir)?;
        }
        write!(
            out,
            "); pass path=\"{}/\" to inspect]",
            dirs[..dir_len].first().copied().unwrap_or("legacy")
        )?;
    } else {
        for item in items {
            render_fn(out, item)?;
        }
    }
    Ok(())
}

fn matches_files_text_len(
    query_index: usize,
    pattern: &str,
    total_matches: usize,
    count_truncated: bool,
    files: &[String],
) -> usize {
    let mut out = ByteCounter::default();
    let plus = if count_truncated { "+" } else { "" };
    let _ = write!(
        out,
        "=== Matches [q#{query_index} pattern=\"{pattern}\" total={total_matches}{plus}] ==="
    );
    let _ = write_archive_capped_lines(
        &mut out,
        files,
        |f| f.as_str(),
        |out, f| write!(out, "\n{f}"),
    );
    out.0
}

fn matches_by_indices_text_len(
    query_index: usize,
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
        "=== Matches [q#{query_index} pattern=\"{pattern}\" total={total_matches}{plus}] ==="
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
            let trimmed_text = m.text.trim_start();
            let mut suffix_container: Option<&str> = None;
            let mut suffix_end = None;
            match &m.scope {
                Some(sc) if m.line == sc.start_line => {
                    suffix_container = sc
                        .name
                        .rsplit_once("::")
                        .map(|(c, _)| c)
                        .filter(|c| !c.is_empty() && !trimmed_text.contains(c));
                    if sc.end_line > sc.start_line {
                        suffix_end = Some(sc.end_line);
                    }
                    last_scope = Some(sc);
                }
                Some(sc) => {
                    if last_scope != Some(sc) {
                        write!(
                            out,
                            "\n  @ {} L{}-{}",
                            sc.name, sc.start_line, sc.end_line
                        )?;
                        last_scope = Some(sc);
                    }
                }
                None => last_scope = None,
            }
            write!(out, "\n  {}: {}", m.line, trimmed_text)?;
            match (suffix_container, suffix_end) {
                (Some(c), Some(end)) => write!(out, " [in {c} →L{end}]")?,
                (Some(c), None) => write!(out, " [in {c}]")?,
                (None, Some(end)) => write!(out, " [→L{end}]")?,
                (None, None) => {}
            }
            Ok(())
        },
    );
    out.0
}

fn write_outline_symbol_line<W: fmt::Write + ?Sized>(
    out: &mut W,
    s: &SymbolEntry,
) -> fmt::Result {
    write!(out, "  L{}", s.start_line)?;
    if s.start_line != s.end_line {
        write!(out, "-{}", s.end_line)?;
    }
    let sig = s.signature.trim_end();
    let sig = sig.strip_suffix('{').unwrap_or(sig).trim_end();
    let last_segment = s.name.rsplit("::").next().unwrap_or(&s.name);
    if sig.is_empty() || !sig.contains(last_segment) {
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

#[cfg(test)]
fn outline_prefix_text_len(
    path: &str,
    grammar: GrammarId,
    total_lines: usize,
    symbols: &[SymbolEntry],
    keep_prefix: usize,
    pinned: impl Fn(&SymbolEntry) -> bool,
) -> usize {
    let mut out = ByteCounter::default();
    let _ = write!(
        out,
        "=== Outline {path} ({}, {total_lines}L) ===",
        grammar.as_str()
    );
    for (i, s) in symbols.iter().enumerate() {
        if i >= keep_prefix && !pinned(s) {
            continue;
        }
        let _ = out.write_char('\n');
        let _ = write_outline_symbol_line(&mut out, s);
    }
    if total_lines >= 200 {
        let sample_end = total_lines.min(80).max(1);
        let _ = write!(
            out,
            "\n  [Tip: read spans via read_files \"{path}#Symbol\" or \"{path}:1-{sample_end}\"]"
        );
    }
    out.0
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
        if i >= keep_prefix && !pinned_mask.get(i).copied().unwrap_or(false) {
            continue;
        }
        let _ = out.write_char('\n');
        let _ = write_outline_symbol_line(&mut out, s);
    }
    if total_lines >= 200 {
        let sample_end = total_lines.min(80).max(1);
        let _ = write!(
            out,
            "\n  [Tip: read spans via read_files \"{path}#Symbol\" or \"{path}:1-{sample_end}\"]"
        );
    }
    out.0
}

fn redacted_paths_section_len(redacted_paths: &[String]) -> usize {
    if redacted_paths.is_empty() {
        return 0;
    }
    "[Redacted sensitive paths: ]".len()
        + redacted_paths.iter().map(String::len).sum::<usize>()
        + redacted_paths.len().saturating_sub(1) * 2
}

fn effective_slice_section_len(
    s: &FileSliceResult,
    shortcut: Option<&WholeFileShortcut>,
) -> usize {
    match shortcut {
        Some(sc) => slice_section_len(s) + 1 + sc.estimated_content_bytes,
        None => slice_section_len(s),
    }
}

fn explore_response_text_len(
    resp: &ExploreResponse,
    shortcuts: Option<&HashMap<usize, WholeFileShortcut>>,
) -> usize {
    let mut total = 0usize;
    let mut parts = 0usize;
    let mut add_part = |len: usize| {
        if parts > 0 {
            total += JOIN_BYTES;
        }
        total += len;
        parts += 1;
    };

    if let Some(ref sid) = resp.spill_id {
        let body_len = resp.summary.as_deref().map_or(0, str::len);
        add_part("[Spill spill_id=]\n".len() + sid.len() + body_len);
    } else if let Some(ref body) = resp.summary {
        add_part(body.len());
    }

    for item in &resp.results {
        match item {
            ExploreResultItem::Outlines { outlines } if outlines.is_empty() => {}
            ExploreResultItem::Slices { slices } if slices.is_empty() => {}
            ExploreResultItem::Slices { slices } => {
                let mut sec_len = 0usize;
                for (idx, s) in slices.iter().enumerate() {
                    if idx > 0 {
                        sec_len += JOIN_BYTES;
                    }
                    sec_len += effective_slice_section_len(
                        s,
                        shortcuts.and_then(|map| map.get(&idx)),
                    );
                }
                add_part(sec_len);
            }
            other => add_part(item_len(other)),
        }
    }

    if !resp.redacted_paths.is_empty() {
        add_part(redacted_paths_section_len(&resp.redacted_paths));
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

fn item_len(item: &ExploreResultItem) -> usize {
    explore_item_text_len(item)
}

fn outline_len(o: &FileOutline) -> usize {
    outline_text_len(o)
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
        other => item_len(other) + JOIN_BYTES,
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

fn redacted_overhead(resp: &ExploreResponse) -> usize {
    if resp.redacted_paths.is_empty() {
        return 0;
    }
    redacted_paths_section_len(&resp.redacted_paths) + JOIN_BYTES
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

/// Fair-share allotments: units at or under the current share keep their size and the leftover is
/// redistributed among the larger ones.
fn water_fill(sizes: &[usize], budget: usize) -> Vec<usize> {
    let mut order: Vec<usize> = (0..sizes.len()).collect();
    order.sort_by_key(|&i| sizes[i]);
    let mut remaining = budget;
    let mut out = vec![0usize; sizes.len()];
    for (rank, &i) in order.iter().enumerate() {
        let share = remaining / (sizes.len() - rank);
        let allot = sizes[i].min(share);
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
        let note = ExploreResultItem::Note {
            text: format!("[q#{qi}: +{} more files (budget)]", files.len() - k),
        };
        return (with(Vec::new(), files[..k].to_vec()), Some(note));
    }
    if matches.is_empty() {
        return (item.clone(), None);
    }

    let mut paths: Vec<&str> = Vec::new();
    let mut totals: HashMap<&str, usize> = HashMap::new();
    for m in matches {
        let c = totals.entry(m.path.as_str()).or_insert(0);
        if *c == 0 {
            paths.push(m.path.as_str());
        }
        *c += 1;
    }
    let ranked = ranked_match_indices(matches);
    let mut probe_indices: Vec<usize> = Vec::with_capacity(matches.len());
    let mut fits = |n: usize| {
        probe_indices.clear();
        probe_indices.extend_from_slice(&ranked[..n.min(ranked.len())]);
        probe_indices.sort_unstable();
        matches_by_indices_text_len(
            qi,
            pattern,
            *total_matches,
            *count_truncated,
            matches,
            &probe_indices,
        ) <= target
    };
    let mut n = largest_fitting(1, matches.len(), &mut fits).unwrap_or(1);
    while n > 1 && !fits(n) {
        n -= 1;
    }
    probe_indices.clear();
    probe_indices.extend_from_slice(&ranked[..n.min(ranked.len())]);
    probe_indices.sort_unstable();
    let kept: Vec<SearchMatch> = probe_indices.iter().map(|&i| matches[i].clone()).collect();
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
    let header = item_len(&ExploreResultItem::Git {
        query_index: *query_index,
        args: args.clone(),
        output: String::new(),
    });
    let trailer = |hidden: usize| {
        format!("… [git output truncated: +{hidden} lines; narrow with -n/--stat/pathspec]")
    };
    let avail = target.saturating_sub(header + trailer(lines.len()).len() + 1);
    let mut acc = 0usize;
    let mut kept = 0usize;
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
        let mut hints = Self::default();
        let mut seen_tokens: HashSet<String> = HashSet::new();
        for item in items {
            let ExploreResultItem::Matches {
                pattern, matches, ..
            } = item
            else {
                continue;
            };
            for raw_tok in pattern.split(|c: char| !c.is_alphanumeric() && c != '_') {
                if raw_tok.len() < 3 {
                    continue;
                }
                let tok = raw_tok.to_ascii_lowercase();
                if matches!(
                    tok.as_str(),
                    "pub"
                        | "async"
                        | "const"
                        | "mut"
                        | "let"
                        | "use"
                        | "mod"
                        | "impl"
                        | "for"
                        | "str"
                        | "self"
                        | "super"
                        | "crate"
                        | "true"
                        | "false"
                        | "some"
                        | "none"
                        | "err"
                        | "vec"
                        | "box"
                        | "arc"
                ) {
                    continue;
                }
                if hints.query_tokens.len() < 16 && seen_tokens.insert(tok.clone()) {
                    hints.query_tokens.push(tok);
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
        hints
    }

    fn is_query_relevant(&self, path: &str, s: &SymbolEntry) -> bool {
        if s.kind == "impl" {
            return false;
        }
        if let Some(lines) = self.matched_lines_by_path.get(path)
            && lines
                .iter()
                .any(|&line| s.start_line <= line && line <= s.end_line)
        {
            return true;
        }
        if !self.query_tokens.is_empty() {
            let lower = s.name.to_ascii_lowercase();
            if self.query_tokens.iter().any(|tok| lower.contains(tok)) {
                return true;
            }
        }
        false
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
    if outline_len(o) <= target {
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
            let sig = s.signature.trim_end();
            let sig = sig.strip_suffix('{').unwrap_or(sig).trim_end();
            s.signature = format!("{sig} /* {n} nested symbols folded */");
        }
    }
    if outline_len(&out) <= target {
        return (out, trim);
    }

    let after_fold = out.symbols.len();
    let grammar = out.grammar;
    let out_path = out.path.clone();

    // Stage 2: drop low-signal declarations unless folded or query-relevant.
    // Keep `impl` methods (`::`) intact; compact signatures first in Stage 3.
    out.symbols.retain(|s| {
        is_folded_test_container(s)
            || hints.is_query_relevant(&out_path, s)
            || !(matches!(
                s.kind.as_str(),
                "const" | "static" | "mod" | "imports" | "import"
            ) || (s.kind == "type" && grammar != GrammarId::Go))
    });

    // Stage 3: clear signatures on non-pinned symbols first to preserve all `::` impl methods.
    if outline_len(&out) > target {
        for s in &mut out.symbols {
            if !is_folded_test_container(s) && !hints.is_query_relevant(&out_path, s) {
                s.signature.clear();
            }
        }
    }

    // Stage 4: clear signatures on query-pinned symbols if still over budget.
    if outline_len(&out) > target {
        for s in &mut out.symbols {
            if !is_folded_test_container(s) {
                s.signature.clear();
            }
        }
    }

    // Stage 5: drop redundant bare `impl` container headers if still over budget.
    if outline_len(&out) > target {
        out.symbols
            .retain(|s| is_folded_test_container(s) || s.kind != "impl");
    }

    // Stage 6: prefix + pinned binary-search fit while guaranteeing <= target bytes.
    if outline_len(&out) > target {
        let mut pinned_mask: Vec<bool> = out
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
            &pinned_mask,
        ) > target
        {
            if let Some(pos) = (0..out.symbols.len())
                .rev()
                .find(|&i| pinned_mask[i] && !is_folded_test_container(&out.symbols[i]))
            {
                pinned_mask[pos] = false;
            } else if let Some(pos) = (0..out.symbols.len()).rev().find(|&i| pinned_mask[i]) {
                pinned_mask[pos] = false;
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
                &pinned_mask,
            ) <= target
        })
        .unwrap_or(0);
        let mut idx = 0usize;
        out.symbols.retain(|_| {
            let keep = idx < k || pinned_mask[idx];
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
    if parts.is_empty() {
        return None;
    }
    Some(ExploreResultItem::Note {
        text: format!(
            "[outlines trimmed (budget): {} — read \"path#Symbol\" or \"path:start-end\"]",
            parts.join("; ")
        ),
    })
}

/// Degrades Matches / Git / Outline units to a fair share of `n` bytes, inserting explanatory Notes.
fn degrade_discovery(
    items: &[ExploreResultItem],
    n: usize,
    pin_hints: &OutlinePinHints,
) -> Vec<ExploreResultItem> {
    let mut sizes: Vec<usize> = Vec::new();
    for item in items {
        match item {
            ExploreResultItem::Matches { .. } | ExploreResultItem::Git { .. } => {
                sizes.push(section_total(item));
            }
            ExploreResultItem::Outlines { outlines } => {
                sizes.extend(outlines.iter().map(|o| outline_len(o) + JOIN_BYTES));
            }
            _ => {}
        }
    }
    let allots = water_fill(&sizes, n);
    let mut cursor = 0usize;
    let mut out = Vec::with_capacity(items.len() + 4);
    for item in items {
        match item {
            ExploreResultItem::Matches { .. } | ExploreResultItem::Git { .. } => {
                let (size, allot) = (sizes[cursor], allots[cursor]);
                cursor += 1;
                if allot >= size {
                    out.push(item.clone());
                    continue;
                }
                let target = allot.saturating_sub(JOIN_BYTES);
                if matches!(item, ExploreResultItem::Git { .. }) {
                    out.push(degrade_git(item, target));
                } else {
                    let (degraded, note) = degrade_matches(item, target);
                    out.push(degraded);
                    out.extend(note);
                }
            }
            ExploreResultItem::Outlines { outlines } => {
                let mut new_outlines = Vec::with_capacity(outlines.len());
                let mut trims = Vec::new();
                for o in outlines {
                    let (size, allot) = (sizes[cursor], allots[cursor]);
                    cursor += 1;
                    if allot >= size {
                        new_outlines.push(o.clone());
                        continue;
                    }
                    let (degraded, trim) =
                        degrade_outline(o, allot.saturating_sub(JOIN_BYTES), pin_hints);
                    trims.push((o.path.clone(), trim));
                    new_outlines.push(degraded);
                }
                out.push(ExploreResultItem::Outlines {
                    outlines: new_outlines,
                });
                out.extend(outlines_trim_note(&trims));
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

fn strip_trailing_truncation_marker(content: &str) -> &str {
    if let Some(pos) = content.rfind("\n... [truncated:") {
        &content[..pos]
    } else {
        content
    }
}

fn trim_slice_head(
    s: &FileSliceResult,
    orig_end: usize,
    avail_total: usize,
    min_lines: usize,
) -> Option<(String, usize)> {
    let base_content = strip_trailing_truncation_marker(&s.content);
    let lines: Vec<&str> = base_content.lines().collect();
    let hdr =
        slice_section_len(s).saturating_sub(s.content.len() + usize::from(!s.content.is_empty()));
    let marker_len = format!(
        "... [truncated: L{}-L{orig_end} not shown (budget); continue with read_files=[\"{}:{}-{orig_end}\"]]",
        s.start_line + lines.len(),
        s.path,
        s.start_line + lines.len()
    )
    .len();
    let avail = avail_total.saturating_sub(JOIN_BYTES + hdr + 1 + marker_len + 1);
    let mut acc = 0usize;
    let mut kept = 0usize;
    for line in &lines {
        if acc + line.len() + 1 > avail {
            break;
        }
        acc += line.len() + 1;
        kept += 1;
    }
    let effective_min = min_lines.min(lines.len()).max(1);
    if kept < effective_min || (kept >= lines.len() && s.start_line + kept > orig_end) {
        return None;
    }
    let next = s.start_line + kept;
    let mut content = lines[..kept].join("\n");
    content.push_str(&format!(
        "\n... [truncated: L{next}-L{orig_end} not shown (budget); continue with read_files=[\"{}:{next}-{orig_end}\"]]",
        s.path
    ));
    Some((content, next - 1))
}

fn intra_batch_hit(s: &FileSliceResult) -> bool {
    s.cache_hit
        && s.content
            .starts_with("[Cache Hit] Covered earlier in this batch")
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
    let total_est: usize = entries.iter().map(|(_, sz)| *sz).sum();
    if entries.len() >= 3 && total_est > batch_budget && batch_budget >= MIN_TOTAL_BUDGET_BYTES {
        let target_per_batch = batch_budget.saturating_sub(400).max(1_600);
        let mut batches: Vec<Vec<String>> = Vec::new();
        let mut cur_batch: Vec<String> = Vec::new();
        let mut cur_bytes = 0usize;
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
        if batches.len() >= 2 {
            let fmt_list = |b: &[String]| {
                b.iter()
                    .map(|s| format!("\"{s}\""))
                    .collect::<Vec<_>>()
                    .join(",")
            };
            let first = fmt_list(&batches[0]);
            let rest = batches[1..]
                .iter()
                .map(|b| format!("[{}]", fmt_list(b)))
                .collect::<Vec<_>>()
                .join(", ");
            return Some(ExploreResultItem::Note {
                text: format!(
                    "[deferred (budget): call olem_explore again with read_files=[{first}] (then: {rest})]"
                ),
            });
        }
        let quoted: Vec<String> = batches[0].iter().map(|s| format!("\"{s}\"")).collect();
        return Some(ExploreResultItem::Note {
            text: format!(
                "[deferred (budget): call olem_explore again with read_files=[{}]]",
                quoted.join(",")
            ),
        });
    }
    let quoted: Vec<String> = entries.iter().map(|(s, _)| format!("\"{s}\"")).collect();
    Some(ExploreResultItem::Note {
        text: format!(
            "[deferred (budget): call olem_explore again with read_files=[{}]]",
            quoted.join(",")
        ),
    })
}

fn estimate_deferred_reserve(states: &[SliceState], slice_budget: usize) -> usize {
    let mut specs_len = 0usize;
    let mut count = 0usize;
    for st in states.iter().filter(|s| s.real) {
        specs_len += st.spec().len() + 3;
        count += 1;
    }
    if count == 0 {
        return 0;
    }
    let worst = 92 + specs_len + JOIN_BYTES;
    worst.min(slice_budget / 3)
}

fn prune_redundant_whole_file_outlines(results: &mut Vec<ExploreResultItem>) {
    let mut full_slice_paths: HashSet<String> = HashSet::new();
    for item in results.iter() {
        if let ExploreResultItem::Slices { slices } = item {
            for s in slices {
                if is_real_slice(s) && is_whole_file(s, s.end_line) {
                    full_slice_paths.insert(s.path.clone());
                }
            }
        }
    }
    if full_slice_paths.is_empty() {
        return;
    }
    for item in results.iter_mut() {
        if let ExploreResultItem::Outlines { outlines } = item {
            outlines.retain(|o| !full_slice_paths.contains(&o.path));
        }
    }
    results.retain(|item| !matches!(item, ExploreResultItem::Outlines { outlines } if outlines.is_empty()));
}

fn merge_match_windows(lines: &[usize], total_lines: usize) -> Vec<(usize, usize)> {
    let mut sorted: Vec<usize> = lines
        .iter()
        .copied()
        .filter(|&l| l >= 1 && l <= total_lines)
        .collect();
    if sorted.is_empty() {
        return Vec::new();
    }
    sorted.sort_unstable();
    sorted.dedup();
    let mut out: Vec<(usize, usize)> = Vec::new();
    for line in sorted {
        let s = line.saturating_sub(8).max(1);
        let e = (line + 8).min(total_lines);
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
            .filter_map(|item| match item {
                ExploreResultItem::Outlines { outlines } => Some(outlines),
                _ => None,
            })
            .flatten()
            .map(|outline| outline.path.as_str())
            .collect();
        results_total(&self.base)
            + self
                .states
                .iter()
                .filter(|state| matches!(state.fate, Fate::Keep | Fate::Trimmed))
                .map(SliceState::effective_len)
                .sum::<usize>()
            + self
                .extra_slices
                .iter()
                .map(slice_len)
                .sum::<usize>()
            + self
                .new_outlines
                .iter()
                .filter(|outline| paths.insert(&outline.path))
                .map(|outline| outline_len(outline) + JOIN_BYTES)
                .sum::<usize>()
            + results_total(&self.conversion_notes)
            + deferred_note(&self.states, self.batch_budget)
                .as_ref()
                .map_or(0, section_total)
    }

    fn assemble(&self) -> Vec<ExploreResultItem> {
        let mut out: Vec<ExploreResultItem> = Vec::with_capacity(self.base.len() + 4);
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
    /// Fits an explore response into the total rendered-text budget without spilling: discovery
    /// items degrade structurally, slices are admitted small-first, then trimmed, converted to
    /// outlines, or deferred with copy-ready `read_files` specs.
    pub(super) async fn apply_explore_budget(
        &self,
        root: &Path,
        resp: &mut ExploreResponse,
        pending: &mut Option<PendingSliceCommit>,
        total_cap: usize,
        economic_budget: bool,
        documents: &Arc<ExploreDocuments>,
    ) -> Result<Option<BudgetReport>> {
        let t = total_cap.max(MIN_TOTAL_BUDGET_BYTES);
        let t_eff = t.saturating_sub(redacted_overhead(resp));
        let budget = t_eff + JOIN_BYTES;
        let raw_bytes = explore_response_text_len(
            resp,
            pending.as_ref().map(|p| &p.whole_file_shortcuts),
        );
        let pin_hints = OutlinePinHints::from_results(&resp.results);

        let mut soft_trimmed = false;
        if economic_budget {
            let has_non_outline = resp.results.iter().any(|item| {
                matches!(
                    item,
                    ExploreResultItem::Matches { .. }
                        | ExploreResultItem::Git { .. }
                        | ExploreResultItem::Slices { .. }
                )
            });
            let outline_count: usize = resp
                .results
                .iter()
                .filter_map(|item| match item {
                    ExploreResultItem::Outlines { outlines } => Some(outlines.len()),
                    _ => None,
                })
                .sum();
            let outline_bytes: usize = resp
                .results
                .iter()
                .filter_map(|item| match item {
                    ExploreResultItem::Outlines { outlines } => Some(
                        outlines
                            .iter()
                            .map(|o| outline_len(o) + JOIN_BYTES)
                            .sum::<usize>(),
                    ),
                    _ => None,
                })
                .sum();
            let soft_outline_cap = if has_non_outline {
                (SOFT_CO_OUTLINE_PER_FILE_BYTES * outline_count).min(SOFT_CO_OUTLINE_TOTAL_BYTES)
            } else {
                (SOFT_SOLO_OUTLINE_PER_FILE_BYTES * outline_count).min(SOFT_SOLO_OUTLINE_TOTAL_BYTES)
            };
            if outline_count > 0 && outline_bytes > soft_outline_cap {
                let mut sizes = Vec::with_capacity(outline_count);
                for item in &resp.results {
                    if let ExploreResultItem::Outlines { outlines } = item {
                        sizes.extend(outlines.iter().map(|o| outline_len(o) + JOIN_BYTES));
                    }
                }
                let allots = water_fill(&sizes, soft_outline_cap);
                let mut cursor = 0usize;
                let original = std::mem::take(&mut resp.results);
                let mut out = Vec::with_capacity(original.len() + 2);
                for item in original {
                    if let ExploreResultItem::Outlines { outlines } = item {
                        let mut new_outlines = Vec::with_capacity(outlines.len());
                        let mut trims = Vec::new();
                        for o in outlines {
                            let (sz, allot) = (sizes[cursor], allots[cursor]);
                            cursor += 1;
                            if allot >= sz {
                                new_outlines.push(o);
                            } else {
                                let (degraded, trim) = degrade_outline(
                                    &o,
                                    allot.saturating_sub(JOIN_BYTES),
                                    &pin_hints,
                                );
                                trims.push((o.path.clone(), trim));
                                new_outlines.push(degraded);
                            }
                        }
                        out.push(ExploreResultItem::Outlines {
                            outlines: new_outlines,
                        });
                        out.extend(outlines_trim_note(&trims));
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
        let mut has_soft_oversized_whole_file = false;
        let has_queries_or_outlines = resp.results.iter().any(|item| {
            matches!(
                item,
                ExploreResultItem::Matches { .. }
                    | ExploreResultItem::Git { .. }
                    | ExploreResultItem::Outlines { .. }
            )
        });
        for item in &resp.results {
            match item {
                ExploreResultItem::Matches { .. } | ExploreResultItem::Git { .. } => {
                    d_n += section_total(item);
                }
                ExploreResultItem::Outlines { outlines } => {
                    d_n += outlines
                        .iter()
                        .map(|o| outline_len(o) + JOIN_BYTES)
                        .sum::<usize>();
                }
                ExploreResultItem::Slices { slices } => {
                    let real_count = slices
                        .iter()
                        .enumerate()
                        .filter(|(idx, s)| {
                            shortcuts_ref.and_then(|map| map.get(idx)).is_some() || is_real_slice(s)
                        })
                        .count();
                    let mixed_batch = has_queries_or_outlines || real_count > 1;
                    let single_limit = if mixed_batch {
                        SOFT_MIXED_WHOLE_FILE_BYTES
                    } else {
                        SOFT_SOLO_WHOLE_FILE_BYTES
                    };
                    let mut cum_whole = 0usize;
                    for (idx, s) in slices.iter().enumerate() {
                        let sc = shortcuts_ref.and_then(|map| map.get(&idx));
                        let len = effective_slice_section_len(s, sc) + JOIN_BYTES;
                        if sc.is_some() || is_real_slice(s) {
                            d_s += len;
                            if economic_budget
                                && unranged_ref.is_some_and(|set| set.contains(&idx))
                                && is_whole_file(s, s.end_line)
                            {
                                cum_whole += len;
                                if len > single_limit
                                    || (mixed_batch && cum_whole > SOFT_MIXED_WHOLE_TOTAL_BYTES)
                                {
                                    has_soft_oversized_whole_file = true;
                                }
                            }
                        } else {
                            fixed += len;
                        }
                    }
                }
                other => fixed += section_total(other),
            }
        }
        if !has_soft_oversized_whole_file
            && fixed + d_n + d_s <= budget
            && d_n <= FIREWALL_SPILL_THRESHOLD_BYTES
        {
            // Materialize any whole-file shortcuts (none expected under budget) and drop
            // outlines duplicated by delivered whole-file slices.
            prune_redundant_whole_file_outlines(&mut resp.results);
            if soft_trimmed {
                let folded_bytes = explore_response_text_len(resp, None);
                return Ok(Some(BudgetReport {
                    raw_bytes: raw_bytes as u64,
                    folded_bytes: folded_bytes as u64,
                }));
            }
            return Ok(None);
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

        let folded_bytes = explore_response_text_len(resp, None);
        Ok(Some(BudgetReport {
            raw_bytes: raw_bytes as u64,
            folded_bytes: folded_bytes as u64,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    async fn fit_slices(
        &self,
        root: &Path,
        resp: &mut ExploreResponse,
        pending: &mut Option<PendingSliceCommit>,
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
        let mut base = std::mem::take(&mut resp.results);
        let ExploreResultItem::Slices { slices } = &mut base[slices_pos] else {
            unreachable!("position() matched a Slices item");
        };
        let mut shortcuts = pending
            .as_mut()
            .map(|p| std::mem::take(&mut p.whole_file_shortcuts))
            .unwrap_or_default();
        let unranged_whole_files = pending
            .as_mut()
            .map(|p| std::mem::take(&mut p.unranged_whole_file_indices))
            .unwrap_or_default();
        let states: Vec<SliceState> = std::mem::take(slices)
            .into_iter()
            .enumerate()
            .map(|(idx, s)| {
                let shortcut = shortcuts.remove(&idx);
                SliceState {
                    orig_end: s.end_line,
                    real: shortcut.is_some() || is_real_slice(&s),
                    unranged_whole_file: unranged_whole_files.contains(&idx),
                    fate: Fate::Keep,
                    slice: s,
                    shortcut,
                }
            })
            .collect();

        let has_queries_or_outlines = base.iter().enumerate().any(|(i, item)| {
            i != slices_pos
                && matches!(
                    item,
                    ExploreResultItem::Matches { .. }
                        | ExploreResultItem::Git { .. }
                        | ExploreResultItem::Outlines { .. }
                )
        });
        let real_count = states.iter().filter(|s| s.real).count();
        let mixed_batch = has_queries_or_outlines || real_count > 1;

        let non_real: usize = base
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != slices_pos)
            .map(|(_, item)| section_total(item))
            .sum::<usize>()
            + states
                .iter()
                .filter(|s| !s.real)
                .map(SliceState::effective_len)
                .sum::<usize>();
        let slice_budget = budget
            .saturating_sub(non_real)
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

        // Soft economic pre-conversion for oversized speculative unranged whole-file reads.
        let mut extra_loaded_spans: Vec<((PathBuf, String), usize, usize)> = Vec::new();
        if economic_budget {
            let single_limit = if mixed_batch {
                SOFT_MIXED_WHOLE_FILE_BYTES
            } else {
                SOFT_SOLO_WHOLE_FILE_BYTES
            };
            let mut cum_whole = 0usize;
            for i in 0..plan.states.len() {
                documents.check_cancelled()?;
                let st = &plan.states[i];
                if !st.real || !st.unranged_whole_file || !is_whole_file(&st.slice, st.orig_end) {
                    continue;
                }
                let eff = st.effective_len();
                let exceeds = eff > single_limit
                    || (mixed_batch && cum_whole + eff > SOFT_MIXED_WHOLE_TOTAL_BYTES);
                if !exceeds {
                    cum_whole += eff;
                    continue;
                }
                let path = st.slice.path.clone();
                let total_lines = st.slice.total_lines;
                let rev = st.slice.rev.clone();
                let raw_content_bytes = st
                    .shortcut
                    .as_ref()
                    .map_or(st.slice.content.len(), |sc| sc.estimated_content_bytes);
                let (outlines, _) = self
                    .resolve_cached_outlines(root, std::slice::from_ref(&path), documents)
                    .await?;
                if let Some(outline) = outlines
                    .into_iter()
                    .next()
                    .filter(|o| !o.symbols.is_empty())
                {
                    let sample_end = total_lines.min(80).max(1);
                    let note = ExploreResultItem::Note {
                        text: format!(
                            "[{path}: full file is {total_lines}L ({raw_content_bytes} B) > inline budget — outline shown instead; read spans with \"{path}:1-{sample_end}\" or \"{path}#Symbol\"]"
                        ),
                    };
                    let (trimmed, trim) =
                        degrade_outline(&outline, SOFT_CONVERTED_OUTLINE_BUDGET_BYTES, pin_hints);
                    plan.conversion_notes.push(note);
                    if let Some(trim_note) = outlines_trim_note(&[(path.clone(), trim)]) {
                        plan.conversion_notes.push(trim_note);
                    }
                    plan.new_outlines.push(trimmed);
                    plan.states[i].fate = Fate::Converted;
                    let shortcut_opt = plan.states[i].shortcut.take();

                    // If queries in this same explore call matched lines inside `path`, attach
                    // compact ±8-line windows around those hits so the model gets the answer in 1 turn.
                    if let Some(matched_lines) = pin_hints.matched_lines_by_path.get(&path) {
                        let windows = merge_match_windows(matched_lines, total_lines);
                        if !windows.is_empty() {
                            let doc_opt = match shortcut_opt {
                                Some(sc) => Some(sc.document),
                                None => documents.get(Path::new(&path)).ok(),
                            };
                            if let Some(doc) = doc_opt {
                                let canon_opt = documents.canonicalize(Path::new(&path)).ok();
                                let hash = doc.hash.clone();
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
                                        if let Some(ref cpath) = canon_opt {
                                            extra_loaded_spans.push(((cpath.clone(), hash.clone()), ws, we));
                                        }
                                    }
                                }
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
                .map(|o| outline_len(o) + JOIN_BYTES)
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
                    let cur_avail = plan.states[idx].effective_len().saturating_sub(overflow + 8);
                    plan.states[idx].slice.content = self
                        .run_explore_blocking(documents, move || {
                            format_and_redact_head_prefix(&sc.document, cur_avail.max(256))
                        })
                        .await?;
                }
                let cur_len = plan.states[idx].effective_len();
                let target_len = cur_len.saturating_sub(overflow + 8);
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
                    Self::settle_intra_batch_hits(&mut plan);
                    continue;
                }
                plan.states[idx].fate = Fate::Deferred;
                plan.states[idx].shortcut = None;
                Self::settle_intra_batch_hits(&mut plan);
            }
            Self::sync_pending_spans(documents, pending, &plan.states);
        } else if economic_budget && plan.states.iter().any(|s| s.fate == Fate::Converted) {
            Self::sync_pending_spans(documents, pending, &plan.states);
        }
        if !extra_loaded_spans.is_empty()
            && let Some(pend) = pending.as_mut()
        {
            for span in extra_loaded_spans {
                if !pend.loaded_spans.contains(&span) {
                    pend.loaded_spans.push(span);
                }
            }
        }
        // Safety net: ensure no delivered slice ever leaves an unmaterialized shortcut placeholder.
        for st in &mut plan.states {
            if matches!(st.fate, Fate::Keep | Fate::Trimmed)
                && let Some(sc) = st.shortcut.take()
            {
                let start = st.slice.start_line;
                let end = st.slice.end_line;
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
        let reserve = estimate_deferred_reserve(&plan.states, slice_budget);
        let mut remaining = slice_budget.saturating_sub(reserve);

        let sizes: Vec<usize> = plan
            .states
            .iter()
            .map(SliceState::effective_len)
            .collect();
        let mut admitted = vec![false; plan.states.len()];
        let mut by_size: Vec<usize> = (0..plan.states.len())
            .filter(|&i| plan.states[i].real && plan.states[i].fate == Fate::Keep)
            .collect();
        by_size.sort_by_key(|&i| sizes[i]);
        let mut left = by_size.len();
        let mut fair_open = true;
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
            let size = sizes[i];
            if size <= remaining {
                remaining -= size;
                continue;
            }
            let (path, whole) = {
                let st = &plan.states[i];
                (
                    st.slice.path.clone(),
                    st.unranged_whole_file && is_whole_file(&st.slice, st.orig_end),
                )
            };
            if whole && remaining >= OUTLINE_CONVERSION_MIN_REMAINING_BYTES {
                let (outlines, _) = self
                    .resolve_cached_outlines(root, std::slice::from_ref(&path), documents)
                    .await?;
                if let Some(outline) = outlines
                    .into_iter()
                    .next()
                    .filter(|o| !o.symbols.is_empty())
                {
                    let st = &plan.states[i];
                    let raw_content_bytes = st
                        .shortcut
                        .as_ref()
                        .map_or(st.slice.content.len(), |sc| sc.estimated_content_bytes);
                    let sample_end = st.slice.total_lines.min(80).max(1);
                    let note = ExploreResultItem::Note {
                        text: format!(
                            "[{path}: full file is {}L ({} B) > inline budget — outline shown instead; read spans with \"{path}:1-{sample_end}\" or \"{path}#Symbol\"]",
                            st.slice.total_lines, raw_content_bytes
                        ),
                    };
                    let note_cost = item_len(&note) + JOIN_BYTES;
                    let has_more_unadmitted = (i + 1..plan.states.len()).any(|j| {
                        plan.states[j].real && plan.states[j].fate == Fate::Keep && !admitted[j]
                    });
                    let conv_cap = if has_more_unadmitted {
                        OUTLINE_CONVERSION_BUDGET_BYTES
                    } else {
                        OUTLINE_CONVERSION_SOLO_BUDGET_BYTES
                    };
                    let outline_budget = remaining
                        .min(conv_cap)
                        .saturating_sub(note_cost + JOIN_BYTES);
                    let (trimmed, trim) = degrade_outline(&outline, outline_budget, pin_hints);
                    let mut spent = outline_len(&trimmed) + JOIN_BYTES + note_cost;
                    plan.conversion_notes.push(note);
                    if let Some(trim_note) = outlines_trim_note(&[(path.clone(), trim)]) {
                        spent += item_len(&trim_note) + JOIN_BYTES;
                        plan.conversion_notes.push(trim_note);
                    }
                    plan.new_outlines.push(trimmed);
                    remaining = remaining.saturating_sub(spent);
                    plan.states[i].fate = Fate::Converted;
                    plan.states[i].shortcut = None;
                    continue;
                }
            }
            if !partial_done && remaining >= PARTIAL_TRIM_MIN_REMAINING_BYTES {
                let mut materialized_shortcut = false;
                if let Some(sc) = plan.states[i].shortcut.take() {
                    let prefix_budget = remaining;
                    plan.states[i].slice.content = self
                        .run_explore_blocking(documents, move || {
                            format_and_redact_head_prefix(&sc.document, prefix_budget)
                        })
                        .await?;
                    materialized_shortcut = true;
                }
                if let Some((content, new_end)) = trim_slice_head(
                    &plan.states[i].slice,
                    plan.states[i].orig_end,
                    remaining,
                    1,
                ) {
                    let st = &mut plan.states[i];
                    st.slice.content = content;
                    st.slice.end_line = new_end;
                    st.fate = Fate::Trimmed;
                    remaining = remaining.saturating_sub(slice_len(&st.slice));
                    partial_done = true;
                    continue;
                } else if materialized_shortcut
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

    /// Intra-batch cache hits are only valid while a delivered slice of the same path covers them;
    /// otherwise they become deferred reads.
    fn settle_intra_batch_hits(plan: &mut SlicePlan) {
        let delivered: Vec<(String, usize, usize)> = plan
            .states
            .iter()
            .filter(|s| s.real && matches!(s.fate, Fate::Keep | Fate::Trimmed))
            .map(|s| (s.slice.path.clone(), s.slice.start_line, s.slice.end_line))
            .collect();
        for st in &mut plan.states {
            if st.fate == Fate::Keep && intra_batch_hit(&st.slice) {
                let covered = delivered.iter().any(|(p, s, e)| {
                    *p == st.slice.path && *s <= st.slice.start_line && *e >= st.slice.end_line
                });
                if !covered {
                    st.fate = Fate::Deferred;
                }
            }
        }
    }

    fn sync_pending_spans(
        documents: &ExploreDocuments,
        pending: &mut Option<PendingSliceCommit>,
        states: &[SliceState],
    ) {
        let Some(pend) = pending.as_mut() else {
            return;
        };
        for st in states.iter().filter(|s| s.real) {
            let canon = documents.canonicalize(Path::new(&st.slice.path)).ok();
            let start = st.slice.start_line;
            let position = pend.loaded_spans.iter().position(|((cpath, _), sl, el)| {
                *sl == start && *el == st.orig_end && canon.as_ref().is_none_or(|cc| cc == cpath)
            });
            let Some(pos) = position else {
                continue;
            };
            match st.fate {
                Fate::Keep => {}
                Fate::Trimmed => pend.loaded_spans[pos].2 = st.slice.end_line,
                Fate::Deferred | Fate::Converted => {
                    pend.loaded_spans.remove(pos);
                }
            }
        }
        // Credit `saved_bytes_added` only for non-deferred delivered cache-hit slices.
        pend.saved_bytes_added = states
            .iter()
            .filter(|s| s.slice.cache_hit && matches!(s.fate, Fate::Keep | Fate::Trimmed))
            .map(|s| s.slice.saved_bytes)
            .sum();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use olem_graph::rank::select_ranked_matches;

    fn sm(path: &str, line: usize, text: &str) -> SearchMatch {
        SearchMatch {
            path: path.into(),
            line,
            column: 1,
            text: text.into(),
            scope: None,
        }
    }

    #[test]
    fn degrade_keeps_definition_lines_from_every_file_first() {
        let mut matches: Vec<SearchMatch> = (1..=20)
            .map(|i| sm("a.rs", i, "// quota note here"))
            .collect();
        matches.push(sm("b.rs", 1, "pub fn quota() {}"));
        matches.extend((2..=6).map(|i| sm("b.rs", i, "// quota note here")));
        matches.push(sm("c.rs", 1, "pub const QUOTA_A: u32 = 1;"));
        matches.push(sm("c.rs", 2, "pub const QUOTA_B: u32 = 2;"));
        let item = ExploreResultItem::Matches {
            query_index: 0,
            pattern: "quota".into(),
            total_matches: matches.len(),
            count_truncated: false,
            matches: matches.clone(),
            files: Vec::new(),
            not_shown: Vec::new(),
        };
        let six = select_ranked_matches(matches, 6).0;
        let target = item_len(&ExploreResultItem::Matches {
            query_index: 0,
            pattern: "quota".into(),
            total_matches: 28,
            count_truncated: false,
            matches: six,
            files: Vec::new(),
            not_shown: Vec::new(),
        });
        let (degraded, note) = degrade_matches(&item, target);
        let ExploreResultItem::Matches { matches: kept, .. } = degraded else {
            panic!("expected Matches");
        };
        assert!(kept.len() >= 6 && kept.len() < 28, "{}", kept.len());
        for def in [
            "pub fn quota() {}",
            "pub const QUOTA_A: u32 = 1;",
            "pub const QUOTA_B: u32 = 2;",
        ] {
            assert!(kept.iter().any(|m| m.text == def), "{def} missing");
        }
        let ExploreResultItem::Note { text } = note.unwrap() else {
            panic!("expected note");
        };
        assert!(text.contains("matches (budget). Not shown: a.rs"), "{text}");
    }

    #[test]
    fn zero_alloc_text_len_helpers_match_mcp_renderer_byte_for_byte() {
        let matches = vec![
            sm("src/a.rs", 1, "pub fn alpha() {"),
            sm("src/a.rs", 2, "    let x = 1;"),
            sm("fixtures/f1.rs", 1, "fn f1() {}"),
            sm("fixtures/f2.rs", 1, "fn f2() {}"),
            sm("fixtures/f3.rs", 1, "fn f3() {}"),
        ];
        let mut scoped = matches.clone();
        scoped[0].scope = Some(olem_proto::MatchScope {
            name: "alpha".into(),
            start_line: 1,
            end_line: 4,
        });
        scoped[1].scope = Some(olem_proto::MatchScope {
            name: "alpha".into(),
            start_line: 1,
            end_line: 4,
        });
        let mut method_def = sm("src/mcp.rs", 2113, "    async fn dispatch_apply(&self) {");
        method_def.scope = Some(olem_proto::MatchScope {
            name: "OlemMcpServer::dispatch_apply".into(),
            start_line: 2113,
            end_line: 2133,
        });
        scoped.push(method_def);
        let files = vec![
            "src/a.rs".to_string(),
            "fixtures/f1.rs".to_string(),
            "fixtures/f2.rs".to_string(),
            "fixtures/f3.rs".to_string(),
        ];

        let item_matches = ExploreResultItem::Matches {
            query_index: 2,
            pattern: "alpha".into(),
            total_matches: 12,
            count_truncated: true,
            matches: scoped.clone(),
            files: Vec::new(),
            not_shown: Vec::new(),
        };
        let all_idx: Vec<usize> = (0..scoped.len()).collect();
        assert_eq!(
            matches_by_indices_text_len(2, "alpha", 12, true, &scoped, &all_idx),
            item_len(&item_matches)
        );

        let item_files = ExploreResultItem::Matches {
            query_index: 3,
            pattern: "f".into(),
            total_matches: 4,
            count_truncated: false,
            matches: Vec::new(),
            files: files.clone(),
            not_shown: Vec::new(),
        };
        assert_eq!(
            matches_files_text_len(3, "f", 4, false, &files),
            item_len(&item_files)
        );

        let outline = FileOutline {
            path: "src/lib.rs".into(),
            grammar: GrammarId::Rust,
            total_lines: 250,
            symbols: vec![
                SymbolEntry {
                    name: "alpha".into(),
                    kind: "fn".into(),
                    start_line: 1,
                    end_line: 10,
                    signature: "pub fn alpha() {".into(),
                },
                SymbolEntry {
                    name: "tests".into(),
                    kind: "mod".into(),
                    start_line: 20,
                    end_line: 40,
                    signature: "mod tests /* 3 nested symbols folded */".into(),
                },
            ],
        };
        assert_eq!(
            outline_prefix_text_len(
                &outline.path,
                outline.grammar,
                outline.total_lines,
                &outline.symbols,
                1,
                |s| s.signature.contains(" nested symbols folded */"),
            ),
            outline_len(&outline)
        );
        assert_eq!(
            outline_prefix_mask_text_len(
                &outline.path,
                outline.grammar,
                outline.total_lines,
                &outline.symbols,
                1,
                &[false, true],
            ),
            outline_len(&outline)
        );

        let resp = ExploreResponse {
            results: vec![
                item_matches,
                ExploreResultItem::Outlines { outlines: vec![] },
                ExploreResultItem::Outlines {
                    outlines: vec![outline],
                },
                ExploreResultItem::Note {
                    text: "[note]".into(),
                },
            ],
            spill_id: Some("sp-1".into()),
            summary: Some("sum".into()),
            redacted_paths: vec![".env".into(), "secrets.pem".into()],
        };
        assert_eq!(
            explore_response_text_len(&resp, None),
            crate::mcp::render_explore_mcp_text(&resp).len()
        );

        let empty = ExploreResponse {
            results: vec![ExploreResultItem::Slices { slices: vec![] }],
            spill_id: None,
            summary: None,
            redacted_paths: vec![],
        };
        assert_eq!(
            explore_response_text_len(&empty, None),
            crate::mcp::render_explore_mcp_text(&empty).len()
        );
    }

    #[test]
    fn degrade_outline_preserves_impl_methods_by_clearing_signatures_first() {
        let mut symbols = Vec::new();
        for i in 0..120 {
            let name = if i == 95 {
                "OlemMcpServer::dispatch_apply".to_string()
            } else {
                format!("OlemMcpServer::handler_method_{i:03}")
            };
            symbols.push(SymbolEntry {
                name: name.clone(),
                kind: "fn".into(),
                start_line: i * 20 + 1,
                end_line: i * 20 + 18,
                signature: format!(
                    "pub(crate) async fn {}(&self, root: PathBuf, req: VeryLongRequestType) -> Result<VeryLongResponseType> {{",
                    name.rsplit("::").next().unwrap()
                ),
            });
        }
        let outline = FileOutline {
            path: "crates/olem-host/src/mcp.rs".into(),
            grammar: GrammarId::Rust,
            total_lines: 3400,
            symbols,
        };
        let (degraded, _trim) = degrade_outline(&outline, 6_000, &OutlinePinHints::default());
        assert!(
            outline_len(&degraded) <= 6_000,
            "outline must fit budget: {}",
            outline_len(&degraded)
        );
        assert!(
            degraded
                .symbols
                .iter()
                .any(|s| s.name == "OlemMcpServer::dispatch_apply"),
            "impl method OlemMcpServer::dispatch_apply must be preserved after clearing signatures"
        );
    }

    #[test]
    fn degrade_outline_pins_query_matched_tail_symbol_under_tight_budget() {
        let mut symbols = Vec::new();
        for i in 0..180 {
            let name = if i == 175 {
                "OlemMcpServer::dispatch_apply".to_string()
            } else {
                format!("OlemMcpServer::other_method_{i:03}")
            };
            symbols.push(SymbolEntry {
                name: name.clone(),
                kind: "fn".into(),
                start_line: i * 15 + 1,
                end_line: i * 15 + 12,
                signature: format!(
                    "async fn {}(&self, effective_root: PathBuf, req: ApplyRequest) -> Result<ApplyResponse> {{",
                    name.rsplit("::").next().unwrap()
                ),
            });
        }
        let outline = FileOutline {
            path: "crates/olem-host/src/mcp.rs".into(),
            grammar: GrammarId::Rust,
            total_lines: 3400,
            symbols,
        };
        let hints = OutlinePinHints::from_results(&[ExploreResultItem::Matches {
            query_index: 0,
            pattern: "dispatch_apply".into(),
            total_matches: 1,
            count_truncated: false,
            matches: vec![sm("crates/olem-host/src/mcp.rs", 175 * 15 + 2, "async fn dispatch_apply")],
            files: Vec::new(),
            not_shown: Vec::new(),
        }]);
        let (degraded, trim) = degrade_outline(&outline, 1_400, &hints);
        assert!(
            outline_len(&degraded) <= 1_400,
            "degraded outline must respect tight 1400 B budget: {}",
            outline_len(&degraded)
        );
        assert!(
            degraded
                .symbols
                .iter()
                .any(|s| s.name == "OlemMcpServer::dispatch_apply"),
            "query-matched tail symbol must be pinned under tight outline budget"
        );
        assert!(trim.hidden > 0);
        let note = outlines_trim_note(&[(outline.path.clone(), trim)]).unwrap();
        let ExploreResultItem::Note { text } = note else {
            panic!("expected Note");
        };
        assert!(text.contains("outlines trimmed (budget)"), "{text}");
        assert!(!text.contains("query regex \"fn \""), "{text}");
    }
}
