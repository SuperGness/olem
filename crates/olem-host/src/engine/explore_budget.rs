use super::*;
use crate::mcp::{
    format_not_shown_list, render_explore_item_text, render_explore_mcp_text, render_slice_section,
};
use olem_graph::rank::select_ranked_matches;
use olem_proto::SymbolEntry;

const JOIN_BYTES: usize = 2;
pub(super) const MIN_TOTAL_BUDGET_BYTES: usize = 2048;
const OUTLINE_CONVERSION_BUDGET_BYTES: usize = 2_500;
const OUTLINE_CONVERSION_MIN_REMAINING_BYTES: usize = 300;
const PARTIAL_TRIM_MIN_REMAINING_BYTES: usize = 1_200;
const DEFERRED_NOTE_RESERVE_BYTES: usize = 200;

pub(super) struct BudgetReport {
    pub raw_bytes: u64,
    pub folded_bytes: u64,
}

fn item_len(item: &ExploreResultItem) -> usize {
    render_explore_item_text(item).map_or(0, |t| t.len())
}

fn outline_len(o: &FileOutline) -> usize {
    item_len(&ExploreResultItem::Outlines {
        outlines: vec![o.clone()],
    })
}

fn is_real_slice(s: &FileSliceResult) -> bool {
    !s.cache_hit
        && !s.content.is_empty()
        && !s.content.starts_with("[Error]")
        && !s.content.starts_with("[Redirect]")
}

fn slice_len(s: &FileSliceResult) -> usize {
    render_slice_section(s).len() + JOIN_BYTES
}

fn section_total(item: &ExploreResultItem) -> usize {
    match item {
        ExploreResultItem::Slices { slices } => slices.iter().map(slice_len).sum(),
        other => render_explore_item_text(other).map_or(0, |t| t.len() + JOIN_BYTES),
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
    let only_redacted = ExploreResponse {
        results: Vec::new(),
        spill_id: None,
        summary: None,
        redacted_paths: resp.redacted_paths.clone(),
    };
    render_explore_mcp_text(&only_redacted).len() + JOIN_BYTES
}

fn largest_fitting(lo: usize, hi: usize, fits: impl Fn(usize) -> bool) -> Option<usize> {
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
        ..
    } = item
    else {
        return (item.clone(), None);
    };
    let qi = *query_index;
    let with = |matches: Vec<SearchMatch>, files: Vec<String>| {
        let mut it = item.clone();
        if let ExploreResultItem::Matches {
            matches: m,
            files: f,
            not_shown: ns,
            ..
        } = &mut it
        {
            *m = matches;
            *f = files;
            ns.clear();
        }
        it
    };

    if !files.is_empty() {
        let k = largest_fitting(1, files.len(), |k| {
            item_len(&with(Vec::new(), files[..k].to_vec())) <= target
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
    let kept_for = |n: usize| select_ranked_matches(matches.clone(), n).0;
    let fits = |n: usize| item_len(&with(kept_for(n), Vec::new())) <= target;
    let mut n = largest_fitting(1, matches.len(), fits).unwrap_or(1);
    while n > 1 && !fits(n) {
        n -= 1;
    }
    let kept = kept_for(n);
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

fn degrade_outline(o: &FileOutline, target: usize) -> (FileOutline, OutlineTrim) {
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
    out.symbols
        .retain(|s| !s.name.contains("::") || s.signature.contains(" nested symbols folded */"));
    let pinned = |s: &SymbolEntry| s.signature.contains(" nested symbols folded */");
    if outline_len(&out) > target {
        let grammar = out.grammar;
        out.symbols.retain(|s| {
            pinned(s)
                || !(matches!(
                    s.kind.as_str(),
                    "const" | "static" | "mod" | "imports" | "import"
                ) || (s.kind == "type" && grammar != GrammarId::Go))
        });
    }
    if outline_len(&out) > target {
        for s in out.symbols.iter_mut().filter(|s| !pinned(s)) {
            s.signature.clear();
        }
    }
    if outline_len(&out) > target {
        let all = std::mem::take(&mut out.symbols);
        let keep_first = |k: usize| -> Vec<SymbolEntry> {
            all.iter()
                .enumerate()
                .filter(|(i, s)| *i < k || pinned(s))
                .map(|(_, s)| s.clone())
                .collect()
        };
        let k = largest_fitting(0, all.len(), |k| {
            let mut probe = out.clone();
            probe.symbols = keep_first(k);
            outline_len(&probe) <= target
        })
        .unwrap_or(0);
        out.symbols = keep_first(k);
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
            "[outlines trimmed (budget): {} — read \"path#Symbol\" or query regex \"fn \" with path]",
            parts.join("; ")
        ),
    })
}

/// Degrades Matches / Git / Outline units to a fair share of `n` bytes, inserting explanatory Notes.
fn degrade_discovery(items: &[ExploreResultItem], n: usize) -> Vec<ExploreResultItem> {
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
                    let (degraded, trim) = degrade_outline(o, allot.saturating_sub(JOIN_BYTES));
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
    orig_end: usize,
    real: bool,
    fate: Fate,
}

impl SliceState {
    fn spec(&self) -> String {
        format!(
            "{}:{}-{}",
            self.slice.path, self.slice.start_line, self.orig_end
        )
    }
}

fn is_whole_file(s: &FileSliceResult, orig_end: usize) -> bool {
    s.total_lines > 0 && s.start_line == 1 && orig_end == s.total_lines
}

fn trim_slice_head(s: &FileSliceResult, avail_total: usize) -> Option<(String, usize)> {
    let orig_end = s.end_line;
    let lines: Vec<&str> = s.content.lines().collect();
    let hdr = render_slice_section(&FileSliceResult {
        content: String::new(),
        ..s.clone()
    })
    .len();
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
    if kept == 0 || kept >= lines.len() {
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

fn deferred_note(states: &[SliceState]) -> Option<ExploreResultItem> {
    let mut specs: Vec<String> = Vec::new();
    for st in states.iter().filter(|s| s.fate == Fate::Deferred) {
        let spec = st.spec();
        if !specs.contains(&spec) {
            specs.push(spec);
        }
    }
    if specs.is_empty() {
        return None;
    }
    let quoted: Vec<String> = specs.iter().map(|s| format!("\"{s}\"")).collect();
    Some(ExploreResultItem::Note {
        text: format!(
            "[deferred (budget): call olem_explore again with read_files=[{}]]",
            quoted.join(",")
        ),
    })
}

struct SlicePlan {
    base: Vec<ExploreResultItem>,
    slices_pos: usize,
    states: Vec<SliceState>,
    new_outlines: Vec<FileOutline>,
    conversion_notes: Vec<ExploreResultItem>,
}

impl SlicePlan {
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
        let shown: Vec<FileSliceResult> = self
            .states
            .iter()
            .filter(|s| matches!(s.fate, Fate::Keep | Fate::Trimmed))
            .map(|s| s.slice.clone())
            .collect();
        if !shown.is_empty() {
            out.push(ExploreResultItem::Slices { slices: shown });
        }
        out.extend(self.conversion_notes.iter().cloned());
        out.extend(deferred_note(&self.states));
        out.extend(self.base[self.slices_pos + 1..].iter().cloned());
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
    ) -> Result<Option<BudgetReport>> {
        let t = total_cap.max(MIN_TOTAL_BUDGET_BYTES);
        let t_eff = t.saturating_sub(redacted_overhead(resp));
        let budget = t_eff + JOIN_BYTES;

        let (mut fixed, mut d_n, mut d_s) = (0usize, 0usize, 0usize);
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
                    for s in slices {
                        if is_real_slice(s) {
                            d_s += slice_len(s);
                        } else {
                            fixed += slice_len(s);
                        }
                    }
                }
                other => fixed += section_total(other),
            }
        }
        if fixed + d_n + d_s <= budget && d_n <= FIREWALL_SPILL_THRESHOLD_BYTES {
            return Ok(None);
        }

        let raw_bytes = render_explore_mcp_text(resp).len();

        let n_cap = if d_s > 0 {
            (t_eff / 2).max(budget.saturating_sub(fixed + d_s))
        } else {
            budget.saturating_sub(fixed)
        };
        let n = d_n.min(FIREWALL_SPILL_THRESHOLD_BYTES).min(n_cap);
        if d_n > n {
            let original = std::mem::take(&mut resp.results);
            let mut allot = n;
            let mut degraded = degrade_discovery(&original, allot);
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
                degraded = degrade_discovery(&original, allot);
            }
            resp.results = degraded;
        }

        self.fit_slices(root, resp, pending, budget).await?;

        let folded_bytes = render_explore_mcp_text(resp).len();
        Ok(Some(BudgetReport {
            raw_bytes: raw_bytes as u64,
            folded_bytes: folded_bytes as u64,
        }))
    }

    async fn fit_slices(
        &self,
        root: &Path,
        resp: &mut ExploreResponse,
        pending: &mut Option<PendingSliceCommit>,
        budget: usize,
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
        let states: Vec<SliceState> = std::mem::take(slices)
            .into_iter()
            .map(|s| SliceState {
                orig_end: s.end_line,
                real: is_real_slice(&s),
                fate: Fate::Keep,
                slice: s,
            })
            .collect();

        let non_real: usize = base
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != slices_pos)
            .map(|(_, item)| section_total(item))
            .sum::<usize>()
            + states
                .iter()
                .filter(|s| !s.real)
                .map(|s| slice_len(&s.slice))
                .sum::<usize>();
        let slice_budget = budget
            .saturating_sub(non_real)
            .min(DEFAULT_SLICE_INLINE_CAP_BYTES);
        let real_total: usize = states
            .iter()
            .filter(|s| s.real)
            .map(|s| slice_len(&s.slice))
            .sum();

        let mut plan = SlicePlan {
            base,
            slices_pos,
            states,
            new_outlines: Vec::new(),
            conversion_notes: Vec::new(),
        };

        if real_total > slice_budget {
            self.plan_slice_fates(root, &mut plan, slice_budget).await?;
            Self::settle_intra_batch_hits(&mut plan);
            while results_total(&plan.assemble()) > budget {
                let Some(st) = plan
                    .states
                    .iter_mut()
                    .rev()
                    .find(|s| s.real && matches!(s.fate, Fate::Keep | Fate::Trimmed))
                else {
                    break;
                };
                st.fate = Fate::Deferred;
                Self::settle_intra_batch_hits(&mut plan);
            }
            Self::sync_pending_spans(root, pending, &plan.states);
        }
        resp.results = plan.assemble();
        Ok(())
    }

    async fn plan_slice_fates(
        &self,
        root: &Path,
        plan: &mut SlicePlan,
        slice_budget: usize,
    ) -> Result<()> {
        let mut remaining = slice_budget.saturating_sub(DEFERRED_NOTE_RESERVE_BYTES);

        let mut admitted = vec![false; plan.states.len()];
        let mut by_size: Vec<usize> = (0..plan.states.len())
            .filter(|&i| plan.states[i].real)
            .collect();
        by_size.sort_by_key(|&i| slice_len(&plan.states[i].slice));
        let mut left = by_size.len();
        for &i in &by_size {
            let size = slice_len(&plan.states[i].slice);
            if size > remaining / left {
                break;
            }
            admitted[i] = true;
            remaining -= size;
            left -= 1;
        }

        let mut partial_done = false;
        for i in 0..plan.states.len() {
            if !plan.states[i].real || admitted[i] {
                continue;
            }
            let size = slice_len(&plan.states[i].slice);
            if size <= remaining {
                remaining -= size;
                continue;
            }
            let (path, whole) = {
                let st = &plan.states[i];
                (st.slice.path.clone(), is_whole_file(&st.slice, st.orig_end))
            };
            if whole && remaining >= OUTLINE_CONVERSION_MIN_REMAINING_BYTES {
                let (outlines, _) = self
                    .resolve_cached_outlines(root, std::slice::from_ref(&path))
                    .await?;
                if let Some(outline) = outlines
                    .into_iter()
                    .next()
                    .filter(|o| !o.symbols.is_empty())
                {
                    let st = &plan.states[i];
                    let note = ExploreResultItem::Note {
                        text: format!(
                            "[{path}: full file is {}L ({} B) > inline budget — outline shown instead; read spans with \"{path}:s-e\" or \"{path}#Symbol\"]",
                            st.slice.total_lines,
                            st.slice.content.len()
                        ),
                    };
                    let note_cost = item_len(&note) + JOIN_BYTES;
                    let outline_budget = remaining
                        .min(OUTLINE_CONVERSION_BUDGET_BYTES)
                        .saturating_sub(note_cost + JOIN_BYTES);
                    let (trimmed, trim) = degrade_outline(&outline, outline_budget);
                    let mut spent = outline_len(&trimmed) + JOIN_BYTES + note_cost;
                    plan.conversion_notes.push(note);
                    if let Some(trim_note) = outlines_trim_note(&[(path.clone(), trim)]) {
                        spent += item_len(&trim_note) + JOIN_BYTES;
                        plan.conversion_notes.push(trim_note);
                    }
                    plan.new_outlines.push(trimmed);
                    remaining = remaining.saturating_sub(spent);
                    plan.states[i].fate = Fate::Converted;
                    continue;
                }
            }
            if !partial_done
                && remaining >= PARTIAL_TRIM_MIN_REMAINING_BYTES
                && let Some((content, new_end)) = trim_slice_head(&plan.states[i].slice, remaining)
            {
                let st = &mut plan.states[i];
                st.slice.content = content;
                st.slice.end_line = new_end;
                st.fate = Fate::Trimmed;
                remaining = remaining.saturating_sub(slice_len(&st.slice));
                partial_done = true;
                continue;
            }
            plan.states[i].fate = Fate::Deferred;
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
        root: &Path,
        pending: &mut Option<PendingSliceCommit>,
        states: &[SliceState],
    ) {
        let Some(pend) = pending.as_mut() else {
            return;
        };
        for st in states.iter().filter(|s| s.real) {
            let canon = fs::canonicalize(root.join(&st.slice.path)).ok();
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
