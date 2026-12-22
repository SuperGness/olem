//! Resolve callers for changed sources without opening a full semantic index.
pub(super) mod cached;
mod candidates;
mod progress;

use super::{
    Automatic, CallerCache, HIGH_IMPACT_CALLERS, MAX_SAMPLED_FILES, SelectionPlan, SymbolCallers,
    Trigger, collect_ast_candidates, collect_changed_line_ranges, in_ranges, is_automatic_source,
    names,
};
use crate::{FileHash, FileHashes, ProjectFiles};
use anyhow::Result;
use names::MAX_SOURCE_BYTES;
use olem_graph::{
    CandidateForwarder, candidate_call_family, parse_candidate_tree, resolve_candidate_calls,
};
use olem_proto::GrammarId;
use progress::{Batch, Progress};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::path::Path;
use std::sync::Arc;

// Bound work after the in-memory name lookup, not by position in a directory walk.
const MAX_CALLER_FILES: usize = 64;

pub(super) fn resolve(
    project: ProjectFiles<'_>,
    store: Option<(olem_store::StoreHandle, String)>,
    super::CallerCaches {
        disk: cache,
        outlines,
    }: super::CallerCaches,
    initial: impl Future<Output = Result<Automatic, String>> + Send + 'static,
) -> SelectionPlan {
    let root = project.root.to_owned();
    let hashes = Arc::clone(project.hashes);
    let io = olem_proto::current_disk_io_bucket();
    SelectionPlan::Detect(tokio::spawn(async move {
        let mut work = initial.await?;
        if !work.unresolved.is_empty()
            && let Some((db, worktree)) = store
        {
            let missing = work
                .unresolved
                .iter()
                .filter(|p| !work.reasons.contains_key(*p))
                .cloned()
                .collect();
            match db.stored_file_callers(worktree, missing).await {
                Ok(mut files) => work.unresolved.retain(|file| {
                    let Some(summary) = files.remove(file) else {
                        return true;
                    };
                    let callers = work.partial.entry(file.clone()).or_default();
                    for (name, paths) in summary.symbols {
                        let found = callers.entry(name).or_default();
                        for path in paths {
                            if found.len() >= HIGH_IMPACT_CALLERS {
                                break;
                            }
                            if super::current_caller(&path, &hashes, summary.updated_at_ms) {
                                found.insert(path);
                            }
                        }
                    }
                    let hot = super::high_impact_symbols(callers);
                    if hot.is_empty() {
                        return true;
                    }
                    work.reasons.insert(file.clone(), Trigger::shared(hot));
                    !super::predates_index(&hashes[file], summary.updated_at_ms)
                }),
                Err(error) => olem_proto::log_daemon_event(
                    "warn",
                    "mutation_caller_summary",
                    &format!("{error:#}"),
                ),
            }
        }
        if work.unresolved.is_empty() {
            return Ok(work.finish());
        }
        tokio::task::spawn_blocking(move || {
            let _guard = olem_proto::attach_disk_io_bucket(io);
            let mut budget = Budget {
                callers: MAX_CALLER_FILES,
                bytes: MAX_SOURCE_BYTES,
            };
            let name_cache = cache.as_ref().map(|c| c.dir.join(".caller-names.json"));
            let mut filters = None;
            if work.unresolved.len() > MAX_SAMPLED_FILES
                || work
                    .unresolved
                    .iter()
                    .map(|p| hashes[p].identity.len)
                    .sum::<u64>()
                    >= MAX_SOURCE_BYTES
            {
                let families = work
                    .unresolved
                    .iter()
                    .map(|p| candidate_call_family(p).as_str())
                    .collect();
                let all = names::for_sources(&root, name_cache.as_deref(), &hashes, &families);
                if work.unresolved.len() > 1 {
                    prioritize_modules(&mut work.unresolved, &hashes, &all);
                }
                filters = Some(all);
            }
            if let Some(pending) = &mut work.runtime {
                pending.targets.clone_from(&work.unresolved);
            }
            work.checked_lines = target_lines(&root, &hashes, &work.unresolved);
            let mut groups = BTreeMap::<_, Vec<_>>::new();
            let mut progress = Progress::new(cache.as_ref(), &work.unresolved);
            let range = progress.target_range(&hashes, filters.as_ref());
            for path in &work.unresolved[range] {
                let lines = work.checked_lines.get(path).and_then(|r| r.as_deref());
                let known = match work.reasons.get(path) {
                    Some(Trigger::HighImpact(impact)) => Some(&impact.exports),
                    _ => None,
                };
                let file = &hashes[path];
                let filter = filters.as_ref().and_then(|all| all.get(&file.hash));
                let before = budget.bytes;
                let mut target =
                    budget
                        .read(&root, path, file, filter, lines)
                        .and_then(|(text, remapped)| {
                            Target::new(
                                path,
                                text,
                                remapped.as_deref().or(lines),
                                known,
                                filter.is_some_and(names::NameFilter::uses_fragments),
                            )
                        });
                if target.is_none()
                    && file.identity.len > MAX_SOURCE_BYTES
                    && let Some(cache) = outlines.as_deref()
                    && let Some(changes) = lines.filter(|ranges| !ranges.is_empty())
                {
                    let allowance = before
                        .min(names::MAX_FRAGMENT_BYTES)
                        .saturating_sub(before - budget.bytes);
                    if let Some((text, mapped)) = cached::excerpts(
                        cache,
                        &root.join(path),
                        &file.hash,
                        changes,
                        allowance as usize,
                    ) {
                        budget.bytes -= text.len() as u64;
                        target = Target::new(path, text, Some(&mapped), known, true);
                    }
                }
                if let Some(target) = target {
                    groups
                        .entry(candidate_call_family(path).as_str())
                        .or_default()
                        .push(target);
                }
            }
            if groups.is_empty() {
                if let Some(pending) = &mut work.runtime {
                    pending.bytes = pending.bytes.min(budget.bytes);
                }
                progress.finish(&mut work.reasons, &hashes);
                return work.finish();
            }
            let filters = filters.unwrap_or_else(|| {
                names::for_sources(
                    &root,
                    name_cache.as_deref(),
                    &hashes,
                    &groups.keys().copied().collect(),
                )
            });
            let mut search = Search {
                root: &root,
                hashes: &hashes,
                filters: &filters,
                partial: &work.partial,
                runtime: work.runtime.is_some(),
                budget,
            };
            // Account for all languages together. Otherwise an earlier group
            // could consume the same bytes every time and starve a later one.
            let plans: Vec<_> = groups
                .into_iter()
                .filter_map(|(family, targets)| {
                    let candidates = search.candidates(family, &targets)?;
                    Some((family, targets, candidates))
                })
                .collect();
            let mut remaining = search.budget.bytes;
            for (i, source) in plans
                .iter()
                .flat_map(|(_, _, c)| c.forwarders.iter().chain(&c.callers))
                .enumerate()
            {
                if i == MAX_CALLER_FILES || source.len > remaining {
                    progress.resume();
                    break;
                }
                remaining -= source.len;
            }
            for (family, targets, candidates) in plans {
                let mut local = Batch::default();
                let batch = progress.batch(&targets).unwrap_or(&mut local);
                if let Err(error) = search.inspect(&targets, candidates, batch) {
                    // A missing hint must not discard an independently confirmed core directory.
                    olem_proto::log_daemon_event(
                        "warn",
                        "mutation_candidate_calls",
                        &format!("{family}: {error:#}"),
                    );
                }
                if let Some(pending) = &mut work.runtime {
                    batch.copy_partial(&mut pending.partial);
                    pending.targets.retain(|file| {
                        !targets
                            .iter()
                            .any(|t| t.path == file && batch.covers(std::slice::from_ref(t), None))
                    });
                }
                local.apply(&mut work.reasons, &hashes);
            }
            if let Some(pending) = &mut work.runtime {
                pending.bytes = pending.bytes.min(search.budget.bytes);
            }
            progress.finish(&mut work.reasons, &hashes);
            work.finish()
        })
        .await
        .map_err(|e| format!("mutation caller analysis failed: {e}"))
    }))
}

struct Budget {
    callers: usize,
    bytes: u64,
}

impl Budget {
    // Test commands may be writing to the snapshot in parallel. Only use source
    // bytes from the workspace that match the verified snapshot's content hash.
    fn read(
        &mut self,
        root: &Path,
        path: &str,
        file: &FileHash,
        filter: Option<&names::NameFilter>,
        lines: Option<&[(usize, usize)]>,
    ) -> Option<names::Source> {
        let len = file.identity.len;
        if len > MAX_SOURCE_BYTES {
            return match filter?.read_large(&root.join(path), &mut self.bytes, lines) {
                Ok(result) => result,
                Err(error) => {
                    olem_proto::log_daemon_event(
                        "warn",
                        "mutation_candidate_read",
                        &format!("{path:?}: {error}"),
                    );
                    None
                }
            };
        }
        if len > self.bytes {
            return None;
        }
        self.bytes -= len;
        let mut data = Vec::with_capacity(len as usize);
        let read = olem_proto::encoding::open_regular_file(&root.join(path))
            .and_then(|(f, _)| f.take(len + 1).read_to_end(&mut data));
        olem_proto::record_disk_read(data.len() as u64);
        if let Err(error) = read {
            olem_proto::log_daemon_event(
                "warn",
                "mutation_candidate_read",
                &format!("{path:?}: {error}"),
            );
            return None;
        }
        if blake3::hash(&data).to_hex().as_str() != file.hash {
            return None;
        }
        String::from_utf8(data).ok().map(|text| (text, None))
    }
}

fn module_key(path: &str) -> Option<u32> {
    let path = Path::new(path);
    let stem = path.file_stem()?.to_str()?;
    let module = match stem {
        "mod" | "index" | "__init__" => path
            .parent()?
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(stem),
        _ => stem,
    };
    module
        .split(|c: char| !c.is_alphanumeric() && !matches!(c, '_' | '$'))
        .max_by_key(|s| s.len())
        .map(names::key)
}

// Rank before sampling. In a large change the shared module may sort after
// dozens of its consumers. Module mentions set priority, never the trigger.
fn prioritize_modules(paths: &mut Vec<String>, hashes: &FileHashes, filters: &names::Filters) {
    let mut sources = HashMap::<_, Vec<_>>::new();
    for (path, file) in hashes {
        if let Some(filter) = filters.get(&file.hash)
            && is_automatic_source(path)
        {
            sources
                .entry(candidate_call_family(path))
                .or_default()
                .push((path, filter));
        }
    }
    // Bound the ranking pass even when nearly the entire project has changed.
    let max_per_path = (1_000_000 / paths.len()).max(HIGH_IMPACT_CALLERS);
    paths.sort_by_cached_key(|path| {
        let mut mentions = 0;
        if let Some(module) = module_key(path)
            && let Some(files) = sources.get(&candidate_call_family(path))
        {
            let step = files.len().div_ceil(max_per_path);
            mentions = files
                .iter()
                .step_by(step)
                .filter(|(other, names)| *other != path && names.may_contain(module))
                .take(HIGH_IMPACT_CALLERS)
                .count();
        }
        std::cmp::Reverse(mentions)
    });
    paths.truncate(MAX_SAMPLED_FILES);
}

// For larger changes, asking Git once per repository costs less than resolving
// callers of every function in the file. Tiny edits usually need no diff at all.
fn target_lines(root: &Path, hashes: &FileHashes, paths: &[String]) -> super::CheckedLines {
    if paths.iter().map(|p| hashes[p].identity.len).sum::<u64>() < 2048 {
        return HashMap::new();
    }
    let mut groups = BTreeMap::<_, Vec<_>>::new();
    for path in paths {
        let file = Path::new(path);
        let scope = crate::git_scope(root, file.parent().unwrap());
        let rel = olem_proto::git::slash_path(file.strip_prefix(scope).unwrap());
        groups.entry(scope).or_default().push(rel);
    }
    let mut ranges: super::CheckedLines = paths.iter().map(|p| (p.clone(), None)).collect();
    for (scope, files) in groups {
        for (path, lines) in collect_changed_line_ranges(&root.join(scope), &files) {
            ranges.insert(olem_proto::git::slash_path(&scope.join(path)), Some(lines));
        }
    }
    ranges
}

struct Target<'a> {
    path: &'a str,
    text: String,
    symbols: HashSet<String>,
    aliases: HashMap<String, String>,
    fragments: bool,
}

impl<'a> Target<'a> {
    fn new(
        path: &'a str,
        text: String,
        lines: Option<&[(usize, usize)]>,
        known: Option<&HashSet<String>>,
        fragments: bool,
    ) -> Option<Self> {
        let grammar = GrammarId::from_path(Path::new(path));
        if let Some(ranges) = lines {
            let comment = match grammar {
                GrammarId::Python | GrammarId::Gdscript => "#",
                _ => "//",
            };
            if !text.lines().enumerate().any(|(i, line)| {
                in_ranges(i + 1, ranges)
                    && !line.trim().is_empty()
                    && !line.trim_start().starts_with(comment)
            }) {
                return None;
            }
        }
        let tree = parse_candidate_tree(grammar, &text)?;
        if fragments && tree.root_node().has_error() {
            return None;
        }
        let mut edits = Vec::new();
        collect_ast_candidates(tree.root_node(), path, grammar, &text, lines, &mut edits);
        if let Some(ranges) = lines {
            edits.retain(|e| in_ranges(e.line, ranges));
        }
        if edits.is_empty() {
            return None;
        }
        edits.sort_unstable_by_key(|e| e.start_byte);
        let symbols: HashSet<_> = olem_graph::outline::symbol_spans_at_offsets(
            grammar,
            &text,
            &tree,
            edits.iter().map(|e| e.start_byte),
        )
        .into_iter()
        .filter(|s| {
            matches!(
                s.kind.as_str(),
                "fn" | "func" | "def" | "function" | "method"
            )
        })
        .filter(|s| {
            !known.is_some_and(|names| names.contains(&s.name) || names.contains(&s.qualified_name))
        })
        .map(|s| s.name)
        .collect();
        if symbols.is_empty() {
            return None;
        }
        let aliases = if candidate_call_family(path) == GrammarId::TypeScript {
            olem_graph::semantic_ts::local_export_aliases(tree.root_node(), &text)
        } else {
            HashMap::new()
        };
        Some(Self {
            path,
            text,
            symbols,
            aliases,
            fragments,
        })
    }
}

struct Search<'a> {
    root: &'a Path,
    hashes: &'a FileHashes,
    filters: &'a names::Filters,
    partial: &'a HashMap<String, SymbolCallers>,
    runtime: bool,
    budget: Budget,
}

impl Search<'_> {
    fn read_caller(&mut self, source: &candidates::Source<'_>) -> Option<String> {
        self.budget.callers -= 1;
        self.budget
            .read(
                self.root,
                source.path,
                &self.hashes[source.path],
                Some(source.filter),
                None,
            )
            .map(|(text, _)| text)
    }

    fn inspect(
        &mut self,
        targets: &[Target<'_>],
        candidates::Candidates {
            forwarders,
            mut callers,
            direct,
        }: candidates::Candidates<'_>,
        batch: &mut Batch,
    ) -> Result<()> {
        for target in targets {
            if let Some(known) = self.partial.get(target.path) {
                for (symbol, paths) in known {
                    for path in paths {
                        batch.record(target, symbol, path);
                    }
                }
            }
        }
        if batch.covers(targets, None)
            || batch
                .next
                .is_some_and(|i| i >= callers.len() + batch.recheck.len())
        {
            return Ok(());
        }
        // Save proven routes only when the search spans verifications. Mixed
        // modules still participate as real sources for their own calls.
        let mut texts = Vec::new();
        let first_group = self.budget.callers == MAX_CALLER_FILES;
        let initial_bytes = self.budget.bytes;
        let mut deferred_module = None;
        let remembered: HashSet<_> = batch
            .forwarders
            .iter()
            .map(CandidateForwarder::path)
            .collect();
        // Leave room for likely direct calls on the first pass. A wide set
        // of unrelated re-exports must not delay an already provable match.
        let reserve = if batch.persistent()
            && batch.next.is_none()
            && batch.next_module == 0
            && remembered.is_empty()
        {
            direct.min(self.budget.callers)
        } else {
            0
        };
        let reserved_bytes = callers[..reserve].iter().map(|s| s.len).sum::<u64>();
        let mut captured = Vec::new();
        for (i, source) in forwarders.iter().enumerate().skip(batch.next_module) {
            if remembered.contains(source.path) {
                continue;
            }
            if self.budget.callers == reserve || source.len + reserved_bytes > self.budget.bytes {
                if !first_group || source.len <= initial_bytes {
                    deferred_module.get_or_insert(i);
                }
            } else if let Some(text) = self.read_caller(source) {
                if batch.persistent()
                    && let Some((summary, needs_source)) =
                        CandidateForwarder::analyze(source.path, &text)
                {
                    captured.push(summary);
                    if !needs_source {
                        continue;
                    }
                }
                texts.push((source.path, text));
            }
        }
        let advanced = !captured.is_empty();
        batch.dirty |= advanced;
        batch.forwarders.extend(captured);
        // A forwarding module can also call through a route that arrived
        // later. Once all routes are available, revisit only actual callers
        // from earlier batches, in stable order under the same budget.
        if deferred_module.is_none() && !batch.recheck.is_empty() {
            callers.extend(
                forwarders
                    .iter()
                    .copied()
                    .filter(|s| batch.recheck.contains(s.path)),
            );
        }
        let start = batch.next.unwrap_or_default();
        let mut next = callers.len();
        for (i, source) in callers.iter().enumerate().skip(start) {
            if self.budget.callers == 0 {
                next = next.min(i);
                break;
            }
            if batch.covers(targets, Some(source.path)) {
                continue;
            }
            if source.len > self.budget.bytes {
                // A file too large even for an otherwise empty batch must not
                // prevent progress past later, smaller callers.
                if !first_group || source.len <= initial_bytes {
                    next = next.min(i);
                }
            } else if let Some(text) = self.read_caller(source) {
                texts.push((source.path, text));
            }
        }
        if !texts.is_empty() || targets.len() > 1 {
            let inputs: Vec<_> = targets
                .iter()
                .map(|t| (t.path, t.text.as_str()))
                .chain(texts.iter().map(|(p, s)| (*p, s.as_str())))
                .collect();
            let resolved = resolve_candidate_calls(self.root, &inputs, &batch.forwarders)?;
            for edge in resolved.edges {
                // A reconstructed declaration cannot establish outgoing calls.
                if targets
                    .iter()
                    .any(|t| t.fragments && t.path == edge.from_file)
                {
                    continue;
                }
                if let Some(target) = targets.iter().find(|t| t.path == edge.to_file) {
                    batch.record(target, &edge.to_symbol, &edge.from_file);
                }
            }
            if deferred_module.is_some() {
                for path in resolved.mixed_callers {
                    if !batch.covers(targets, Some(path)) {
                        batch.dirty |= batch.recheck.insert(path.to_owned());
                    }
                }
            }
        }
        // Revisit clients while new summaries can complete a route. Once an
        // entire budget is spent on executable modules, replaying the same
        // prefix cannot help. Visit the remaining modules for their own calls.
        if let Some(i) = deferred_module {
            if first_group && !advanced {
                if reserve > 0 {
                    batch.next = Some(0);
                } else {
                    batch.next_module = i;
                }
                batch.dirty = true;
            }
        } else {
            if first_group && !advanced && next == start && start < callers.len() {
                batch.next_module = forwarders.len();
                batch.dirty = true;
            }
            batch.dirty |= batch.next != Some(next);
            batch.next = Some(next);
        }
        if batch.covers(targets, None)
            || deferred_module.is_none() && batch.next == Some(callers.len())
        {
            batch.forwarders.clear();
            batch.recheck.clear();
        }
        Ok(())
    }
}
