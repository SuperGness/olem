use super::*;

fn is_base64_key_body_text(text: &str) -> bool {
    let t = text.trim();
    t.len() >= 40
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}

const MIN_PARTIAL_HIT_LINES: usize = 8;

enum DedupSegment {
    Raw {
        start: usize,
        end: usize,
    },
    Hit {
        start: usize,
        end: usize,
        loaded_at_call: u64,
    },
}

/// Splits `[start, end]` into raw and cache-hit segments using the union of earlier session spans.
/// Returns `None` when the whole request must be served raw.
fn plan_overlap_dedup(
    spans: &mut [ReadSpanRecord],
    start: usize,
    end: usize,
    cur_call: u64,
    peek: bool,
) -> Option<Vec<DedupSegment>> {
    let overlapping: Vec<usize> = (0..spans.len())
        .filter(|&i| spans[i].start_line <= end && spans[i].end_line >= start)
        .collect();
    if overlapping.is_empty() {
        return None;
    }
    let snapshot: Vec<(usize, usize, u64)> = overlapping
        .iter()
        .map(|&i| {
            (
                spans[i].start_line,
                spans[i].end_line,
                spans[i].loaded_at_call,
            )
        })
        .collect();

    let mut denied: Vec<(usize, usize)> = Vec::new();
    for &i in overlapping.iter().filter(|_| !peek) {
        if let Some((call, hs, he)) = spans[i].last_hit
            && cur_call <= call + 1
        {
            let (lo, hi) = (hs.max(start), he.min(end));
            if lo <= hi {
                denied.push((lo, hi));
                spans[i].last_hit = None;
                spans[i].loaded_at_call = cur_call;
            }
        }
    }

    let merge = |mut v: Vec<(usize, usize)>| -> Vec<(usize, usize)> {
        v.sort_unstable();
        let mut merged: Vec<(usize, usize)> = Vec::new();
        for (s, e) in v {
            match merged.last_mut() {
                Some(last) if s <= last.1 + 1 => last.1 = last.1.max(e),
                _ => merged.push((s, e)),
            }
        }
        merged
    };
    let covered = merge(
        snapshot
            .iter()
            .map(|&(s, e, _)| (s.max(start), e.min(end)))
            .collect(),
    );
    let denied = merge(denied);
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (mut s, e) in covered {
        for &(ds, de) in &denied {
            if de < s || ds > e {
                continue;
            }
            if ds > s {
                merged.push((s, ds - 1));
            }
            s = de + 1;
            if s > e {
                break;
            }
        }
        if s <= e {
            merged.push((s, e));
        }
    }
    let whole = merged.len() == 1 && merged[0] == (start, end);
    if !whole {
        merged.retain(|&(s, e)| e - s + 1 >= MIN_PARTIAL_HIT_LINES);
    }
    if merged.is_empty() {
        return None;
    }

    let mut segments = Vec::new();
    let mut cursor = start;
    for &(s, e) in &merged {
        if s > cursor {
            segments.push(DedupSegment::Raw {
                start: cursor,
                end: s - 1,
            });
        }
        let loaded_at_call = snapshot
            .iter()
            .filter(|&&(rs, re, _)| rs <= e && re >= s)
            .map(|&(_, _, call)| call)
            .max()
            .unwrap_or(0);
        for rec in spans
            .iter_mut()
            .filter(|r| !peek && r.start_line <= e && r.end_line >= s)
        {
            rec.last_hit = Some((cur_call, s, e));
        }
        segments.push(DedupSegment::Hit {
            start: s,
            end: e,
            loaded_at_call,
        });
        cursor = e + 1;
    }
    if cursor <= end {
        segments.push(DedupSegment::Raw { start: cursor, end });
    }
    Some(segments)
}

const OUTLINE_DIR_MAX_FILES: usize = 12;
const OUTLINE_DIR_MAX_DEPTH: usize = 3;
const OUTLINE_DIR_LISTED_NAMES: usize = 8;

/// Replaces directory entries with up to `OUTLINE_DIR_MAX_FILES` of their source files and returns
/// explanatory notes for directories that were truncated or contain no source files.
fn expand_outline_dirs(canon_root: &Path, paths: Vec<String>) -> (Vec<String>, Vec<String>) {
    let mut out: Vec<String> = Vec::with_capacity(paths.len());
    let mut notes = Vec::new();
    for p in paths {
        let cand = if Path::new(&p).is_absolute() {
            PathBuf::from(&p)
        } else {
            canon_root.join(&p)
        };
        let dir = match fs::canonicalize(&cand) {
            Ok(c) if c.is_dir() && c.starts_with(canon_root) => c,
            _ => {
                out.push(p);
                continue;
            }
        };
        let mut builder = ignore::WalkBuilder::new(&dir);
        olem_graph::map::configure_repo_walker(&mut builder, canon_root, &dir);
        builder
            .max_depth(Some(OUTLINE_DIR_MAX_DEPTH))
            .filter_entry(|e| e.file_name() != ".git");
        let mut found: Vec<(usize, String)> = Vec::new();
        for entry in builder.build().flatten() {
            let path = entry.path();
            if !entry.file_type().is_some_and(|t| t.is_file())
                || GrammarId::from_path(path) == GrammarId::PlainText
                || is_sensitive_path(path)
            {
                continue;
            }
            let Ok(rel) = path.strip_prefix(canon_root) else {
                continue;
            };
            let rel = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            found.push((entry.depth(), rel));
        }
        found.sort();
        if found.is_empty() {
            notes.push(format!("[dir {p}: no source files]"));
            continue;
        }
        let total = found.len();
        for (_, rel) in found.iter().take(OUTLINE_DIR_MAX_FILES) {
            if !out.contains(rel) {
                out.push(rel.clone());
            }
        }
        if total > OUTLINE_DIR_MAX_FILES {
            let rest: Vec<&str> = found[OUTLINE_DIR_MAX_FILES..]
                .iter()
                .map(|(_, r)| r.as_str())
                .collect();
            let mut listed = rest
                .iter()
                .take(OUTLINE_DIR_LISTED_NAMES)
                .copied()
                .collect::<Vec<_>>()
                .join(", ");
            if rest.len() > OUTLINE_DIR_LISTED_NAMES {
                listed.push_str(&format!(
                    " (+{} more)",
                    rest.len() - OUTLINE_DIR_LISTED_NAMES
                ));
            }
            notes.push(format!(
                "[dir {p}: outlined {OUTLINE_DIR_MAX_FILES}/{total} source files; not outlined: {listed}]"
            ));
        }
    }
    (out, notes)
}

const REDIRECT_MAX_FILES: usize = 12;
const REDIRECT_MAX_DEFS: usize = 5;

/// Locates definitions of `sym` outside `skip_file`: `(rel_path, start_line, end_line)`.
fn find_definitions_elsewhere(
    canon_root: &Path,
    skip_file: &Path,
    sym: &str,
) -> Vec<(String, usize, usize)> {
    let name = sym.rsplit("::").next().unwrap_or(sym);
    if name.is_empty() {
        return Vec::new();
    }
    let query = ExploreQuery::Lexical {
        pattern: name.to_string(),
        path: None,
        glob: None,
        case_sensitive: Some(true),
        word: Some(true),
        output_mode: Some(olem_proto::SearchOutputMode::FilesWithMatches),
        max_results: Some(24),
    };
    let Ok(resp) = execute_explore_indexed_cancellable(canon_root, &[(0, query)], None) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for item in resp.results {
        let ExploreResultItem::Matches { files, .. } = item else {
            continue;
        };
        for rel in files.iter().take(REDIRECT_MAX_FILES) {
            let Ok(canon) = fs::canonicalize(canon_root.join(rel)) else {
                continue;
            };
            if canon == skip_file || !canon.starts_with(canon_root) || is_sensitive_path(&canon) {
                continue;
            }
            let Ok(bytes) = fs::read(&canon) else {
                continue;
            };
            let text = DecodedFile::from_bytes(&bytes).text;
            let total_lines = text.lines().count();
            if total_lines == 0 {
                continue;
            }
            let spans = find_symbol_spans(GrammarId::from_path(&canon), &text, sym);
            if let Some(span) = spans.first() {
                let (_, adj_start) = leading_attributed_start_byte(&text, span.start_byte);
                let sl = adj_start.clamp(1, total_lines);
                let el = span.end_line.clamp(sl, total_lines);
                found.push((rel.clone(), sl, el));
                if found.len() >= REDIRECT_MAX_DEFS {
                    return found;
                }
            }
        }
    }
    found
}

impl OlemEngine {
    pub async fn explore(&self, req: ExploreRequest) -> Result<ExploreResponse> {
        self.explore_with_session_cancellable(req, None, None).await
    }

    pub async fn explore_with_session(
        &self,
        req: ExploreRequest,
        session_id: Option<&str>,
    ) -> Result<ExploreResponse> {
        self.explore_with_session_cancellable(req, session_id, None)
            .await
    }

    pub async fn explore_with_session_cancellable(
        &self,
        req: ExploreRequest,
        session_id: Option<&str>,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<ExploreResponse> {
        if req.queries.len() > MAX_EXPLORE_QUERIES {
            anyhow::bail!(
                "too many queries ({}): max supported per request is {}",
                req.queries.len(),
                MAX_EXPLORE_QUERIES
            );
        }

        // Merge compact `read_files` shorthand ("path" or "path:start-end") into `all_slices`.
        let mut all_slices = req.read_slices.clone();
        for spec in &req.read_files {
            all_slices.push(parse_read_file_spec(spec));
        }
        if all_slices.len() > MAX_EXPLORE_SLICES {
            anyhow::bail!(
                "too many read_slices/read_files ({}): max supported per request is {}",
                all_slices.len(),
                MAX_EXPLORE_SLICES
            );
        }

        let mut all_outline_paths = req.outline_paths.clone();
        for q in &req.queries {
            if let ExploreQuery::Outline { paths } = q {
                all_outline_paths.extend(paths.iter().cloned());
            }
        }
        if all_outline_paths.len() > MAX_EXPLORE_OUTLINES {
            anyhow::bail!(
                "too many outline paths ({}): max supported per request is {}",
                all_outline_paths.len(),
                MAX_EXPLORE_OUTLINES
            );
        }

        let root = self.resolve_root(req.worktree_root.as_ref())?;

        // 1. Separate Spill queries, Outline queries, and Graph queries while preserving ORIGINAL `idx`!
        let mut indexed_results: Vec<(usize, ExploreResultItem)> = Vec::new();
        let mut indexed_graph_queries: Vec<(usize, ExploreQuery)> = Vec::new();
        for (idx, q) in req.queries.iter().enumerate() {
            match q {
                ExploreQuery::Spill {
                    spill_id,
                    query,
                    offset,
                    limit,
                } => match self
                    .store
                    .spill_query(
                        spill_id,
                        query.clone(),
                        offset.unwrap_or(0),
                        limit.unwrap_or(5),
                    )
                    .await
                {
                    Ok(page) => indexed_results.push((idx, ExploreResultItem::Spill(page))),
                    Err(e) => indexed_results.push((
                        idx,
                        ExploreResultItem::Error {
                            query_index: idx,
                            message: e.to_string(),
                        },
                    )),
                },
                ExploreQuery::Outline { .. } => {}
                other => indexed_graph_queries.push((idx, other.clone())),
            }
        }

        let mut redacted_paths = Vec::new();
        if !indexed_graph_queries.is_empty() {
            let root_for_graph = root.clone();
            let cancel_for_graph = cancel.clone();
            let active_ref = Arc::clone(&self.active_explore_scans);
            let cancelled_ref = Arc::clone(&self.cancelled_explore_scans);
            active_ref.fetch_add(1, Ordering::Relaxed);
            let graph_res = tokio::task::spawn_blocking(move || {
                let res = execute_explore_indexed_cancellable(
                    &root_for_graph,
                    &indexed_graph_queries,
                    cancel_for_graph.as_deref(),
                );
                active_ref.fetch_sub(1, Ordering::Relaxed);
                if res.is_err()
                    && cancel_for_graph
                        .as_deref()
                        .is_some_and(|c| c.load(Ordering::Relaxed))
                {
                    cancelled_ref.fetch_add(1, Ordering::Relaxed);
                }
                res
            })
            .await?;
            let mut graph_resp = graph_res?;
            redacted_paths.append(&mut graph_resp.redacted_paths);
            for item in graph_resp.results {
                let qi = match &item {
                    ExploreResultItem::Matches { query_index, .. } => *query_index,
                    ExploreResultItem::Git { query_index, .. } => *query_index,
                    ExploreResultItem::Error { query_index, .. } => *query_index,
                    _ => usize::MAX,
                };
                indexed_results.push((qi, item));
            }
        }

        indexed_results.sort_by_key(|(qi, _)| *qi);
        let (effective_queries, relax_notes) = self
            .relax_zero_hit_lexical(&root, &req.queries, &mut indexed_results, cancel.clone())
            .await;
        let widen_notes = self
            .widen_zero_hit_queries(&root, &effective_queries, &indexed_results, cancel.clone())
            .await;
        let mut resp = ExploreResponse {
            results: indexed_results.into_iter().map(|(_, item)| item).collect(),
            spill_id: None,
            summary: None,
            redacted_paths,
        };
        for (qi, text) in relax_notes {
            if let Some(pos) = resp.results.iter().position(
                |item| matches!(item, ExploreResultItem::Matches { query_index, .. } if *query_index == qi),
            ) {
                resp.results.insert(pos + 1, ExploreResultItem::Note { text });
            }
        }
        for (qi, text, widened_matches, widened_total) in widen_notes {
            if let Some(pos) = resp.results.iter().position(
                |item| matches!(item, ExploreResultItem::Matches { query_index, .. } if *query_index == qi),
            ) {
                if let ExploreResultItem::Matches {
                    matches,
                    total_matches,
                    ..
                } = &mut resp.results[pos]
                {
                    *matches = widened_matches;
                    *total_matches = widened_total;
                }
                resp.results.insert(pos + 1, ExploreResultItem::Note { text });
            }
        }

        // 2. Serve `outline_paths` backed by dual-key `ast_blobs(blake3_hash, grammar_id)` cache!
        if !all_outline_paths.is_empty() {
            let canon_root_for_dirs = fs::canonicalize(&root).unwrap_or_else(|_| root.clone());
            let (mut expanded, dir_notes) =
                expand_outline_dirs(&canon_root_for_dirs, all_outline_paths.clone());
            expanded.truncate(MAX_EXPLORE_OUTLINES);
            let (outlines, mut outline_redacted) =
                self.resolve_cached_outlines(&root, &expanded).await?;
            resp.results.push(ExploreResultItem::Outlines { outlines });
            resp.results.extend(
                dir_notes
                    .into_iter()
                    .map(|text| ExploreResultItem::Note { text }),
            );
            resp.redacted_paths.append(&mut outline_redacted);
        }

        // 3. Execute batched `read_slices` / `read_files` with per-session deduplication & unlocked I/O.
        // Serialize concurrent slice reads within the SAME session so parallel/pipelined MCP requests
        // deterministically coalesce against `SessionReadMap` instead of racing to re-read identical files.
        let mut pending_dedup: Option<PendingSliceCommit> = None;
        let mut session_slice_guard = None;
        if !all_slices.is_empty() {
            let sid_owned = session_id.unwrap_or(DEFAULT_SESSION_ID).to_string();
            let lock = self.session_read_lock_for(&sid_owned);
            session_slice_guard = Some(lock.lock_owned().await);
            let peek = req.internal_peek;
            let root_for_slices = root.clone();
            let eng_clone = self.clone();
            let (slices, mut slice_redacted, pending) = tokio::task::spawn_blocking(move || {
                eng_clone.read_slices_dedup_unlocked(
                    &root_for_slices,
                    &sid_owned,
                    &all_slices,
                    peek,
                )
            })
            .await?;
            resp.results.push(ExploreResultItem::Slices { slices });
            resp.redacted_paths.append(&mut slice_redacted);
            pending_dedup = Some(pending);
        }

        resp.redacted_paths.sort();
        resp.redacted_paths.dedup();

        // Defense-in-depth: redact any secret literals in matches/outlines.
        let mut context_redactor = olem_firewall::ContextRedactor::new();
        for item in &mut resp.results {
            match item {
                ExploreResultItem::Matches { matches, .. } => {
                    for m in matches {
                        let (redacted, changed) = redact_secrets(&m.text);
                        m.text = redacted;
                        if changed == 0
                            && let Some(safe) =
                                context_redactor.redact_match(&root, &m.path, m.line, &m.text)
                        {
                            m.text = safe;
                        }
                        if is_base64_key_body_text(&m.text)
                            && context_redactor.inside_private_key_block(&root, &m.path, m.line)
                        {
                            m.text = olem_firewall::REDACTED_MARKER.to_string();
                        }
                    }
                }
                ExploreResultItem::Outlines { outlines } => {
                    for o in outlines {
                        for sym in &mut o.symbols {
                            let (redacted, _) = redact_secrets(&sym.signature);
                            sym.signature = redacted;
                        }
                    }
                }
                ExploreResultItem::Git { output, .. } => {
                    let (redacted, _) = redact_secrets(output);
                    *output = redacted;
                }
                ExploreResultItem::Error { message, .. } => {
                    let (redacted, _) = redact_secrets(message);
                    *message = redacted;
                }
                _ => {}
            }
        }

        // Optional WarpGrep search pruning when requested and sidecar is configured & reachable.
        // Inputs are already secret-redacted above; any sidecar unavailability falls back gracefully.
        if req.warp_grep
            && let Some(cfg) = olem_edit::sidecar::SidecarConfig::from_env_or_repo(&root)
        {
            for item in &mut resp.results {
                if let ExploreResultItem::Matches {
                    pattern,
                    total_matches,
                    matches,
                    not_shown,
                    ..
                } = item
                    && matches.len() > 1
                {
                    let (sys, usr) = build_warpgrep_prompt(pattern, matches);
                    let cfg_c = cfg.clone();
                    let pruned_opt = tokio::task::spawn_blocking(move || {
                        olem_edit::sidecar::post_chat_completion(&cfg_c, &sys, &usr, 256).ok()
                    })
                    .await
                    .ok()
                    .flatten();
                    if let Some(reply) = pruned_opt
                        && let Some(kept) = parse_warpgrep_kept_indices(&reply, matches.len())
                    {
                        let old = std::mem::take(matches);
                        *matches = prune_matches_by_indices(old, &kept);
                        *total_matches = matches.len();
                        not_shown.clear();
                    }
                }
            }
        }

        self.annotate_match_scopes(&root, &mut resp.results).await;
        self.annotate_slice_scopes(&root, &mut resp.results).await;

        let is_pure_spill = !req.queries.is_empty()
            && req.read_slices.is_empty()
            && req.read_files.is_empty()
            && all_outline_paths.is_empty()
            && req
                .queries
                .iter()
                .all(|q| matches!(q, ExploreQuery::Spill { .. }));

        let mut budget_report = None;
        if !is_pure_spill {
            let total_cap = req
                .max_inline_bytes
                .unwrap_or(DEFAULT_TOTAL_INLINE_CAP_BYTES);
            budget_report = self
                .apply_explore_budget(&root, &mut resp, &mut pending_dedup, total_cap)
                .await?;
        }

        let mut telemetry_saved_read_bytes: u64 = 0;
        if let Some(pending) = pending_dedup {
            telemetry_saved_read_bytes = pending.saved_bytes_added as u64;
            self.commit_slice_dedup(pending);
        }
        drop(session_slice_guard);

        let (telemetry_raw_bytes, telemetry_folded_bytes) = budget_report
            .as_ref()
            .map_or((0, 0), |r| (r.raw_bytes, r.folded_bytes));
        if telemetry_saved_read_bytes > 0
            || budget_report.is_some()
            || !resp.redacted_paths.is_empty()
        {
            let wt_repo = discover_repo(&root);
            self.store.record_telemetry_nowait(
                &wt_repo.worktree_id,
                "olem_explore",
                telemetry_saved_read_bytes,
                telemetry_raw_bytes,
                telemetry_folded_bytes,
                resp.redacted_paths.len() as u64,
                if budget_report.is_some() {
                    "budget_trim"
                } else {
                    "dedup_or_redact"
                },
            );
        }

        Ok(resp)
    }

    pub(super) async fn resolve_cached_outlines(
        &self,
        root: &Path,
        rel_paths: &[String],
    ) -> Result<(Vec<FileOutline>, Vec<String>)> {
        let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        let mut staged = Vec::new();
        let mut redacted = Vec::new();

        for rel in rel_paths {
            let cand = if Path::new(rel).is_absolute() {
                PathBuf::from(rel)
            } else {
                canon_root.join(rel)
            };
            let Ok(canon) = fs::canonicalize(&cand) else {
                continue;
            };
            if !canon.starts_with(&canon_root) {
                continue;
            }
            if is_sensitive_path(&canon) {
                redacted.push(rel.clone());
                continue;
            }
            let Ok(bytes) = fs::read(&canon) else {
                continue;
            };
            let hash = blake3::hash(&bytes).to_hex().to_string();
            let grammar = GrammarId::from_path(&canon);
            staged.push((rel.clone(), bytes, hash, grammar));
        }

        let keys: Vec<(String, String)> = staged
            .iter()
            .map(|(_, _, h, g)| (h.clone(), g.as_str().to_string()))
            .collect();
        let cached_map = self.store.ast_get_batch(keys).await?;

        let mut outlines = Vec::with_capacity(staged.len());
        let mut to_store = Vec::new();

        for (rel, bytes, hash, grammar) in staged {
            let g_str = grammar.as_str().to_string();
            if let Some(blob) = cached_map.get(&(hash.clone(), g_str.clone()))
                && let Ok(mut cached_outline) = serde_json::from_slice::<FileOutline>(blob)
            {
                cached_outline.path = rel;
                outlines.push(cached_outline);
                continue;
            }
            let decoded = DecodedFile::from_bytes(&bytes);
            let outline = extract_outline(&rel, grammar, &decoded.text);
            if let Ok(blob) = serde_json::to_vec(&outline) {
                to_store.push((hash, g_str, blob));
            }
            outlines.push(outline);
        }

        if !to_store.is_empty() {
            let _ = self.store.ast_put_batch(to_store).await;
        }

        Ok((outlines, redacted))
    }

    pub(super) fn read_slices_dedup_unlocked(
        &self,
        root: &Path,
        session_key: &str,
        requests: &[SliceRequest],
        peek: bool,
    ) -> (Vec<FileSliceResult>, Vec<String>, PendingSliceCommit) {
        enum StagedSlice {
            Immediate(FileSliceResult),
            Redacted(String),
            Skipped,
            Loaded {
                req_path: String,
                fresh: bool,
                canon_file: PathBuf,
                hash: String,
                decoded_text: String,
                total_lines: usize,
                start_l: usize,
                end_l: usize,
            },
        }

        let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        let mut staged = Vec::with_capacity(requests.len());

        // Step 1: Perform ALL filesystem reads, blake3 hashing, and decoding OUTSIDE `read_dedup` lock!
        let mut queue: VecDeque<(SliceRequest, bool)> =
            requests.iter().cloned().map(|r| (r, false)).collect();
        while let Some((req, redirected)) = queue.pop_front() {
            let candidate = if Path::new(&req.path).is_absolute() {
                PathBuf::from(&req.path)
            } else {
                canon_root.join(&req.path)
            };
            let Ok(canon_file) = fs::canonicalize(&candidate) else {
                staged.push(StagedSlice::Immediate(FileSliceResult {
                    rev: None,
                    scope: None,
                    path: req.path.clone(),
                    start_line: 0,
                    end_line: 0,
                    total_lines: 0,
                    cache_hit: false,
                    saved_bytes: 0,
                    content: format!("[Error] File '{}' not found", req.path),
                }));
                continue;
            };
            if !canon_file.starts_with(&canon_root) {
                staged.push(StagedSlice::Immediate(FileSliceResult {
                    rev: None,
                    scope: None,
                    path: req.path.clone(),
                    start_line: 0,
                    end_line: 0,
                    total_lines: 0,
                    cache_hit: false,
                    saved_bytes: 0,
                    content: format!("[Error] Path '{}' escapes workspace root", req.path),
                }));
                continue;
            };
            if is_sensitive_path(&canon_file) {
                staged.push(StagedSlice::Redacted(req.path.clone()));
                continue;
            }
            let Ok(bytes) = fs::read(&canon_file) else {
                staged.push(StagedSlice::Skipped);
                continue;
            };
            let hash = blake3::hash(&bytes).to_hex().to_string();
            let decoded = DecodedFile::from_bytes(&bytes);
            let total_lines = decoded.text.lines().count();
            if total_lines == 0 {
                staged.push(StagedSlice::Immediate(FileSliceResult {
                    rev: None,
                    scope: None,
                    path: req.path.clone(),
                    start_line: 0,
                    end_line: 0,
                    total_lines: 0,
                    cache_hit: false,
                    saved_bytes: 0,
                    content: String::new(),
                }));
                continue;
            }
            let (start_l, end_l) = if let Some(ref sym) = req.symbol {
                let grammar = GrammarId::from_path(&canon_file);
                if sym == "imports" || sym == "__imports__" {
                    if let Some(span) = find_import_block_span(grammar, &decoded.text) {
                        (
                            span.start_line.clamp(1, total_lines),
                            span.end_line.clamp(1, total_lines),
                        )
                    } else {
                        (1, total_lines.min(15))
                    }
                } else {
                    let spans = find_symbol_spans(grammar, &decoded.text, sym);
                    if spans.is_empty() {
                        let elsewhere = if redirected {
                            Vec::new()
                        } else {
                            find_definitions_elsewhere(&canon_root, &canon_file, sym)
                        };
                        let content = match elsewhere.as_slice() {
                            [(found, s, e)] => {
                                let notice = format!(
                                    "[Redirect] Symbol '{sym}' is not in '{}'; defined at {found}:L{s}-L{e} (shown below)",
                                    req.path
                                );
                                queue.push_front((
                                    SliceRequest {
                                        path: found.clone(),
                                        start_line: None,
                                        end_line: None,
                                        symbol: Some(sym.clone()),
                                        fresh: req.fresh,
                                    },
                                    true,
                                ));
                                notice
                            }
                            [] => {
                                let outline = extract_outline(&req.path, grammar, &decoded.text);
                                let avail: Vec<String> = outline
                                    .symbols
                                    .iter()
                                    .take(15)
                                    .map(|s| {
                                        format!("{} (L{}-L{})", s.name, s.start_line, s.end_line)
                                    })
                                    .collect();
                                format!(
                                    "[Error] Symbol '{sym}' not found in '{}'. Available symbols: [{}]",
                                    req.path,
                                    avail.join(", ")
                                )
                            }
                            many => {
                                let list: Vec<String> = many
                                    .iter()
                                    .map(|(f, s, e)| format!("{f}:L{s}-L{e}"))
                                    .collect();
                                format!(
                                    "[Error] Symbol '{sym}' not found in '{}'. Defined elsewhere: {} — read e.g. \"{}#{sym}\"",
                                    req.path,
                                    list.join(", "),
                                    many[0].0
                                )
                            }
                        };
                        staged.push(StagedSlice::Immediate(FileSliceResult {
                            rev: None,
                            scope: None,
                            path: req.path.clone(),
                            start_line: 0,
                            end_line: 0,
                            total_lines,
                            cache_hit: false,
                            saved_bytes: 0,
                            content,
                        }));
                        continue;
                    }
                    let span = &spans[0];
                    let (_, adj_start) =
                        leading_attributed_start_byte(&decoded.text, span.start_byte);
                    let sl = adj_start.clamp(1, total_lines);
                    let el = span.end_line.clamp(sl, total_lines);
                    (sl, el)
                }
            } else {
                let sl = req.start_line.unwrap_or(1).clamp(1, total_lines);
                let el = req.end_line.unwrap_or(total_lines).clamp(sl, total_lines);
                (sl, el)
            };
            staged.push(StagedSlice::Loaded {
                req_path: req.path.clone(),
                fresh: req.fresh,
                canon_file,
                hash,
                decoded_text: decoded.text,
                total_lines,
                start_l,
                end_l,
            });
        }

        // Step 2: Acquire `read_dedup` briefly ONLY for O(1) in-memory session table lookup!
        enum SliceDecision {
            Emit(FileSliceResult),
            FormatRaw {
                req_path: String,
                decoded_text: Arc<String>,
                rev: String,
                total_lines: usize,
                start_l: usize,
                end_l: usize,
            },
        }

        let mut decisions = Vec::with_capacity(staged.len());
        let mut redacted_paths = Vec::new();
        let mut loaded_spans = Vec::new();
        let mut saved_bytes_added = 0usize;
        let cur_call = {
            let now = now_secs();
            let mut guard = self.read_dedup.lock();

            // Evict expired idle sessions and enforce session cap
            guard.sessions.retain(|k, s| {
                k == session_key || now.saturating_sub(s.last_active_secs) < DEDUP_SESSION_TTL_SECS
            });
            if !guard.sessions.contains_key(session_key)
                && guard.sessions.len() >= MAX_ACTIVE_DEDUP_SESSIONS
                && let Some(oldest_key) = guard
                    .sessions
                    .iter()
                    .min_by_key(|(_, s)| s.last_active_secs)
                    .map(|(k, _)| k.clone())
            {
                guard.sessions.remove(&oldest_key);
            }

            let new_seq = if !guard.sessions.contains_key(session_key) {
                guard.next_created_seq += 1;
                Some(guard.next_created_seq)
            } else {
                None
            };
            let sess = guard.sessions.entry(session_key.to_string()).or_default();
            if let Some(s) = new_seq {
                sess.created_seq = s;
            }
            if sess.worktree_root.is_none() {
                sess.worktree_root = Some(canon_root.clone());
            }
            sess.last_active_secs = now;
            sess.call_seq += 1;
            let cur_call = sess.call_seq;

            let min_valid_call = cur_call.saturating_sub(DEDUP_SLIDING_WINDOW_CALLS);
            sess.entries.retain(|_, spans| {
                spans.retain(|s| s.loaded_at_call >= min_valid_call);
                !spans.is_empty()
            });

            let mut intra_batch_spans: HashMap<(PathBuf, String), Vec<(usize, usize)>> =
                HashMap::new();

            for item in staged {
                match item {
                    StagedSlice::Immediate(r) => decisions.push(SliceDecision::Emit(r)),
                    StagedSlice::Redacted(p) => redacted_paths.push(p),
                    StagedSlice::Skipped => {}
                    StagedSlice::Loaded {
                        req_path,
                        fresh,
                        canon_file,
                        hash,
                        decoded_text,
                        total_lines,
                        start_l,
                        end_l,
                    } => {
                        let key = (canon_file, hash);
                        let mut served_hit = false;
                        if !fresh
                            && let Some(b_spans) = intra_batch_spans.get(&key)
                            && b_spans.iter().any(|&(bs, be)| bs <= start_l && be >= end_l)
                        {
                            let raw_slice_bytes: usize = decoded_text
                                .lines()
                                .skip(start_l - 1)
                                .take(end_l - start_l + 1)
                                .map(|l| l.len() + 1)
                                .sum();
                            let notice = format!(
                                "[Cache Hit] Covered earlier in this batch (call #{cur_call}, blake3 match); reuse loaded lines above."
                            );
                            let saved = raw_slice_bytes.saturating_sub(notice.len());
                            saved_bytes_added += saved;
                            decisions.push(SliceDecision::Emit(FileSliceResult {
                                rev: None,
                                scope: None,
                                path: req_path.clone(),
                                start_line: start_l,
                                end_line: end_l,
                                total_lines,
                                cache_hit: true,
                                saved_bytes: saved,
                                content: notice,
                            }));
                            served_hit = true;
                        }
                        let decoded_text = Arc::new(decoded_text);
                        let rev: String = key.1.chars().take(6).collect();
                        let segments = if served_hit || fresh {
                            None
                        } else {
                            sess.entries.get_mut(&key).and_then(|spans| {
                                plan_overlap_dedup(spans, start_l, end_l, cur_call, peek)
                            })
                        };
                        match segments {
                            Some(segments) => {
                                for seg in segments {
                                    match seg {
                                        DedupSegment::Hit {
                                            start,
                                            end,
                                            loaded_at_call,
                                        } => {
                                            let raw_slice_bytes: usize = decoded_text
                                                .lines()
                                                .skip(start - 1)
                                                .take(end - start + 1)
                                                .map(|l| l.len() + 1)
                                                .sum();
                                            let notice = if start == start_l && end == end_l {
                                                format!(
                                                    "[Cache Hit] Verified identical on disk to call #{loaded_at_call} (blake3 match); reuse loaded context, or pass '?fresh' to reload raw lines."
                                                )
                                            } else {
                                                format!(
                                                    "[Cache Hit] L{start}-L{end} unchanged since call #{loaded_at_call} (blake3 match) — already in context; '?fresh' reloads."
                                                )
                                            };
                                            let saved =
                                                raw_slice_bytes.saturating_sub(notice.len());
                                            saved_bytes_added += saved;
                                            decisions.push(SliceDecision::Emit(FileSliceResult {
                                                rev: None,
                                                scope: None,
                                                path: req_path.clone(),
                                                start_line: start,
                                                end_line: end,
                                                total_lines,
                                                cache_hit: true,
                                                saved_bytes: saved,
                                                content: notice,
                                            }));
                                        }
                                        DedupSegment::Raw { start, end } => {
                                            intra_batch_spans
                                                .entry(key.clone())
                                                .or_default()
                                                .push((start, end));
                                            loaded_spans.push((key.clone(), start, end));
                                            decisions.push(SliceDecision::FormatRaw {
                                                req_path: req_path.clone(),
                                                decoded_text: Arc::clone(&decoded_text),
                                                rev: rev.clone(),
                                                total_lines,
                                                start_l: start,
                                                end_l: end,
                                            });
                                        }
                                    }
                                }
                            }
                            None if !served_hit => {
                                intra_batch_spans
                                    .entry(key.clone())
                                    .or_default()
                                    .push((start_l, end_l));
                                loaded_spans.push((key, start_l, end_l));
                                decisions.push(SliceDecision::FormatRaw {
                                    req_path,
                                    decoded_text,
                                    rev,
                                    total_lines,
                                    start_l,
                                    end_l,
                                });
                            }
                            None => {}
                        }
                    }
                }
            }
            guard.total_saved_bytes += saved_bytes_added;
            cur_call
        };

        // Step 3: Perform line-by-line regex secret redaction & formatting OUTSIDE `read_dedup` lock!
        let mut out = Vec::with_capacity(decisions.len());
        for dec in decisions {
            match dec {
                SliceDecision::Emit(r) => out.push(r),
                SliceDecision::FormatRaw {
                    req_path,
                    decoded_text,
                    rev,
                    total_lines,
                    start_l,
                    end_l,
                } => {
                    const REDACTION_CONTEXT_LINES: usize = 128;
                    let all_lines: Vec<&str> = decoded_text.lines().collect();
                    let win_start = (start_l - 1).saturating_sub(REDACTION_CONTEXT_LINES);
                    let win_end = (end_l + REDACTION_CONTEXT_LINES).min(all_lines.len());
                    let window_text = all_lines[win_start.min(win_end)..win_end].join("\n");
                    let (safe_window, _) = redact_secrets_keep_lines(&window_text);
                    let safe_lines: Vec<&str> = safe_window.split('\n').collect();
                    let aligned = safe_lines.len() == win_end - win_start.min(win_end);
                    let mut numbered = String::new();
                    for lineno in start_l..=end_l {
                        let Some(raw_line) = all_lines.get(lineno - 1) else {
                            break;
                        };
                        let safe_line = if aligned {
                            safe_lines[lineno - 1 - win_start].to_string()
                        } else {
                            redact_secrets(raw_line).0
                        };
                        numbered.push_str(&format!("{lineno}|{safe_line}\n"));
                    }
                    out.push(FileSliceResult {
                        path: req_path,
                        start_line: start_l,
                        end_line: end_l,
                        total_lines,
                        cache_hit: false,
                        saved_bytes: 0,
                        content: numbered.trim_end().to_string(),
                        rev: Some(rev),
                        scope: None,
                    });
                }
            }
        }

        let pending = PendingSliceCommit {
            session_key: session_key.to_string(),
            call_seq: cur_call,
            saved_bytes_added,
            loaded_spans,
        };
        (out, redacted_paths, pending)
    }

    pub(super) fn commit_slice_dedup(&self, pending: PendingSliceCommit) {
        if pending.loaded_spans.is_empty() {
            return;
        }
        let mut guard = self.read_dedup.lock();
        let sess = guard.sessions.entry(pending.session_key).or_default();
        for (key, start_l, end_l) in pending.loaded_spans {
            sess.entries.entry(key).or_default().push(ReadSpanRecord {
                start_line: start_l,
                end_line: end_l,
                loaded_at_call: pending.call_seq,
                last_hit: None,
            });
        }
    }
}
