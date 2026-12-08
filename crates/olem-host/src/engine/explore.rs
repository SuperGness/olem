use super::*;

fn is_base64_key_body_text(text: &str) -> bool {
    let t = text.trim();
    t.len() >= 40
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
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
        let mut resp = ExploreResponse {
            results: indexed_results.into_iter().map(|(_, item)| item).collect(),
            spill_id: None,
            summary: None,
            redacted_paths,
        };

        // 2. Serve `outline_paths` backed by dual-key `ast_blobs(blake3_hash, grammar_id)` cache!
        if !all_outline_paths.is_empty() {
            let (outlines, mut outline_redacted) = self
                .resolve_cached_outlines(&root, &all_outline_paths)
                .await?;
            resp.results.push(ExploreResultItem::Outlines { outlines });
            resp.redacted_paths.append(&mut outline_redacted);
        }

        // 3. Execute batched `read_slices` / `read_files` with per-session deduplication & unlocked I/O.
        let mut pending_dedup: Option<PendingSliceCommit> = None;
        if !all_slices.is_empty() {
            let root_for_slices = root.clone();
            let sid_owned = session_id.unwrap_or(DEFAULT_SESSION_ID).to_string();
            let eng_clone = self.clone();
            let (slices, mut slice_redacted, pending) = tokio::task::spawn_blocking(move || {
                eng_clone.read_slices_dedup_unlocked(&root_for_slices, &sid_owned, &all_slices)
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

        // M4-03 Optional WarpGrep search pruning when requested and sidecar is configured & reachable.
        // Inputs are already secret-redacted above; any sidecar unavailability falls back gracefully.
        if req.warp_grep
            && let Some(cfg) = olem_edit::sidecar::SidecarConfig::from_env_or_repo(&root)
        {
            for item in &mut resp.results {
                if let ExploreResultItem::Matches {
                    pattern,
                    total_matches,
                    matches,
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
                    }
                }
            }
        }

        let is_pure_spill = !req.queries.is_empty()
            && req.read_slices.is_empty()
            && req.read_files.is_empty()
            && all_outline_paths.is_empty()
            && req
                .queries
                .iter()
                .all(|q| matches!(q, ExploreQuery::Spill { .. }));

        let mut whole_response_spilled = false;
        let mut per_item_spill_ids: Vec<String> = Vec::new();
        let mut telemetry_raw_bytes: u64 = 0;
        let mut telemetry_folded_bytes: u64 = 0;
        if !is_pure_spill {
            let slice_plain_text_spill_limit = req
                .max_inline_bytes
                .unwrap_or(DEFAULT_SLICE_INLINE_CAP_BYTES);
            let mut non_slice_bytes = 0usize;
            let mut slice_text_bytes = 0usize;
            let mut non_slice_indices: Vec<usize> = Vec::new();
            for (idx, item) in resp.results.iter().enumerate() {
                match item {
                    ExploreResultItem::Slices { slices } => {
                        for s in slices {
                            slice_text_bytes += s.content.len();
                        }
                    }
                    ExploreResultItem::Matches { .. }
                    | ExploreResultItem::Git { .. }
                    | ExploreResultItem::Outlines { .. } => {
                        non_slice_indices.push(idx);
                        non_slice_bytes += serde_json::to_string(item)?.len();
                    }
                    other => {
                        non_slice_bytes += serde_json::to_string(other)?.len();
                    }
                }
            }

            if non_slice_bytes > FIREWALL_SPILL_THRESHOLD_BYTES
                || slice_text_bytes > slice_plain_text_spill_limit
            {
                // Multi-item spill isolation: when >=2 non-slice items are batched and inline slices
                // fit within their budget, spill only oversized individual items (>2 KB) so small
                // sibling queries and inline slices stay directly visible without a spill roundtrip.
                if non_slice_indices.len() >= 2 && slice_text_bytes <= slice_plain_text_spill_limit
                {
                    let mut rendered_items: Vec<(usize, String)> = non_slice_indices
                        .iter()
                        .filter_map(|&idx| {
                            crate::mcp::render_explore_item_text(&resp.results[idx])
                                .map(|txt| (idx, txt))
                        })
                        .collect();
                    let mut non_slice_plain_bytes: usize =
                        rendered_items.iter().map(|(_, t)| t.len()).sum();
                    if non_slice_plain_bytes > FIREWALL_SPILL_THRESHOLD_BYTES {
                        rendered_items.sort_by_key(|b| std::cmp::Reverse(b.1.len()));
                        for (idx, text) in rendered_items {
                            if non_slice_plain_bytes <= FIREWALL_SPILL_THRESHOLD_BYTES
                                || text.len() <= 2048
                            {
                                break;
                            }
                            let (q_idx_opt, label, query_hint) = match &resp.results[idx] {
                                ExploreResultItem::Matches {
                                    query_index,
                                    pattern,
                                    total_matches,
                                    count_truncated,
                                    ..
                                } => {
                                    let plus = if *count_truncated { "+" } else { "" };
                                    (
                                        Some(*query_index),
                                        format!(
                                            "Matches q#{query_index} pattern=\"{pattern}\" total={total_matches}{plus}"
                                        ),
                                        Some(pattern.clone()),
                                    )
                                }
                                ExploreResultItem::Git {
                                    query_index, args, ..
                                } => (
                                    Some(*query_index),
                                    format!("Git q#{query_index} git {args}"),
                                    None,
                                ),
                                ExploreResultItem::Outlines { outlines } => {
                                    (None, format!("Outlines ({} files)", outlines.len()), None)
                                }
                                _ => continue,
                            };
                            let processed = process_output(
                                Some(&self.store),
                                "olem_explore",
                                &text,
                                query_hint.as_deref(),
                            )
                            .await?;
                            telemetry_raw_bytes += processed.raw_bytes as u64;
                            telemetry_folded_bytes += processed.folded_bytes as u64;
                            if let Some(sid) = processed.spill_id {
                                per_item_spill_ids.push(sid.clone());
                                let old_len = text.len();
                                let replacement = ExploreResultItem::Spilled {
                                    query_index: q_idx_opt,
                                    label,
                                    spill_id: sid,
                                    summary: processed.text,
                                };
                                let new_len = crate::mcp::render_explore_item_text(&replacement)
                                    .map_or(0, |s| s.len());
                                resp.results[idx] = replacement;
                                non_slice_plain_bytes =
                                    non_slice_plain_bytes.saturating_sub(old_len) + new_len;
                            }
                        }
                    }
                }

                // Fallback whole-response spill for single-item overflows, oversized slices, or batches
                // where remaining unspilled non-slice items still exceed the 8 KB firewall threshold.
                let need_whole_spill = if per_item_spill_ids.is_empty() {
                    let rendered_plain = crate::mcp::render_explore_mcp_text(&resp);
                    rendered_plain.len() > FIREWALL_SPILL_THRESHOLD_BYTES
                        || slice_text_bytes > slice_plain_text_spill_limit
                } else {
                    let remaining_unspilled: usize = resp
                        .results
                        .iter()
                        .filter(|item| {
                            !matches!(
                                item,
                                ExploreResultItem::Slices { .. }
                                    | ExploreResultItem::Spilled { .. }
                                    | ExploreResultItem::Spill(_)
                            )
                        })
                        .filter_map(crate::mcp::render_explore_item_text)
                        .map(|s| s.len())
                        .sum();
                    remaining_unspilled > FIREWALL_SPILL_THRESHOLD_BYTES
                        || slice_text_bytes > slice_plain_text_spill_limit
                };

                if need_whole_spill {
                    let rendered_plain = crate::mcp::render_explore_mcp_text(&resp);
                    let processed =
                        process_output(Some(&self.store), "olem_explore", &rendered_plain, None)
                            .await?;
                    telemetry_raw_bytes += processed.raw_bytes as u64;
                    telemetry_folded_bytes += processed.folded_bytes as u64;
                    if processed.spill_id.is_some() {
                        resp.results.clear();
                        resp.spill_id = processed.spill_id;
                        resp.summary = Some(processed.text);
                        whole_response_spilled = true;
                    }
                }
            }
        }

        let any_spill = whole_response_spilled || !per_item_spill_ids.is_empty();
        let mut telemetry_saved_read_bytes: u64 = 0;
        if let Some(pending) = pending_dedup {
            if whole_response_spilled {
                // Response spilled and cleared `Slices` — roll back session read state so caller
                // never receives a false `[Cache Hit]` for slice text it never received!
                self.rollback_slice_dedup(pending);
            } else {
                telemetry_saved_read_bytes = pending.saved_bytes_added as u64;
                self.commit_slice_dedup(pending);
            }
        }

        if telemetry_saved_read_bytes > 0
            || telemetry_raw_bytes > 0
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
                if any_spill {
                    "spill"
                } else {
                    "dedup_or_redact"
                },
            );
        }

        if whole_response_spilled && let Some(ref sid) = resp.spill_id {
            let wt_repo = discover_repo(&root);
            append_continuity_entry(&wt_repo, &format!("explore spill_id={sid}"));
        } else if !per_item_spill_ids.is_empty() {
            let wt_repo = discover_repo(&root);
            for sid in &per_item_spill_ids {
                append_continuity_entry(&wt_repo, &format!("explore spill_id={sid}"));
            }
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
        for req in requests {
            let candidate = if Path::new(&req.path).is_absolute() {
                PathBuf::from(&req.path)
            } else {
                canon_root.join(&req.path)
            };
            let Ok(canon_file) = fs::canonicalize(&candidate) else {
                staged.push(StagedSlice::Immediate(FileSliceResult {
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
                        let outline = extract_outline(&req.path, grammar, &decoded.text);
                        let avail: Vec<String> = outline
                            .symbols
                            .iter()
                            .take(15)
                            .map(|s| format!("{} (L{}-L{})", s.name, s.start_line, s.end_line))
                            .collect();
                        staged.push(StagedSlice::Immediate(FileSliceResult {
                            path: req.path.clone(),
                            start_line: 0,
                            end_line: 0,
                            total_lines,
                            cache_hit: false,
                            saved_bytes: 0,
                            content: format!(
                                "[Error] Symbol '{sym}' not found in '{}'. Available symbols: [{}]",
                                req.path,
                                avail.join(", ")
                            ),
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
                decoded_text: String,
                total_lines: usize,
                start_l: usize,
                end_l: usize,
            },
        }

        let mut decisions = Vec::with_capacity(staged.len());
        let mut redacted_paths = Vec::new();
        let mut loaded_spans = Vec::new();
        let mut saved_bytes_added = 0usize;
        let (cur_call, prior_entries_snapshot) = {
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
            let snapshot = sess.entries.clone();
            sess.last_active_secs = now;
            sess.call_seq += 1;
            let cur_call = sess.call_seq;

            let min_valid_call = cur_call.saturating_sub(DEDUP_SLIDING_WINDOW_CALLS);
            sess.entries.retain(|_, spans| {
                spans.retain(|s| s.loaded_at_call >= min_valid_call);
                !spans.is_empty()
            });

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
                            && let Some(spans) = sess.entries.get_mut(&key)
                            && let Some(rec) = spans
                                .iter_mut()
                                .find(|s| s.start_line <= start_l && s.end_line >= end_l)
                        {
                            let consecutive_retry = rec
                                .last_cache_hit_call
                                .is_some_and(|last_hit| cur_call <= last_hit + 1);
                            if !consecutive_retry {
                                rec.last_cache_hit_call = Some(cur_call);
                                let raw_slice_bytes: usize = decoded_text
                                    .lines()
                                    .skip(start_l - 1)
                                    .take(end_l - start_l + 1)
                                    .map(|l| l.len() + 1)
                                    .sum();
                                let notice = format!(
                                    "[Cache Hit] Verified identical on disk to call #{} (blake3 match); reuse loaded context, or pass '?fresh' to reload raw lines.",
                                    rec.loaded_at_call
                                );
                                let saved = raw_slice_bytes.saturating_sub(notice.len());
                                saved_bytes_added += saved;
                                decisions.push(SliceDecision::Emit(FileSliceResult {
                                    path: req_path.clone(),
                                    start_line: start_l,
                                    end_line: end_l,
                                    total_lines,
                                    cache_hit: true,
                                    saved_bytes: saved,
                                    content: notice,
                                }));
                                served_hit = true;
                            } else {
                                rec.loaded_at_call = cur_call;
                                rec.last_cache_hit_call = None;
                            }
                        }
                        if !served_hit {
                            loaded_spans.push((key, start_l, end_l));
                            decisions.push(SliceDecision::FormatRaw {
                                req_path,
                                decoded_text,
                                total_lines,
                                start_l,
                                end_l,
                            });
                        }
                    }
                }
            }
            guard.total_saved_bytes += saved_bytes_added;
            (cur_call, snapshot)
        };

        // Step 3: Perform line-by-line regex secret redaction & formatting OUTSIDE `read_dedup` lock!
        let mut out = Vec::with_capacity(decisions.len());
        for dec in decisions {
            match dec {
                SliceDecision::Emit(r) => out.push(r),
                SliceDecision::FormatRaw {
                    req_path,
                    decoded_text,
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
                        numbered.push_str(&format!("{lineno:>4} | {safe_line}\n"));
                    }
                    out.push(FileSliceResult {
                        path: req_path,
                        start_line: start_l,
                        end_line: end_l,
                        total_lines,
                        cache_hit: false,
                        saved_bytes: 0,
                        content: numbered.trim_end().to_string(),
                    });
                }
            }
        }

        let pending = PendingSliceCommit {
            session_key: session_key.to_string(),
            call_seq: cur_call,
            saved_bytes_added,
            loaded_spans,
            prior_entries_snapshot,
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
                last_cache_hit_call: None,
            });
        }
    }

    pub(super) fn rollback_slice_dedup(&self, pending: PendingSliceCommit) {
        let mut guard = self.read_dedup.lock();
        guard.total_saved_bytes = guard
            .total_saved_bytes
            .saturating_sub(pending.saved_bytes_added);
        if let Some(sess) = guard.sessions.get_mut(&pending.session_key) {
            sess.entries = pending.prior_entries_snapshot;
            sess.call_seq = sess.call_seq.saturating_sub(1);
        }
    }
}
