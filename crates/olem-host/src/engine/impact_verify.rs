use super::*;

const SEMANTIC_MEM_CACHE_MAX_ITEMS: usize = 200_000;

impl OlemEngine {
    pub async fn code_mode(
        &self,
        req: CodeModeRequest,
        daemon_socket: Option<&Path>,
    ) -> Result<CodeModeResponse> {
        let root = self.resolve_root(req.worktree_root.as_ref())?;
        olem_sandbox::run_code_mode(&root, daemon_socket, Some(self.store.db_path()), req).await
    }

    pub async fn verify(&self, req: VerifyRequest) -> Result<VerifyResponse> {
        let root = self.resolve_root(req.worktree_root.as_ref())?;
        let vresp = olem_verify::run_verify(&root, &req, Some(&self.store)).await?;
        self.record_verify_outcome_for_fix_clues(&root, &req.changed_files, &vresp)
            .await;
        let wt_repo = discover_repo(&root);
        let _ = self
            .store
            .record_telemetry(
                &wt_repo.worktree_id,
                "olem_verify",
                0,
                vresp.raw_bytes as u64,
                vresp.folded_bytes as u64,
                0,
                &vresp.toolchain,
            )
            .await;
        let note = format!(
            "verify scope={:?} passed={} tests={:?} snapshot={}",
            vresp.scope, vresp.passed, vresp.executed_test_count, vresp.input_snapshot_id
        );
        append_continuity_entry(&wt_repo, &note);
        Ok(vresp)
    }

    pub(super) async fn record_verify_outcome_for_fix_clues(
        &self,
        root: &Path,
        changed_files: &[String],
        vresp: &VerifyResponse,
    ) {
        if vresp.tainted_by_concurrent_edit || vresp.zero_tests_executed {
            return;
        }
        let wt = discover_repo(root);
        if vresp.passed {
            let _ = self
                .store
                .resolve_pending_failures(
                    &wt.worktree_id,
                    changed_files.to_vec(),
                    vresp.executed_targets.clone(),
                )
                .await;
            return;
        }
        let err_sig = extract_redacted_error_signature(&vresp.output);
        let syms = extract_failure_symbols(root, changed_files, &vresp.output);
        for (sym, file) in syms.into_iter().take(8) {
            let _ = self
                .store
                .record_pending_failure(&wt.worktree_id, sym, file, err_sig.clone())
                .await;
        }
    }

    /// Loads or refreshes cached Rust & TypeScript cross-file semantic snapshots for a worktree,
    /// returning `(current_snapshots, previous_exports_for_diff)`.
    pub async fn ensure_semantic_snapshots(
        &self,
        root: &Path,
    ) -> Result<(Vec<SemanticIndexSnapshot>, Vec<ExportedSymbolSig>)> {
        let (arcs, prev) = self.ensure_semantic_snapshots_arc(root).await?;
        Ok((arcs.into_iter().map(|a| (*a).clone()).collect(), prev))
    }

    #[doc(hidden)]
    pub fn semantic_warmup_idle(&self) -> bool {
        self.semantic_warm_inflight.lock().is_empty()
    }

    pub(super) async fn ensure_semantic_snapshots_arc(
        &self,
        root: &Path,
    ) -> Result<(Vec<Arc<SemanticIndexSnapshot>>, Vec<ExportedSymbolSig>)> {
        self.prepare_impact_semantic_inputs(root, &[], &[]).await
    }

    /// Brings the persisted Rust semantic index up to date for `(wt_id, rs_cfg, rs_tree)` using the
    /// cheapest viable path: memory cache hit, stored header match, incremental per-file delta,
    /// and only as a last resort a full index build + save.
    #[allow(clippy::too_many_arguments)]
    async fn refresh_rust_semantic_index(
        &self,
        canon_root: &Path,
        wt_id: &str,
        rs_cfg: &str,
        rs_tree: &str,
        empty_hash: &str,
        symbols: &[String],
        paths: &[String],
        snapshots: &mut Vec<Arc<SemanticIndexSnapshot>>,
        prev_exports: &mut Vec<ExportedSymbolSig>,
    ) -> Result<()> {
        let canon_root = canon_root.to_path_buf();
        let wt_id = wt_id.to_string();
        let rs_cfg = rs_cfg.to_string();
        let rs_tree = rs_tree.to_string();
        let empty_hash = empty_hash.to_string();
        if rs_tree != empty_hash {
            let mem_hit = {
                let g = self.semantic_mem_cache.lock();
                g.get(&(wt_id.clone(), "rust".to_string()))
                    .filter(|(c, t, _)| *c == rs_cfg && *t == rs_tree)
                    .map(|(_, _, snap)| Arc::clone(snap))
            };
            if let Some(cached) = mem_hit {
                snapshots.push(cached);
            } else {
                let header = self
                    .store
                    .semantic_snapshot_header(&wt_id, "rust")
                    .await
                    .ok()
                    .flatten();
                let mut resolved_rs = false;

                if let Some((ref saved_cfg, ref saved_tree, total_items)) = header
                    && *saved_cfg == rs_cfg
                {
                    if *saved_tree == rs_tree {
                        if total_items <= SEMANTIC_MEM_CACHE_MAX_ITEMS {
                            if let Some(cached) = self
                                .store
                                .load_semantic_index(&wt_id, "rust", &rs_cfg, &rs_tree)
                                .await?
                            {
                                let arc = Arc::new(cached);
                                {
                                    let mut g = self.semantic_mem_cache.lock();
                                    if g.len() >= 16 {
                                        g.clear();
                                    }
                                    g.insert(
                                        (wt_id.clone(), "rust".to_string()),
                                        (rs_cfg.clone(), rs_tree.clone(), Arc::clone(&arc)),
                                    );
                                }
                                snapshots.push(arc);
                                resolved_rs = true;
                            }
                        } else if let Some(sub) = self
                            .store
                            .query_semantic_impact_subgraph(
                                &wt_id,
                                "rust",
                                symbols.to_vec(),
                                paths.to_vec(),
                                Vec::new(),
                            )
                            .await?
                        {
                            snapshots.push(Arc::new(sub));
                            resolved_rs = true;
                        }
                    } else {
                        // Try fast incremental per-file delta update without rebuilding all 60k files!
                        let d_root = canon_root.clone();
                        let d_wt = wt_id.clone();
                        let d_cfg = rs_cfg.clone();
                        let d_prev = saved_tree.clone();
                        let d_new = rs_tree.clone();
                        let delta_opt = tokio::task::spawn_blocking(move || {
                            olem_graph::try_index_rust_worktree_delta(
                                &d_root, &d_wt, &d_cfg, &d_prev, &d_new,
                            )
                        })
                        .await??;

                        if let Some(delta) = delta_opt {
                            let dirty_for_exports = delta.dirty_files.clone();
                            if let Some(prior_dirty_exports) =
                                self.store.apply_semantic_delta(delta).await?
                            {
                                prev_exports.extend(prior_dirty_exports);
                                self.semantic_mem_cache
                                    .lock()
                                    .remove(&(wt_id.clone(), "rust".to_string()));
                                if let Some(sub) = self
                                    .store
                                    .query_semantic_impact_subgraph(
                                        &wt_id,
                                        "rust",
                                        symbols.to_vec(),
                                        paths.to_vec(),
                                        dirty_for_exports,
                                    )
                                    .await?
                                {
                                    snapshots.push(Arc::new(sub));
                                    resolved_rs = true;
                                }
                            }
                        }
                    }
                }

                if !resolved_rs {
                    if header
                        .as_ref()
                        .is_some_and(|(_, _, total)| *total <= SEMANTIC_MEM_CACHE_MAX_ITEMS)
                    {
                        let prior = self
                            .store
                            .load_latest_semantic_exports(&wt_id, "rust")
                            .await
                            .unwrap_or_default();
                        prev_exports.extend(prior);
                    }
                    let r_root2 = canon_root.clone();
                    let wt_id2 = wt_id.clone();
                    let fresh =
                        tokio::task::spawn_blocking(move || index_rust_worktree(&r_root2, &wt_id2))
                            .await??;
                    let total_fresh = fresh.edges.len() + fresh.exports.len();
                    let arc = Arc::new(fresh);
                    let _ = self
                        .store
                        .save_semantic_index_shared(Arc::clone(&arc))
                        .await;
                    if total_fresh <= SEMANTIC_MEM_CACHE_MAX_ITEMS {
                        let mut g = self.semantic_mem_cache.lock();
                        if g.len() >= 16 {
                            g.clear();
                        }
                        g.insert(
                            (wt_id.clone(), "rust".to_string()),
                            (
                                arc.config_hash.clone(),
                                arc.tree_stamp.clone(),
                                Arc::clone(&arc),
                            ),
                        );
                        snapshots.push(arc);
                    } else {
                        // Mega-repo memory bound: drop the full multi-million-row snapshot immediately
                        // after persisting to SQLite, return freed pages to the OS, and query only the focused subgraph!
                        self.semantic_mem_cache
                            .lock()
                            .remove(&(wt_id.clone(), "rust".to_string()));
                        drop(arc);
                        olem_proto::release_process_freed_memory();
                        if let Some(sub) = self
                            .store
                            .query_semantic_impact_subgraph(
                                &wt_id,
                                "rust",
                                symbols.to_vec(),
                                paths.to_vec(),
                                Vec::new(),
                            )
                            .await?
                        {
                            snapshots.push(Arc::new(sub));
                        }
                    }
                }
            }
        }

        Ok(())
    }

    async fn prepare_impact_semantic_inputs(
        &self,
        root: &Path,
        symbols: &[String],
        paths: &[String],
    ) -> Result<(Vec<Arc<SemanticIndexSnapshot>>, Vec<ExportedSymbolSig>)> {
        let wt = discover_repo(root);
        let canon_root = wt.worktree_root.clone();
        let wt_id = wt.worktree_id.clone();

        let mut snapshots: Vec<Arc<SemanticIndexSnapshot>> = Vec::new();
        let mut prev_exports = Vec::new();

        let stamp_root = canon_root.clone();
        let ((rs_cfg, rs_tree), (ts_cfg, ts_tree)) = tokio::task::spawn_blocking(move || {
            (
                compute_rust_stamps(&stamp_root),
                compute_ts_stamps(&stamp_root),
            )
        })
        .await?;
        let empty_hash = blake3::hash(b"").to_hex().to_string();

        // 1. Rust semantic graph (in-memory for small/medium repos, incremental delta + SQLite subgraph for mega-repos)
        self.refresh_rust_semantic_index(
            &canon_root,
            &wt_id,
            &rs_cfg,
            &rs_tree,
            &empty_hash,
            symbols,
            paths,
            &mut snapshots,
            &mut prev_exports,
        )
        .await?;

        // 2. TypeScript/TSX semantic graph
        if ts_tree != empty_hash {
            let mem_hit = {
                let g = self.semantic_mem_cache.lock();
                g.get(&(wt_id.clone(), "typescript".to_string()))
                    .filter(|(c, t, _)| *c == ts_cfg && *t == ts_tree)
                    .map(|(_, _, snap)| Arc::clone(snap))
            };
            if let Some(cached) = mem_hit {
                snapshots.push(cached);
            } else {
                let header = self
                    .store
                    .semantic_snapshot_header(&wt_id, "typescript")
                    .await
                    .ok()
                    .flatten();
                let mut resolved_ts = false;

                if let Some((ref saved_cfg, ref saved_tree, total_items)) = header
                    && *saved_cfg == ts_cfg
                    && *saved_tree == ts_tree
                {
                    if total_items <= SEMANTIC_MEM_CACHE_MAX_ITEMS {
                        if let Some(cached) = self
                            .store
                            .load_semantic_index(&wt_id, "typescript", &ts_cfg, &ts_tree)
                            .await?
                        {
                            let arc = Arc::new(cached);
                            {
                                let mut g = self.semantic_mem_cache.lock();
                                if g.len() >= 16 {
                                    g.clear();
                                }
                                g.insert(
                                    (wt_id.clone(), "typescript".to_string()),
                                    (ts_cfg.clone(), ts_tree.clone(), Arc::clone(&arc)),
                                );
                            }
                            snapshots.push(arc);
                            resolved_ts = true;
                        }
                    } else if let Some(sub) = self
                        .store
                        .query_semantic_impact_subgraph(
                            &wt_id,
                            "typescript",
                            symbols.to_vec(),
                            paths.to_vec(),
                            Vec::new(),
                        )
                        .await?
                    {
                        snapshots.push(Arc::new(sub));
                        resolved_ts = true;
                    }
                }

                if !resolved_ts {
                    if header
                        .as_ref()
                        .is_some_and(|(_, _, total)| *total <= SEMANTIC_MEM_CACHE_MAX_ITEMS)
                    {
                        let prior = self
                            .store
                            .load_latest_semantic_exports(&wt_id, "typescript")
                            .await
                            .unwrap_or_default();
                        prev_exports.extend(prior);
                    }
                    let t_root2 = canon_root.clone();
                    let wt_id2 = wt_id.clone();
                    let fresh = tokio::task::spawn_blocking(move || {
                        index_typescript_worktree(&t_root2, &wt_id2)
                    })
                    .await??;
                    let total_fresh = fresh.edges.len() + fresh.exports.len();
                    let arc = Arc::new(fresh);
                    let _ = self
                        .store
                        .save_semantic_index_shared(Arc::clone(&arc))
                        .await;
                    if total_fresh <= SEMANTIC_MEM_CACHE_MAX_ITEMS {
                        let mut g = self.semantic_mem_cache.lock();
                        if g.len() >= 16 {
                            g.clear();
                        }
                        g.insert(
                            (wt_id.clone(), "typescript".to_string()),
                            (
                                arc.config_hash.clone(),
                                arc.tree_stamp.clone(),
                                Arc::clone(&arc),
                            ),
                        );
                        snapshots.push(arc);
                    } else {
                        self.semantic_mem_cache
                            .lock()
                            .remove(&(wt_id.clone(), "typescript".to_string()));
                        drop(arc);
                        if let Some(sub) = self
                            .store
                            .query_semantic_impact_subgraph(
                                &wt_id,
                                "typescript",
                                symbols.to_vec(),
                                paths.to_vec(),
                                Vec::new(),
                            )
                            .await?
                        {
                            snapshots.push(Arc::new(sub));
                        }
                    }
                }
            }
        }

        Ok((snapshots, prev_exports))
    }

    /// Combined impact surface analysis (`M3-04` + `M3-05`): merges 2-hop static callers,
    /// dynamic candidates, Git co-change coupling, signature diffs, optional intra-procedural
    /// backward slice, affected tests, suggested checks, redacted historical fix clues (<= 2,
    /// <= 120 chars each), and optional execution of affected checks via `olem_verify`.
    pub async fn impact(&self, req: ImpactRequest) -> Result<ImpactResponse> {
        let root = self.resolve_root(req.worktree_root.as_ref())?;
        let wt = discover_repo(&root);
        let (snapshots, prev_exports) = self
            .prepare_impact_semantic_inputs(&root, &req.symbols, &req.paths)
            .await?;

        let symbols_clone = req.symbols.clone();
        let paths_clone = req.paths.clone();
        let line_opt = req.line;
        let var_opt = req.var.clone();
        let root_clone = root.clone();

        let mut resp = tokio::task::spawn_blocking(move || {
            analyze_impact_shared(
                &root_clone,
                &snapshots,
                &prev_exports,
                &symbols_clone,
                &paths_clone,
                line_opt,
                var_opt.as_deref(),
            )
        })
        .await??;

        if let Some(ref mut sl) = resp.slice {
            let texts: Vec<&str> = sl.lines.iter().map(|l| l.text.as_str()).collect();
            let safe = olem_firewall::redact_line_texts(&texts);
            for (line, text) in sl.lines.iter_mut().zip(safe) {
                line.text = text;
            }
        }

        // Collect query symbols & files for M3-05 historical fix-clue recall
        let mut query_syms: BTreeSet<String> = req.symbols.iter().cloned().collect();
        let mut query_files: BTreeSet<String> = req.paths.iter().cloned().collect();
        if let Some(ref sl) = resp.slice {
            if let Some(ref sym) = sl.enclosing_symbol {
                query_syms.insert(sym.clone());
            }
            query_files.insert(sl.path.clone());
        }
        for e in resp.exact_edges.iter().chain(resp.inferred_edges.iter()) {
            query_syms.insert(e.to_symbol.clone());
            query_files.insert(e.to_file.clone());
        }

        let raw_hints = self
            .store
            .query_fix_clues(
                Some(wt.worktree_id.clone()),
                query_syms.into_iter().collect(),
                query_files.into_iter().collect(),
                req.error_hint.clone(),
                2,
            )
            .await
            .unwrap_or_default();

        // Defense-in-depth redaction + strict 120-char budget on every historical fix hint
        resp.historical_hints = raw_hints
            .into_iter()
            .take(2)
            .map(|h| HistoricalFixHint {
                symbol: h.symbol,
                error_sig: truncate_chars_engine(&redact_secrets(&h.error_sig).0, 80),
                hint: truncate_chars_engine(&redact_secrets(&h.hint).0, 120),
                match_basis: truncate_chars_engine(&redact_secrets(&h.match_basis).0, 120),
            })
            .collect();

        if req.run_checks {
            let mut changed: BTreeSet<String> = req.paths.iter().cloned().collect();
            for e in resp.exact_edges.iter().chain(resp.inferred_edges.iter()) {
                if !e.from_file.is_empty() && !e.from_file.ends_with(".sql") {
                    changed.insert(e.from_file.clone());
                }
            }
            let vreq = VerifyRequest {
                worktree_root: Some(root.clone()),
                scope: VerifyScope::Affected,
                changed_files: changed.into_iter().collect(),
                commands: vec![],
                expected_post_apply_hashes: Default::default(),
                ..Default::default()
            };
            if let Ok(vresp) = self.verify(vreq).await {
                resp.verify_report = Some(vresp);
            }
        }

        Ok(resp)
    }

    /// Indexes a worktree into the shared `ast_blobs(blake3_hash, grammar_id)` cache + per-worktree
    /// `branch_snapshots` overlay, warming the L0 cache and reporting exact reuse ratio (M2-06).
    /// Ensures AST cache keys and overlay hashes always derive from the exact bytes parsed!
    pub async fn index_worktree(&self, worktree_root: &Path) -> Result<WorktreeIndexStats> {
        let started = Instant::now();
        let validated_root = self.validate_worktree_root(worktree_root)?;
        let wt = discover_repo(&validated_root);
        let canon_root = wt.worktree_root.clone();
        let base_commit = git_head_commit(&canon_root);

        // Load previous overlay (or main worktree's overlay as base reference) to track deleted paths!
        let prev_overlay = match self.store.load_worktree_overlay(&wt.worktree_id).await? {
            Some(rec) => Some(rec),
            None => {
                self.store
                    .load_worktree_overlay(&self.repo.worktree_id)
                    .await?
            }
        };
        let baseline_paths: BTreeSet<String> = prev_overlay
            .map(|rec| {
                rec.entries
                    .into_iter()
                    .filter(|e| !e.is_deleted)
                    .map(|e| e.rel_path)
                    .collect()
            })
            .unwrap_or_default();

        // Walk current worktree files in blocking pool + compute blake3 hashes in parallel
        let root_for_walk = canon_root.clone();
        let scanned: Vec<(String, PathBuf, String, GrammarId)> =
            tokio::task::spawn_blocking(move || -> Result<Vec<_>> {
                let mut walker = WalkBuilder::new(&root_for_walk);
                configure_repo_walker(&mut walker, &root_for_walk, &root_for_walk);
                walker.filter_entry(|entry| {
                    let name = entry.file_name().to_string_lossy();
                    !matches!(
                        name.as_ref(),
                        ".git" | "target" | "node_modules" | ".agents" | ".claude" | ".olem-data"
                    )
                });
                let mut paths = Vec::new();
                for entry in walker.build().flatten() {
                    if entry.file_type().map(|ft| ft.is_file()).unwrap_or(false) {
                        let p = entry.into_path();
                        if !is_sensitive_path(&p) {
                            paths.push(p);
                        }
                    }
                }
                paths.sort();

                let hashed: Vec<_> = paths
                    .into_par_iter()
                    .filter_map(|p| {
                        let bytes = fs::read(&p).ok()?;
                        let hash = blake3::hash(&bytes).to_hex().to_string();
                        let rel = p
                            .strip_prefix(&root_for_walk)
                            .unwrap_or(&p)
                            .to_string_lossy()
                            .replace('\\', "/");
                        let grammar = GrammarId::from_path(&p);
                        Some((rel, p, hash, grammar))
                    })
                    .collect();
                Ok(hashed)
            })
            .await??;

        let parseable: Vec<_> = scanned
            .iter()
            .filter(|(_, _, _, g)| *g != GrammarId::PlainText)
            .cloned()
            .collect();

        let keys: Vec<(String, String)> = parseable
            .iter()
            .map(|(_, _, h, g)| (h.clone(), g.as_str().to_string()))
            .collect();
        // Lightweight index-only existence probe (no BLOB payload reads!)
        let existing_keys = self.store.ast_exists_batch(keys).await?;

        let mut cached_reused = 0usize;
        let mut misses = Vec::new();
        for item in &parseable {
            let key = (item.2.clone(), item.3.as_str().to_string());
            if existing_keys.contains(&key) {
                cached_reused += 1;
            } else {
                misses.push(item.clone());
            }
        }

        // Track authoritative `(hash, grammar)` per live relative path so concurrent saves/deletes
        // between Phase 1 and Phase 2 never store a new AST outline under an older hash!
        let mut live_map: BTreeMap<String, (String, GrammarId)> = scanned
            .iter()
            .map(|(rel, _, hash, g)| (rel.clone(), (hash.clone(), *g)))
            .collect();

        let mut newly_parsed = 0usize;
        if !misses.is_empty() {
            type ParsedAstOutcome = (String, Option<(String, GrammarId, Vec<u8>)>);
            let parsed_outcomes: Vec<ParsedAstOutcome> = tokio::task::spawn_blocking(move || {
                misses
                    .into_par_iter()
                    .map(|(rel, abs_p, _old_hash, grammar)| {
                        let parsed = (|| -> Option<(String, GrammarId, Vec<u8>)> {
                            let bytes = fs::read(&abs_p).ok()?;
                            let actual_hash = blake3::hash(&bytes).to_hex().to_string();
                            let decoded = DecodedFile::from_bytes(&bytes);
                            let outline = extract_outline(&rel, grammar, &decoded.text);
                            let blob = serde_json::to_vec(&outline).ok()?;
                            Some((actual_hash, grammar, blob))
                        })();
                        (rel, parsed)
                    })
                    .collect()
            })
            .await?;

            let mut new_blobs = Vec::with_capacity(parsed_outcomes.len());
            for (rel, outcome) in parsed_outcomes {
                match outcome {
                    Some((actual_hash, grammar, blob)) => {
                        newly_parsed += 1;
                        live_map.insert(rel, (actual_hash.clone(), grammar));
                        new_blobs.push((actual_hash, grammar.as_str().to_string(), blob));
                    }
                    None => {
                        // File was deleted or became unreadable mid-index; exclude from live overlay
                        live_map.remove(&rel);
                    }
                }
            }
            if !new_blobs.is_empty() {
                self.store.ast_put_batch(new_blobs).await?;
            }
        }

        let mut overlay_entries: Vec<OverlayFileEntry> = live_map
            .iter()
            .map(|(rel, (hash, g))| OverlayFileEntry {
                rel_path: rel.clone(),
                blake3_hash: hash.clone(),
                grammar_id: g.as_str().to_string(),
                is_deleted: false,
            })
            .collect();

        let mut deleted_masked = 0usize;
        for base_rel in &baseline_paths {
            if !live_map.contains_key(base_rel) {
                deleted_masked += 1;
                overlay_entries.push(OverlayFileEntry {
                    rel_path: base_rel.clone(),
                    blake3_hash: String::new(),
                    grammar_id: "deleted".to_string(),
                    is_deleted: true,
                });
            }
        }

        self.store
            .save_worktree_overlay(&wt.worktree_id, base_commit.clone(), overlay_entries)
            .await?;

        let max_unref = std::env::var("OLEM_AST_UNREFERENCED_CAP")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(DEFAULT_AST_UNREFERENCED_CAP);
        let ast_stats = self.store.ast_maintain(max_unref).await.unwrap_or_default();

        // Write warm L0 map cache + metadata stamp so subsequent `SessionStart` hooks execute in ~2 ms
        // AND immediately invalidate when files are edited in an external editor or branch changes!
        let root_for_l0 = canon_root.clone();
        let git_dir_for_l0 = wt.git_dir.clone();
        let l0_cache_path = wt.l0_cache_path();
        let l0_stamp_path = wt.l0_stamp_path();
        let _ = tokio::task::spawn_blocking(move || {
            let l0 = build_l0_map(
                &root_for_l0,
                olem_graph::map::DEFAULT_L0_MAX_BYTES,
                olem_graph::map::DEFAULT_L0_BUDGET_MS,
            );
            if let Some(parent) = l0_cache_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = fs::write(&l0_cache_path, l0.rendered);
            if let Some(stamp) = compute_worktree_l0_stamp(&root_for_l0, &git_dir_for_l0) {
                let _ = fs::write(&l0_stamp_path, stamp);
            }
        })
        .await;

        let total_live_files = live_map.len();
        let denom = cached_reused + newly_parsed;
        let reuse_ratio = if denom == 0 {
            1.0
        } else {
            cached_reused as f64 / denom as f64
        };

        Ok(WorktreeIndexStats {
            worktree_id: wt.worktree_id,
            base_commit,
            total_files: total_live_files,
            cached_reused,
            newly_parsed,
            deleted_masked,
            reuse_ratio,
            ast_cache_rows: ast_stats.total_rows,
            ast_cache_bytes: ast_stats.total_bytes,
            ast_gc_evicted: ast_stats.evicted_rows,
            duration_ms: started.elapsed().as_millis() as u64,
        })
    }

    /// Returns the active (non-deleted) indexed file list for a worktree from its overlay.
    pub async fn visible_indexed_files(&self, worktree_root: &Path) -> Result<Vec<String>> {
        let wt = discover_repo(worktree_root);
        let Some(rec) = self.store.load_worktree_overlay(&wt.worktree_id).await? else {
            return Ok(vec![]);
        };
        let mut out: Vec<String> = rec
            .entries
            .into_iter()
            .filter(|e| !e.is_deleted)
            .map(|e| e.rel_path)
            .collect();
        out.sort();
        Ok(out)
    }
}
