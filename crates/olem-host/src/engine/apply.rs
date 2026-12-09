use super::*;

impl OlemEngine {
    pub(super) fn is_op_verify_orphaned(&self, rec: &PersistedOpRecord) -> bool {
        if !rec.in_progress {
            return false;
        }
        let owner_alive = if rec.active_verify_instance == self.runtime_instance_id.as_ref() {
            true
        } else if rec.active_verify_pid == std::process::id() {
            !rec.active_verify_instance.is_empty()
                && is_live_engine_instance(&rec.active_verify_instance)
        } else {
            rec.active_verify_pid != 0 && olem_proto::is_pid_alive(rec.active_verify_pid)
        };
        !owner_alive
    }

    pub(super) fn apply_orphaned_op_interruption(rec: &mut PersistedOpRecord) {
        rec.in_progress = false;
        rec.state_seq = rec.state_seq.saturating_add(1);
        rec.active_verify_instance.clear();
        rec.active_verify_pid = 0;
        rec.verified_by_instance.clear();
        rec.verified_env_fingerprint.clear();
        rec.response.verify_status = VerifyStatus::InfraError;
        rec.response.verify_report = None;
        rec.response.error = Some(format!(
            "verification for op_id={} was interrupted because the executing process stopped before completion; committed edits remain on disk",
            rec.op_id
        ));
        rec.updated_at_secs = now_secs();
    }

    pub(super) fn reconcile_orphaned_op_record(&self, rec: &mut PersistedOpRecord) -> bool {
        if !self.is_op_verify_orphaned(rec) {
            return false;
        }
        Self::apply_orphaned_op_interruption(rec);
        true
    }

    pub(super) fn load_local_seed_op_record(&self, op_id: &str) -> Option<PersistedOpRecord> {
        let mem_rec = {
            let g = self.recent_ops.lock();
            g.by_id.get(op_id).cloned()
        };
        let tx_rec = read_tx_committed_record(&self.repo.tx_dir(), op_id);
        match (mem_rec, tx_rec) {
            (Some(m), Some(t)) => {
                if is_record_newer(&t, &m) {
                    Some(t)
                } else {
                    Some(m)
                }
            }
            (Some(m), None) => Some(m),
            (None, Some(t)) => Some(t),
            (None, None) => None,
        }
    }

    pub(super) async fn load_latest_op_record(&self, op_id: &str) -> Option<PersistedOpRecord> {
        let mem_rec = {
            let g = self.recent_ops.lock();
            g.by_id.get(op_id).cloned()
        };
        let tx_dir = self.repo.tx_dir();
        let tx_rec = read_tx_committed_record(&tx_dir, op_id);
        let db_rec = self
            .store
            .kv_get(format!("op:{op_id}"))
            .await
            .ok()
            .flatten()
            .and_then(|raw| serde_json::from_str::<PersistedOpRecord>(&raw).ok());

        let mut from_external = false;
        let mut best = mem_rec;
        if let Some(t) = tx_rec
            && best.as_ref().is_none_or(|curr| is_record_newer(&t, curr))
        {
            best = Some(t);
            from_external = true;
        }
        if let Some(d) = db_rec {
            let prefer_db = best.as_ref().is_none_or(|curr| {
                is_record_newer(&d, curr)
                    || (!curr.receipt_persisted
                        && (d.verify_attempt, d.state_seq) >= (curr.verify_attempt, curr.state_seq))
            });
            if prefer_db {
                // Never unlink `tx_dir` files during read-only lookups (`get_operation` can run
                // without `TxLock`); committed journal cleanup happens strictly on write/recovery paths.
                best = Some(d);
                from_external = true;
            }
        }
        if from_external && let Some(ref chosen) = best {
            let mut g = self.recent_ops.lock();
            g.upsert(chosen.clone());
        }
        best
    }

    pub(super) async fn write_op_record_to_sqlite(
        &self,
        rec: &PersistedOpRecord,
        fp_key: Option<&str>,
    ) -> Result<KvWriteOutcome> {
        let mut to_store = rec.clone();
        to_store.receipt_persisted = true;
        to_store.pending_persist_warning = None;
        let json_s = serde_json::to_string(&to_store)
            .map_err(|e| anyhow::anyhow!("failed to serialize operation recovery record: {e}"))?;
        let rec_attempt = to_store.verify_attempt;
        let rec_seq = to_store.state_seq;
        let op_id = to_store.op_id.clone();
        let fp_owned = fp_key.map(ToOwned::to_owned);
        let outcome = self
            .store
            .kv_mutate_immediate_try(format!("op:{op_id}"), move |current_raw| {
                if let Some(existing) = current_raw
                    .as_deref()
                    .and_then(|s| serde_json::from_str::<PersistedOpRecord>(s).ok())
                    && (existing.verify_attempt, existing.state_seq) >= (rec_attempt, rec_seq)
                {
                    return Ok(None);
                }
                let extra = if let Some(fk) = fp_owned {
                    vec![(fk, op_id)]
                } else {
                    vec![]
                };
                Ok(Some((json_s, extra)))
            })
            .await?;
        match outcome {
            KvMutateTryOutcome::Committed(_) => Ok(KvWriteOutcome::Written),
            KvMutateTryOutcome::DeferredBusy => Ok(KvWriteOutcome::DeferredBusy),
        }
    }

    pub(super) async fn write_op_record_preserving_newer_fp(
        &self,
        rec: &PersistedOpRecord,
        wt_worktree_id: &str,
    ) -> Result<KvWriteOutcome> {
        let fp_key = if rec.edits_fingerprint.is_empty() {
            None
        } else {
            let candidate_key = format!("op_fp:{wt_worktree_id}:{}", rec.edits_fingerprint);
            let mut write_fp = true;
            if let Ok(Some(other_oid)) = self.store.kv_get(candidate_key.clone()).await
                && other_oid != rec.op_id
                && let Ok(Some(raw)) = self.store.kv_get(format!("op:{other_oid}")).await
                && let Ok(other) = serde_json::from_str::<PersistedOpRecord>(&raw)
            {
                let canon_rec = fs::canonicalize(&rec.worktree_root)
                    .unwrap_or_else(|_| rec.worktree_root.clone());
                let rec_matches =
                    disk_matches_post_apply_hashes(&canon_rec, &rec.post_apply_hashes);
                let other_matches =
                    disk_matches_post_apply_hashes(&canon_rec, &other.post_apply_hashes);
                if !rec_matches && (other_matches || other.updated_at_secs > rec.updated_at_secs) {
                    write_fp = false;
                }
            }
            write_fp.then_some(candidate_key)
        };
        self.write_op_record_to_sqlite(rec, fp_key.as_deref()).await
    }

    pub(super) fn spawn_deferred_receipt_backfill(
        &self,
        op_id: String,
        wt_worktree_id: String,
        tx_dir: PathBuf,
    ) {
        let eng = self.clone();
        tokio::spawn(async move {
            let started = Instant::now();
            let deadline = started + Duration::from_secs(120);
            while Instant::now() < deadline {
                let wait_ms = if started.elapsed() < Duration::from_secs(10) {
                    35
                } else {
                    200
                };
                tokio::time::sleep(Duration::from_millis(wait_ms)).await;
                if eng.shutdown_flag.load(Ordering::Acquire) {
                    return;
                }
                let op_lock = eng.op_lock_for(&op_id);
                let _op_guard = op_lock.lock().await;
                let Some(mut seed) = eng.load_local_seed_op_record(&op_id) else {
                    return;
                };
                if seed.receipt_persisted {
                    return;
                }
                match eng
                    .write_op_record_preserving_newer_fp(&seed, &wt_worktree_id)
                    .await
                {
                    Ok(KvWriteOutcome::Written) => {
                        remove_tx_committed_artifacts(&tx_dir, &op_id);
                        seed.receipt_persisted = true;
                        seed.pending_persist_warning = None;
                        if let Ok(Some(raw)) = eng.store.kv_get(format!("op:{op_id}")).await
                            && let Ok(db_rec) = serde_json::from_str::<PersistedOpRecord>(&raw)
                        {
                            seed = db_rec;
                        }
                        let mut g = eng.recent_ops.lock();
                        g.upsert(seed);
                        return;
                    }
                    Ok(KvWriteOutcome::DeferredBusy) => continue,
                    Err(_) => return,
                }
            }
        });
    }

    /// Opportunistically backfills any previously deferred `committed-*.journal` records in
    /// `tx_dir` after a successful SQLite write (caller holds `TxLock`).
    pub(super) async fn flush_other_committed_records(&self, tx_dir: &Path, skip_op_id: &str) {
        let pending = list_tx_committed_records(tx_dir);
        for (path, mut rec) in pending {
            if rec.op_id == skip_op_id {
                continue;
            }
            let db_existing = self
                .store
                .kv_get(format!("op:{}", rec.op_id))
                .await
                .ok()
                .flatten()
                .and_then(|raw| serde_json::from_str::<PersistedOpRecord>(&raw).ok());
            if let Some(d) = db_existing
                && (d.verify_attempt, d.state_seq) >= (rec.verify_attempt, rec.state_seq)
            {
                let _ = fs::remove_file(&path);
                continue;
            }
            let wt_id = if rec.worktree_root == self.repo.worktree_root {
                self.repo.worktree_id.clone()
            } else {
                discover_repo_fast(&rec.worktree_root).worktree_id
            };
            match self.write_op_record_preserving_newer_fp(&rec, &wt_id).await {
                Ok(KvWriteOutcome::Written) => {
                    let _ = fs::remove_file(&path);
                    rec.receipt_persisted = true;
                    rec.pending_persist_warning = None;
                    let mut g = self.recent_ops.lock();
                    g.upsert(rec);
                }
                Ok(KvWriteOutcome::DeferredBusy) => break,
                Err(_) => {}
            }
        }
    }

    pub(super) async fn backfill_unpersisted_op_record(
        &self,
        rec: &mut PersistedOpRecord,
        wt_worktree_id: &str,
    ) {
        if rec.receipt_persisted {
            return;
        }
        let op_lock = self.op_lock_for(&rec.op_id);
        let _op_guard = op_lock.lock().await;
        match self
            .write_op_record_preserving_newer_fp(rec, wt_worktree_id)
            .await
        {
            Ok(KvWriteOutcome::Written) => {
                remove_tx_committed_artifacts(&self.repo.tx_dir(), &rec.op_id);
                rec.receipt_persisted = true;
                rec.pending_persist_warning = None;
            }
            Ok(KvWriteOutcome::DeferredBusy) => {
                rec.receipt_persisted = false;
                rec.pending_persist_warning = None;
            }
            Err(err) => {
                rec.receipt_persisted = false;
                rec.pending_persist_warning = Some(format!(
                    "edits committed durably on disk (op_id={}), but failed to persist recovery receipt in SQLite: {err}; file changes are already applied",
                    rec.op_id
                ));
            }
        }
        let mut g = self.recent_ops.lock();
        g.upsert(rec.clone());
    }

    pub(super) fn prepare_replayed_response(
        &self,
        mut rec: PersistedOpRecord,
        verify_requested: bool,
    ) -> (String, ApplyResponse, BTreeMap<String, String>, bool) {
        let _ = self.reconcile_orphaned_op_record(&mut rec);
        let mut resp = response_with_persist_warning(&rec);
        if verify_requested {
            let same_instance = !rec.verified_by_instance.is_empty()
                && rec.verified_by_instance == self.runtime_instance_id.as_ref();
            let same_env = !rec.verified_env_fingerprint.is_empty()
                && rec.verified_env_fingerprint == current_verify_env_fingerprint();
            if !same_instance || !same_env {
                // Keep the committed edit (`op_id` and `files` reused), but clear stale
                // verification from a previous daemon instance or altered environment so
                // the caller re-verifies under the current process environment.
                resp.verify_status = VerifyStatus::NotRequested;
                resp.verify_report = None;
                resp.error = rec.pending_persist_warning.clone();
            }
        }
        (rec.op_id, resp, rec.post_apply_hashes, true)
    }

    /// Commits edits durably under `TxLock` WITHOUT running inline verification, confirming commit
    /// via the unified transaction journal (`prepared-*.journal -> committed-*.journal` + dir sync)
    /// and indexing `op:<op_id>` + `op_fp:<wt_id>:<fp>` in SQLite.
    /// Returns `(op_id, response, post_apply_hashes, was_idempotent_replay)`.
    pub async fn apply_commit_only(
        &self,
        req: ApplyRequest,
    ) -> Result<(String, ApplyResponse, BTreeMap<String, String>, bool)> {
        self.apply_commit_only_inner(req, None, None).await
    }

    /// Like `apply_commit_only`, but allows the daemon socket handler to cancel a queued edit
    /// strictly BEFORE Phase 3/4 disk mutation starts if the client disconnects/times out.
    pub async fn apply_commit_only_cancellable(
        &self,
        req: ApplyRequest,
        cancel_state: Option<Arc<AtomicU8>>,
    ) -> Result<(String, ApplyResponse, BTreeMap<String, String>, bool)> {
        self.apply_commit_only_inner(req, None, cancel_state).await
    }

    /// Test-only deterministic fault injection at the three commit boundaries
    /// (file write, journal commit confirmation, and post-SQLite before journal unlink).
    #[doc(hidden)]
    pub async fn apply_commit_with_fault_boundary(
        &self,
        req: ApplyRequest,
        boundary: CommitFaultBoundary,
    ) -> Result<ApplyResponse> {
        let (_, resp, _, _) = self
            .apply_commit_only_inner(req, Some(boundary), None)
            .await?;
        Ok(resp)
    }

    pub(super) async fn apply_commit_only_inner(
        &self,
        req: ApplyRequest,
        fault_boundary: Option<CommitFaultBoundary>,
        cancel_state: Option<Arc<AtomicU8>>,
    ) -> Result<(String, ApplyResponse, BTreeMap<String, String>, bool)> {
        let check_not_cancelled = |cs: Option<&AtomicU8>| -> Result<()> {
            if cs.is_some_and(|s| s.load(Ordering::Acquire) == APPLY_CANCELLED) {
                anyhow::bail!("edit request cancelled because client disconnected before commit");
            }
            Ok(())
        };
        check_not_cancelled(cancel_state.as_deref())?;

        let root = self.resolve_root(req.worktree_root.as_ref())?;
        let canon_root = fs::canonicalize(&root).unwrap_or_else(|_| root.clone());
        let wt_repo = if canon_root == self.repo.worktree_root {
            self.repo.clone()
        } else {
            discover_repo_fast(&canon_root)
        };
        let tx_dir = wt_repo.tx_dir();
        let tx_lock_path = wt_repo.tx_lock_path();
        let explicit_op_id = req.op_id.clone().filter(|s| !s.trim().is_empty());
        let op_id = explicit_op_id.clone().unwrap_or_else(next_op_id);
        let edits_fingerprint = serde_json::to_vec(&req.edits)
            .map(|b| blake3::hash(&b).to_hex().to_string())
            .unwrap_or_default();
        let verify_requested = req.verify.is_some();
        let mut prepared = None;

        loop {
            let now = now_secs();
            // Serialize journal recovery, explicit `op_id` dedup, implicit candidate-hash dedup,
            // edit commit, and SQLite indexing under `tx_mutex` + OS `TxLock`.
            let _tx_guard = self.tx_mutex.lock().await;
            check_not_cancelled(cancel_state.as_deref())?;
            let lock_path_for_acquire = tx_lock_path.clone();
            let tx_dir_for_recover = tx_dir.clone();
            let cancel_for_lock = cancel_state.clone();
            let os_tx_lock = tokio::task::spawn_blocking(move || -> Result<TxLock> {
                let lock = TxLock::acquire_cancellable(
                    &lock_path_for_acquire,
                    TX_LOCK_TIMEOUT,
                    cancel_for_lock.as_deref(),
                )?;
                if cancel_for_lock
                    .as_deref()
                    .is_some_and(|s| s.load(Ordering::Acquire) == APPLY_CANCELLED)
                {
                    anyhow::bail!(
                        "edit request cancelled because client disconnected before commit"
                    );
                }
                // Roll back any uncommitted `prepared-*.journal` from a prior crashed process BEFORE
                // checking workspace file hashes for implicit idempotency.
                recover_pending_journals(&tx_dir_for_recover)?;
                Ok(lock)
            })
            .await??;

            // 1. Explicit `op_id` idempotency lookup inside the commit lock (bound to worktree + edits)
            if let Some(ref req_oid) = explicit_op_id {
                let hit = {
                    let op_lock = self.op_lock_for(req_oid);
                    let _op_guard = op_lock.lock().await;
                    self.load_latest_op_record(req_oid).await
                };
                if let Some(mut rec) = hit {
                    let rec_canon = fs::canonicalize(&rec.worktree_root)
                        .unwrap_or_else(|_| rec.worktree_root.clone());
                    let same_worktree = rec_canon == canon_root;
                    let same_edits = rec.edits_fingerprint == edits_fingerprint;
                    if !same_worktree || !same_edits {
                        let detail = if !same_worktree && !same_edits {
                            format!(
                                "op_id '{req_oid}' is already bound to worktree '{}' with a different edits payload; use a distinct op_id",
                                rec.worktree_root.display()
                            )
                        } else if !same_worktree {
                            format!(
                                "op_id '{req_oid}' is already bound to worktree '{}' (requested '{}'); use a distinct op_id",
                                rec.worktree_root.display(),
                                canon_root.display()
                            )
                        } else {
                            format!(
                                "op_id '{req_oid}' is already bound to a different edits payload; use a distinct op_id for new edits"
                            )
                        };
                        let conflict_resp = ApplyResponse {
                            op_id: Some(req_oid.clone()),
                            edit_status: EditStatus::AbortedConflict,
                            verify_status: if verify_requested {
                                VerifyStatus::SkippedEditAborted
                            } else {
                                VerifyStatus::NotRequested
                            },
                            files: vec![],
                            failed_files: vec![],
                            ast_diagnostics: vec![],
                            error: Some(detail),
                            verify_report: None,
                        };
                        drop(os_tx_lock);
                        return Ok((req_oid.clone(), conflict_resp, BTreeMap::new(), false));
                    }
                    check_not_cancelled(cancel_state.as_deref())?;
                    if let Some(ref cs) = cancel_state
                        && cs
                            .compare_exchange(
                                APPLY_CANCEL_ARMED,
                                APPLY_COMMIT_STARTED,
                                Ordering::AcqRel,
                                Ordering::Acquire,
                            )
                            .is_err()
                    {
                        anyhow::bail!(
                            "edit request cancelled because client disconnected before replay"
                        );
                    }
                    self.backfill_unpersisted_op_record(&mut rec, &wt_repo.worktree_id)
                        .await;
                    drop(os_tx_lock);
                    return Ok(self.prepare_replayed_response(rec, verify_requested));
                }
            }

            // 2. Implicit fingerprint idempotency lookup inside the commit lock:
            // verify current workspace file hashes for EVERY candidate; if an older candidate
            // (e.g. stale SQLite `op_fp:*` index) does not match disk, continue to subsequent sources
            // including pending `committed-*.journal` files in `tx_dir`.
            if explicit_op_id.is_none() && !edits_fingerprint.is_empty() {
                let candidate_valid = |rec: &PersistedOpRecord| -> bool {
                    let rec_canon = fs::canonicalize(&rec.worktree_root)
                        .unwrap_or_else(|_| rec.worktree_root.clone());
                    rec_canon == canon_root
                        && rec.edits_fingerprint == edits_fingerprint
                        && now.saturating_sub(rec.updated_at_secs) <= IDEMPOTENT_RETRY_WINDOW_SECS
                        && matches!(
                            rec.response.edit_status,
                            EditStatus::Committed | EditStatus::PartiallyCommitted
                        )
                        && disk_matches_post_apply_hashes(&canon_root, &rec.post_apply_hashes)
                };

                let mut matched_rec: Option<PersistedOpRecord> = None;

                // Source 1: in-memory `recent_ops` (newest first, checking disk hash per entry)
                let mem_match = {
                    let g = self.recent_ops.lock();
                    g.order
                        .iter()
                        .rev()
                        .filter_map(|id| g.by_id.get(id))
                        .find(|rec| candidate_valid(rec))
                        .cloned()
                };
                if let Some(mem_cand) = mem_match {
                    let refreshed = {
                        let op_lock = self.op_lock_for(&mem_cand.op_id);
                        let _op_guard = op_lock.lock().await;
                        self.load_latest_op_record(&mem_cand.op_id)
                            .await
                            .unwrap_or(mem_cand)
                    };
                    if candidate_valid(&refreshed) {
                        matched_rec = Some(refreshed);
                    }
                }

                // Source 2: worktree-scoped SQLite `op_fp:<worktree_id>:<fp>` index
                let mut checked_scoped_oid: Option<String> = None;
                if matched_rec.is_none() {
                    check_not_cancelled(cancel_state.as_deref())?;
                    let scoped_fp_key =
                        format!("op_fp:{}:{edits_fingerprint}", wt_repo.worktree_id);
                    if let Some(oid) = self.store.kv_get(scoped_fp_key).await.ok().flatten() {
                        let loaded = {
                            let op_lock = self.op_lock_for(&oid);
                            let _op_guard = op_lock.lock().await;
                            self.load_latest_op_record(&oid).await
                        };
                        checked_scoped_oid = Some(oid);
                        if let Some(rec) = loaded
                            && candidate_valid(&rec)
                        {
                            matched_rec = Some(rec);
                        }
                    }
                }

                // Source 3: legacy unscoped SQLite `op_fp:<fp>` index (if distinct `op_id`)
                if matched_rec.is_none() {
                    check_not_cancelled(cancel_state.as_deref())?;
                    if let Some(oid) = self
                        .store
                        .kv_get(format!("op_fp:{edits_fingerprint}"))
                        .await
                        .ok()
                        .flatten()
                        && checked_scoped_oid.as_deref() != Some(oid.as_str())
                    {
                        let loaded = {
                            let op_lock = self.op_lock_for(&oid);
                            let _op_guard = op_lock.lock().await;
                            self.load_latest_op_record(&oid).await
                        };
                        if let Some(rec) = loaded
                            && candidate_valid(&rec)
                        {
                            matched_rec = Some(rec);
                        }
                    }
                }

                // Source 4: pending durable committed journals (and legacy receipts) in `tx_dir`
                if matched_rec.is_none() {
                    matched_rec = find_tx_committed_record_by_fingerprint(
                        &tx_dir,
                        &canon_root,
                        &edits_fingerprint,
                        now,
                    );
                }

                if let Some(mut rec) = matched_rec {
                    check_not_cancelled(cancel_state.as_deref())?;
                    if let Some(ref cs) = cancel_state
                        && cs
                            .compare_exchange(
                                APPLY_CANCEL_ARMED,
                                APPLY_COMMIT_STARTED,
                                Ordering::AcqRel,
                                Ordering::Acquire,
                            )
                            .is_err()
                    {
                        anyhow::bail!(
                            "edit request cancelled because client disconnected before replay"
                        );
                    }
                    self.backfill_unpersisted_op_record(&mut rec, &wt_repo.worktree_id)
                        .await;
                    drop(os_tx_lock);
                    return Ok(self.prepare_replayed_response(rec, verify_requested));
                }
            }

            check_not_cancelled(cancel_state.as_deref())?;

            if prepared.is_none() {
                drop(os_tx_lock);
                drop(_tx_guard);
                let root_for_prepare = canon_root.clone();
                let mut req_for_prepare = req.clone();
                req_for_prepare.op_id = Some(op_id.clone());
                prepared = Some(
                    tokio::task::spawn_blocking(move || {
                        olem_edit::prepare_edits(&root_for_prepare, &req_for_prepare)
                    })
                    .await??,
                );
                check_not_cancelled(cancel_state.as_deref())?;
                continue;
            }
            let prepared = prepared.take().unwrap();
            let tx_dir_for_edit = tx_dir.clone();
            let commit_ts = now_secs();
            let commit_meta = TxCommitMeta {
                op_id: op_id.clone(),
                edits_fingerprint: edits_fingerprint.clone(),
                active_verify_instance: self.runtime_instance_id.to_string(),
                active_verify_pid: std::process::id(),
                updated_at_secs: commit_ts,
            };
            let cancel_for_edit = cancel_state.clone();
            let (outcome, os_tx_lock) = tokio::task::spawn_blocking(move || -> Result<_> {
                // Linearization point: atomically transition `ARMED -> COMMIT_STARTED` right before
                // preparing or staging any file on disk. If the client already disconnected (`CANCELLED`),
                // abort cleanly with zero workspace mutations and zero journals.
                if let Some(ref cs) = cancel_for_edit
                    && cs
                        .compare_exchange(
                            APPLY_CANCEL_ARMED,
                            APPLY_COMMIT_STARTED,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        )
                        .is_err()
                {
                    anyhow::bail!(
                        "edit request cancelled because client disconnected before disk write"
                    );
                }
                let rename_fault = |_: usize, rel: &str| -> Result<()> {
                    anyhow::bail!(
                        "injected interruption after file write '{rel}' before journal commit"
                    )
                };
                let commit_fault = |jpath: &Path| -> Result<()> {
                    anyhow::bail!(
                        "injected interruption after journal commit '{}' before SQLite write",
                        jpath.display()
                    )
                };
                let post_rename_hook: olem_edit::PostRenameHook<'_> = if fault_boundary
                    == Some(CommitFaultBoundary::AfterFileWriteBeforeJournalCommit)
                {
                    Some(&rename_fault)
                } else {
                    None
                };
                let post_commit_hook: olem_edit::PostCommitJournalHook<'_> = if fault_boundary
                    == Some(CommitFaultBoundary::AfterJournalCommitBeforeSqlite)
                {
                    Some(&commit_fault)
                } else {
                    None
                };
                let out = olem_edit::commit_prepared_edits_with_hooks(
                    prepared,
                    Some(&tx_dir_for_edit),
                    Some(&commit_meta),
                    post_rename_hook,
                    post_commit_hook,
                )?;
                Ok((out, os_tx_lock))
            })
            .await??;

            let mut resp = outcome.response;
            resp.op_id = Some(op_id.clone());
            let post_hashes = outcome.post_apply_hashes;

            if matches!(
                resp.edit_status,
                EditStatus::Committed | EditStatus::PartiallyCommitted
            ) {
                let _ = fs::remove_file(wt_repo.l0_cache_path());
                let _ = fs::remove_file(wt_repo.l0_stamp_path());
                invalidate_walk_cache_for_root(&canon_root);

                // Invalidate stale pre-edit hashes across sessions without fabricating fake read entries
                // for sessions that have not yet received the post-edit body text.
                self.invalidate_stale_read_hashes_on_apply(&canon_root, &post_hashes);

                let warm_root = canon_root.clone();

                let in_progress = resp.edit_status == EditStatus::Committed && req.verify.is_some();
                let mut rec = PersistedOpRecord {
                    op_id: op_id.clone(),
                    worktree_root: canon_root,
                    edits_fingerprint: edits_fingerprint.clone(),
                    post_apply_hashes: post_hashes.clone(),
                    in_progress,
                    verify_attempt: 0,
                    latest_verify_req_ns: 0,
                    state_seq: 1,
                    active_verify_instance: if in_progress {
                        self.runtime_instance_id.to_string()
                    } else {
                        String::new()
                    },
                    active_verify_pid: if in_progress { std::process::id() } else { 0 },
                    verified_by_instance: String::new(),
                    verified_env_fingerprint: String::new(),
                    response: resp.clone(),
                    updated_at_secs: commit_ts,
                    receipt_persisted: true,
                    pending_persist_warning: None,
                };
                let fp_key = (!edits_fingerprint.is_empty())
                    .then(|| format!("op_fp:{}:{edits_fingerprint}", wt_repo.worktree_id));
                let mut spawn_backfill = false;
                {
                    let op_lock = self.op_lock_for(&op_id);
                    let _op_guard = op_lock.lock().await;
                    // `committed-<hash>.journal` is ALREADY atomically renamed & dir-synced by
                    // `olem-edit` Phase 5 before returning `Committed`. Attempt a bounded fast SQLite
                    // write: when unlocked it finishes in ~0.3 ms; when another process holds the
                    // SQLite write lock it returns `DeferredBusy` after 15 ms so the caller still gets
                    // `Committed` + `op_id` immediately without timing out, leaving `committed-*.journal`
                    // on disk and scheduling transparent post-unlock backfill.
                    match self
                        .write_op_record_to_sqlite(&rec, fp_key.as_deref())
                        .await
                    {
                        Ok(KvWriteOutcome::Written) => {
                            if fault_boundary
                                == Some(CommitFaultBoundary::AfterSqliteBeforeJournalUnlink)
                            {
                                anyhow::bail!(
                                    "injected interruption after SQLite write before unlinking committed journal for op_id={op_id}"
                                );
                            }
                            remove_tx_committed_artifacts(&tx_dir, &op_id);
                            self.flush_other_committed_records(&tx_dir, &op_id).await;
                        }
                        Ok(KvWriteOutcome::DeferredBusy) => {
                            rec.receipt_persisted = false;
                            rec.pending_persist_warning = None;
                            spawn_backfill = true;
                        }
                        Err(persist_err) => {
                            let msg = format!(
                                "edits committed durably on disk (op_id={op_id}), but failed to persist recovery receipt in SQLite: {persist_err}; file changes are already applied"
                            );
                            rec.receipt_persisted = false;
                            rec.pending_persist_warning = Some(msg.clone());
                            resp.error = merge_optional_errors(resp.error.take(), Some(msg));
                        }
                    }
                    // Always retain committed edit state in memory even if SQLite write failed so
                    // same-process retries never duplicate the edit and can backfill the receipt.
                    let mut g = self.recent_ops.lock();
                    g.upsert(rec);
                }
                if spawn_backfill {
                    self.spawn_deferred_receipt_backfill(
                        op_id.clone(),
                        wt_repo.worktree_id.clone(),
                        tx_dir.clone(),
                    );
                } else if fault_boundary.is_none()
                    && std::env::var("OLEM_DISABLE_BG_WARMUP").ok().as_deref() != Some("1")
                    && resp.files.iter().any(|f| {
                        let p = f.path.as_str();
                        p.ends_with(".rs")
                            || p.ends_with("Cargo.toml")
                            || p.ends_with(".ts")
                            || p.ends_with(".tsx")
                            || p.ends_with(".mts")
                            || p.ends_with(".cts")
                            || p.ends_with(".js")
                            || p.ends_with(".jsx")
                            || p.ends_with("tsconfig.json")
                            || p.ends_with("package.json")
                    })
                {
                    let should_spawn = {
                        let mut g = self.semantic_warm_inflight.lock();
                        g.insert(warm_root.clone())
                    };
                    if should_spawn {
                        let eng = self.clone();
                        tokio::spawn(async move {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            if !eng.shutdown_flag.load(Ordering::Acquire) {
                                let _ = eng.ensure_semantic_snapshots_arc(&warm_root).await;
                            }
                            eng.semantic_warm_inflight.lock().remove(&warm_root);
                        });
                    }
                }
                record_apply_continuity(&wt_repo, &resp);
            }

            drop(os_tx_lock);
            drop(_tx_guard);

            return Ok((op_id, resp, post_hashes, false));
        }
    }

    /// Marks a committed operation as actively undergoing (re-)verification inside an atomic
    /// SQLite `BEGIN IMMEDIATE` transaction, making SQLite the sole authority for verification
    /// attempt allocation. On SQLite write failure, NO in-process attempt number is fabricated
    /// and shared `recent_ops` state is NOT mutated; the caller receives `Unpersisted(warning)`
    /// so it can still execute tests for the caller without touching `olem status --op`.
    pub async fn begin_op_verify(&self, op_id: &str) -> VerifyStartOutcome {
        let req_ns = next_verify_req_ns();
        let eng_for_seed = self.clone();
        let oid_for_seed = op_id.to_string();
        let instance_id = self.runtime_instance_id.to_string();
        let pid = std::process::id();
        let main_wt_root = self.repo.worktree_root.clone();
        let main_wt_id = self.repo.worktree_id.clone();
        let outcome_slot: Arc<Mutex<Option<(PersistedOpRecord, u64, bool)>>> =
            Arc::new(Mutex::new(None));
        let slot_for_tx = Arc::clone(&outcome_slot);

        let tx_res = self
            .store
            .kv_mutate_immediate(format!("op:{op_id}"), move |current_raw| {
                let seed_for_tx = eng_for_seed.load_local_seed_op_record(&oid_for_seed);
                let db_missing = current_raw.is_none();
                let db_rec = current_raw
                    .as_deref()
                    .and_then(|s| serde_json::from_str::<PersistedOpRecord>(s).ok());
                let mut rec = match (seed_for_tx, db_rec) {
                    (Some(s), Some(d)) => {
                        if is_record_newer(&d, &s)
                            || (!s.receipt_persisted
                                && (d.verify_attempt, d.state_seq)
                                    >= (s.verify_attempt, s.state_seq))
                        {
                            d
                        } else {
                            s
                        }
                    }
                    (None, Some(d)) => d,
                    (Some(s), None) => s,
                    (None, None) => return Ok(None),
                };
                if rec.verify_attempt > 0 && req_ns < rec.latest_verify_req_ns {
                    // A strictly newer verification request already acquired the SQLite write
                    // lock while this earlier request waited; supersede this caller.
                    *slot_for_tx.lock() = Some((rec, 0, true));
                    return Ok(None);
                }
                rec.verify_attempt = rec.verify_attempt.saturating_add(1);
                rec.latest_verify_req_ns = req_ns;
                rec.state_seq = rec.state_seq.saturating_add(1);
                let attempt = rec.verify_attempt;
                rec.in_progress = true;
                rec.active_verify_instance = instance_id;
                rec.active_verify_pid = pid;
                rec.verified_by_instance.clear();
                rec.verified_env_fingerprint.clear();
                rec.response.verify_status = VerifyStatus::NotRequested;
                rec.response.verify_report = None;
                rec.response.error = None;
                rec.updated_at_secs = now_secs();
                let extra = if db_missing && !rec.edits_fingerprint.is_empty() {
                    let wt_id = if rec.worktree_root == main_wt_root {
                        main_wt_id
                    } else {
                        discover_repo_fast(&rec.worktree_root).worktree_id
                    };
                    vec![(
                        format!("op_fp:{wt_id}:{}", rec.edits_fingerprint),
                        rec.op_id.clone(),
                    )]
                } else {
                    vec![]
                };
                let json_s = serde_json::to_string(&rec).map_err(|e| {
                    anyhow::anyhow!("failed to serialize operation recovery record: {e}")
                })?;
                *slot_for_tx.lock() = Some((rec, attempt, false));
                Ok(Some((json_s, extra)))
            })
            .await;

        let captured = outcome_slot.lock().take();
        match tx_res {
            Ok(Some(_)) => {
                let Some((mut rec, attempt, _)) = captured else {
                    return VerifyStartOutcome::NotFound;
                };
                remove_tx_committed_artifacts(&self.repo.tx_dir(), op_id);
                rec.receipt_persisted = true;
                rec.pending_persist_warning = None;
                let mut g = self.recent_ops.lock();
                g.upsert(rec);
                VerifyStartOutcome::Allocated(attempt)
            }
            Ok(None) => {
                if let Some((rec, 0, true)) = captured {
                    let mut g = self.recent_ops.lock();
                    g.upsert(rec);
                    VerifyStartOutcome::Superseded
                } else {
                    VerifyStartOutcome::NotFound
                }
            }
            Err(err) => VerifyStartOutcome::Unpersisted(format!(
                "failed to persist verification start state for op_id={op_id} in SQLite: {err}; verification result returned to caller only and excluded from `olem status --op`"
            )),
        }
    }

    /// Compatibility wrapper around `begin_op_verify`:
    /// - `Allocated(n)` -> `Some(n)` (`n >= 1`)
    /// - `Superseded` -> `Some(0)` (fenced token rejected by `record_op_verify_attempt`)
    /// - `NotFound | Unpersisted(_)` -> `None` (never fabricates a local attempt number).
    pub async fn mark_op_verify_started(&self, op_id: &str) -> Option<u64> {
        match self.begin_op_verify(op_id).await {
            VerifyStartOutcome::Allocated(n) => Some(n),
            VerifyStartOutcome::Superseded => Some(0),
            VerifyStartOutcome::NotFound | VerifyStartOutcome::Unpersisted(_) => None,
        }
    }

    /// Clears the pre-seeded `(verify_attempt == 0, state_seq == 1, in_progress == true)` state
    /// created by `apply_commit_only` when subsequent `begin_op_verify` failed to allocate an
    /// attempt in SQLite and the unpersisted verification run has now finished. Conditioned
    /// strictly on `(verify_attempt == 0, state_seq == 1, in_progress == true)` so any newer
    /// verification attempt or terminal status is never overwritten.
    pub async fn clear_unallocated_verify_in_progress(&self, op_id: &str) {
        let op_lock = self.op_lock_for(op_id);
        let _op_guard = op_lock.lock().await;

        let seed = self.load_local_seed_op_record(op_id);
        let mut cleared_seed: Option<PersistedOpRecord> = None;
        if let Some(mut rec) = seed
            && rec.verify_attempt == 0
            && rec.state_seq == 1
            && rec.in_progress
        {
            rec.in_progress = false;
            rec.state_seq = 2;
            rec.active_verify_instance.clear();
            rec.active_verify_pid = 0;
            rec.updated_at_secs = now_secs();
            rec.receipt_persisted = false;
            let mut g = self.recent_ops.lock();
            g.upsert(rec.clone());
            cleared_seed = Some(rec);
        }

        let main_wt_root = self.repo.worktree_root.clone();
        let main_wt_id = self.repo.worktree_id.clone();
        let seed_for_tx = cleared_seed.clone();
        let updated_slot: Arc<Mutex<Option<PersistedOpRecord>>> = Arc::new(Mutex::new(None));
        let slot_for_tx = Arc::clone(&updated_slot);

        let tx_res = self
            .store
            .kv_mutate_immediate_try(format!("op:{op_id}"), move |current_raw| {
                let db_missing = current_raw.is_none();
                let db_rec = current_raw
                    .as_deref()
                    .and_then(|s| serde_json::from_str::<PersistedOpRecord>(s).ok());
                let mut target = match db_rec {
                    Some(mut d) => {
                        if d.verify_attempt == 0 && d.state_seq == 1 && d.in_progress {
                            d.in_progress = false;
                            d.state_seq = 2;
                            d.active_verify_instance.clear();
                            d.active_verify_pid = 0;
                            d.updated_at_secs = now_secs();
                            d
                        } else {
                            *slot_for_tx.lock() = Some(d);
                            return Ok(None);
                        }
                    }
                    None => {
                        let Some(s) = seed_for_tx else {
                            return Ok(None);
                        };
                        s
                    }
                };
                target.receipt_persisted = true;
                target.pending_persist_warning = None;
                let extra = if db_missing && !target.edits_fingerprint.is_empty() {
                    let wt_id = if target.worktree_root == main_wt_root {
                        main_wt_id
                    } else {
                        discover_repo_fast(&target.worktree_root).worktree_id
                    };
                    vec![(
                        format!("op_fp:{wt_id}:{}", target.edits_fingerprint),
                        target.op_id.clone(),
                    )]
                } else {
                    vec![]
                };
                let json_s = serde_json::to_string(&target).map_err(|e| {
                    anyhow::anyhow!("failed to serialize operation recovery record: {e}")
                })?;
                *slot_for_tx.lock() = Some(target);
                Ok(Some((json_s, extra)))
            })
            .await;

        let captured = updated_slot.lock().take();
        match tx_res {
            Ok(KvMutateTryOutcome::Committed(Some(_))) => {
                remove_tx_committed_artifacts(&self.repo.tx_dir(), op_id);
                if let Some(persisted) = captured {
                    let mut g = self.recent_ops.lock();
                    g.upsert(persisted);
                }
            }
            Ok(KvMutateTryOutcome::Committed(None)) => {
                if let Some(existing_db) = captured {
                    remove_tx_committed_artifacts(&self.repo.tx_dir(), op_id);
                    let mut g = self.recent_ops.lock();
                    g.upsert(existing_db);
                }
            }
            Ok(KvMutateTryOutcome::DeferredBusy) => {
                if let Some(ref rec) = cleared_seed {
                    let wt_id = if rec.worktree_root == self.repo.worktree_root {
                        self.repo.worktree_id.clone()
                    } else {
                        discover_repo_fast(&rec.worktree_root).worktree_id
                    };
                    self.spawn_deferred_receipt_backfill(
                        op_id.to_string(),
                        wt_id,
                        self.repo.tx_dir(),
                    );
                }
            }
            Err(_) => {}
        }
    }

    /// Updates a recorded committed operation with its completed verification outcome inside an
    /// atomic SQLite `BEGIN IMMEDIATE` transaction, conditioned strictly on `attempt == rec.verify_attempt`
    /// (`attempt >= 1`). Unnumbered (`None`) or fenced (`Some(0)`) attempts are rejected immediately.
    /// Returns `Some(warning)` if persisting the final verification status to SQLite failed.
    pub async fn record_op_verify_attempt(
        &self,
        op_id: &str,
        attempt: Option<u64>,
        verify_status: VerifyStatus,
        verify_report: Option<VerifyResponse>,
        error: Option<String>,
    ) -> Option<String> {
        let attempt_num = attempt.filter(|&a| a > 0)?;
        let (persist_warn, fix_clue_ctx) = {
            let seed_rec = self.load_local_seed_op_record(op_id);
            let eng_for_seed = self.clone();
            let oid_for_seed = op_id.to_string();
            let instance_id = self.runtime_instance_id.to_string();
            let env_fp = current_verify_env_fingerprint();
            let main_wt_root = self.repo.worktree_root.clone();
            let main_wt_id = self.repo.worktree_id.clone();
            let report_for_tx = verify_report.clone();
            let error_for_tx = error.clone();
            type OutcomeSlotValue = (PersistedOpRecord, Vec<String>, PathBuf, bool);
            let outcome_slot: Arc<Mutex<Option<OutcomeSlotValue>>> = Arc::new(Mutex::new(None));
            let slot_for_tx = Arc::clone(&outcome_slot);

            let tx_res = self
                .store
                .kv_mutate_immediate(format!("op:{op_id}"), move |current_raw| {
                    let seed_for_tx = eng_for_seed.load_local_seed_op_record(&oid_for_seed);
                    let db_missing = current_raw.is_none();
                    let db_rec = current_raw
                        .as_deref()
                        .and_then(|s| serde_json::from_str::<PersistedOpRecord>(s).ok());
                    let mut rec = match (seed_for_tx, db_rec) {
                        (Some(s), Some(d)) => {
                            if is_record_newer(&d, &s)
                                || (!s.receipt_persisted
                                    && (d.verify_attempt, d.state_seq)
                                        >= (s.verify_attempt, s.state_seq))
                            {
                                d
                            } else {
                                s
                            }
                        }
                        (None, Some(d)) => d,
                        (Some(s), None) => s,
                        (None, None) => return Ok(None),
                    };
                    if rec.verify_attempt != attempt_num {
                        *slot_for_tx.lock() = Some((rec, vec![], PathBuf::new(), false));
                        return Ok(None);
                    }
                    if !rec.in_progress
                        && rec.receipt_persisted
                        && rec.response.verify_status == verify_status
                        && rec.response.verify_report.is_some()
                        && rec
                            .response
                            .verify_report
                            .as_ref()
                            .map(|r| (&r.input_snapshot_id, &r.plan_id))
                            == report_for_tx
                                .as_ref()
                                .map(|r| (&r.input_snapshot_id, &r.plan_id))
                    {
                        *slot_for_tx.lock() = Some((rec, vec![], PathBuf::new(), false));
                        return Ok(None);
                    }
                    let already_terminal = matches!(
                        rec.response.verify_status,
                        VerifyStatus::Passed
                            | VerifyStatus::Failed
                            | VerifyStatus::UncoveredZeroTests
                            | VerifyStatus::TaintedByConcurrentEdit
                    );
                    if already_terminal && verify_status == VerifyStatus::InfraError {
                        *slot_for_tx.lock() = Some((rec, vec![], PathBuf::new(), false));
                        return Ok(None);
                    }
                    let changed_files: Vec<String> =
                        rec.response.files.iter().map(|f| f.path.clone()).collect();
                    let wt_root = rec.worktree_root.clone();
                    let new_is_terminal = matches!(
                        verify_status,
                        VerifyStatus::Passed
                            | VerifyStatus::Failed
                            | VerifyStatus::UncoveredZeroTests
                            | VerifyStatus::TaintedByConcurrentEdit
                    );
                    rec.state_seq = rec.state_seq.saturating_add(1);
                    rec.in_progress = false;
                    rec.active_verify_instance.clear();
                    rec.active_verify_pid = 0;
                    if new_is_terminal {
                        rec.verified_by_instance = instance_id;
                        rec.verified_env_fingerprint = env_fp;
                    } else {
                        rec.verified_by_instance.clear();
                        rec.verified_env_fingerprint.clear();
                    }
                    rec.response.verify_status = verify_status;
                    rec.response.verify_report = report_for_tx;
                    rec.response.error = error_for_tx;
                    rec.updated_at_secs = now_secs();
                    let extra = if db_missing && !rec.edits_fingerprint.is_empty() {
                        let wt_id = if rec.worktree_root == main_wt_root {
                            main_wt_id
                        } else {
                            discover_repo_fast(&rec.worktree_root).worktree_id
                        };
                        vec![(
                            format!("op_fp:{wt_id}:{}", rec.edits_fingerprint),
                            rec.op_id.clone(),
                        )]
                    } else {
                        vec![]
                    };
                    let json_s = serde_json::to_string(&rec).map_err(|e| {
                        anyhow::anyhow!("failed to serialize operation recovery record: {e}")
                    })?;
                    *slot_for_tx.lock() = Some((rec, changed_files, wt_root, true));
                    Ok(Some((json_s, extra)))
                })
                .await;

            let captured = outcome_slot.lock().take();
            match tx_res {
                Ok(Some(_)) => {
                    let Some((mut rec, changed_files, wt_root, true)) = captured else {
                        return None;
                    };
                    remove_tx_committed_artifacts(&self.repo.tx_dir(), op_id);
                    rec.receipt_persisted = true;
                    rec.pending_persist_warning = None;
                    {
                        let mut g = self.recent_ops.lock();
                        g.upsert(rec);
                    }
                    (
                        None,
                        verify_report.map(|vresp| (wt_root, changed_files, vresp)),
                    )
                }
                Ok(None) => {
                    if let Some((latest_rec, _, _, false)) = captured
                        && latest_rec.receipt_persisted
                    {
                        let mut g = self.recent_ops.lock();
                        g.upsert(latest_rec);
                    }
                    return None;
                }
                Err(persist_err) => {
                    let fallback = if let Some((rec, changed_files, wt_root, true)) = captured {
                        Some((rec, changed_files, wt_root))
                    } else if captured.is_none() {
                        seed_rec.and_then(|mut rec| {
                            if rec.verify_attempt != attempt_num {
                                return None;
                            }
                            let changed_files: Vec<String> =
                                rec.response.files.iter().map(|f| f.path.clone()).collect();
                            let wt_root = rec.worktree_root.clone();
                            let new_is_terminal = matches!(
                                verify_status,
                                VerifyStatus::Passed
                                    | VerifyStatus::Failed
                                    | VerifyStatus::UncoveredZeroTests
                                    | VerifyStatus::TaintedByConcurrentEdit
                            );
                            rec.state_seq = rec.state_seq.saturating_add(1);
                            rec.in_progress = false;
                            rec.active_verify_instance.clear();
                            rec.active_verify_pid = 0;
                            if new_is_terminal {
                                rec.verified_by_instance = self.runtime_instance_id.to_string();
                                rec.verified_env_fingerprint = current_verify_env_fingerprint();
                            } else {
                                rec.verified_by_instance.clear();
                                rec.verified_env_fingerprint.clear();
                            }
                            rec.response.verify_status = verify_status;
                            rec.response.verify_report = verify_report.clone();
                            rec.response.error = error;
                            rec.updated_at_secs = now_secs();
                            Some((rec, changed_files, wt_root))
                        })
                    } else {
                        None
                    };
                    let (mut rec, changed_files, wt_root) = fallback?;
                    let status_label = verify_status_label(verify_status);
                    let warn = format!(
                        "verification completed (verify_status={status_label}) for op_id={op_id}, but failed to persist final verification status in SQLite: {persist_err}; verification result will not survive daemon restart"
                    );
                    rec.receipt_persisted = false;
                    rec.pending_persist_warning = Some(warn.clone());
                    {
                        let mut g = self.recent_ops.lock();
                        g.upsert(rec);
                    }
                    (
                        Some(warn),
                        verify_report.map(|vresp| (wt_root, changed_files, vresp)),
                    )
                }
            }
        };
        if let Some((wt_root, changed_files, vresp)) = fix_clue_ctx {
            self.record_verify_outcome_for_fix_clues(&wt_root, &changed_files, &vresp)
                .await;
        }
        persist_warn
    }

    /// Updates a recorded committed operation without an attempt token (always rejected now that
    /// SQLite attempt allocation is mandatory for shared verification state updates).
    pub async fn record_op_verify(
        &self,
        op_id: &str,
        verify_status: VerifyStatus,
        verify_report: Option<VerifyResponse>,
        error: Option<String>,
    ) {
        let _ = self
            .record_op_verify_attempt(op_id, None, verify_status, verify_report, error)
            .await;
    }

    /// Looks up a previously committed operation by `op_id` (refreshing in-memory cache from
    /// newer SQLite records written by direct-mode or other processes) and reconciles any
    /// orphaned `in_progress` verification using a conditional `BEGIN IMMEDIATE` update keyed
    /// by `(verify_attempt, active_verify_instance)` so a newer attempt can never be clobbered.
    pub async fn get_operation(&self, op_id: &str) -> Option<(bool, ApplyResponse)> {
        let mut rec = self.load_latest_op_record(op_id).await?;
        if !self.is_op_verify_orphaned(&rec) {
            if !rec.receipt_persisted
                && rec.verify_attempt == 0
                && !rec.in_progress
                && rec.response.verify_status == VerifyStatus::NotRequested
            {
                let op_lock = self.op_lock_for(op_id);
                let _op_guard = op_lock.lock().await;
                let wt_id = if rec.worktree_root == self.repo.worktree_root {
                    self.repo.worktree_id.clone()
                } else {
                    discover_repo_fast(&rec.worktree_root).worktree_id
                };
                if matches!(
                    self.write_op_record_preserving_newer_fp(&rec, &wt_id).await,
                    Ok(KvWriteOutcome::Written)
                ) {
                    remove_tx_committed_artifacts(&self.repo.tx_dir(), op_id);
                    rec.receipt_persisted = true;
                    rec.pending_persist_warning = None;
                    if let Ok(Some(raw)) = self.store.kv_get(format!("op:{op_id}")).await
                        && let Ok(db_rec) = serde_json::from_str::<PersistedOpRecord>(&raw)
                    {
                        rec = db_rec;
                    }
                    let mut g = self.recent_ops.lock();
                    g.upsert(rec.clone());
                }
            }
            return Some((rec.in_progress, response_with_persist_warning(&rec)));
        }

        let expected_attempt = rec.verify_attempt;
        let expected_instance = rec.active_verify_instance.clone();
        let seed_for_tx = rec.clone();
        let main_wt_root = self.repo.worktree_root.clone();
        let main_wt_id = self.repo.worktree_id.clone();
        let outcome_slot: Arc<Mutex<Option<(PersistedOpRecord, bool)>>> =
            Arc::new(Mutex::new(None));
        let slot_for_tx = Arc::clone(&outcome_slot);

        let tx_res = self
            .store
            .kv_mutate_immediate(format!("op:{op_id}"), move |current_raw| {
                let db_missing = current_raw.is_none();
                let db_rec = current_raw
                    .as_deref()
                    .and_then(|s| serde_json::from_str::<PersistedOpRecord>(s).ok());
                let mut cur = match db_rec {
                    Some(d) => {
                        if is_record_newer(&d, &seed_for_tx)
                            || (!seed_for_tx.receipt_persisted
                                && (d.verify_attempt, d.state_seq)
                                    >= (seed_for_tx.verify_attempt, seed_for_tx.state_seq))
                        {
                            d
                        } else {
                            seed_for_tx
                        }
                    }
                    None => seed_for_tx,
                };
                if !cur.in_progress
                    || cur.verify_attempt != expected_attempt
                    || cur.active_verify_instance != expected_instance
                {
                    *slot_for_tx.lock() = Some((cur, false));
                    return Ok(None);
                }
                Self::apply_orphaned_op_interruption(&mut cur);
                let extra = if db_missing && !cur.edits_fingerprint.is_empty() {
                    let wt_id = if cur.worktree_root == main_wt_root {
                        main_wt_id
                    } else {
                        discover_repo_fast(&cur.worktree_root).worktree_id
                    };
                    vec![(
                        format!("op_fp:{wt_id}:{}", cur.edits_fingerprint),
                        cur.op_id.clone(),
                    )]
                } else {
                    vec![]
                };
                let json_s = serde_json::to_string(&cur).map_err(|e| {
                    anyhow::anyhow!("failed to serialize operation recovery record: {e}")
                })?;
                *slot_for_tx.lock() = Some((cur, true));
                Ok(Some((json_s, extra)))
            })
            .await;

        let captured = outcome_slot.lock().take();
        match tx_res {
            Ok(Some(_)) => {
                if let Some((mut updated, true)) = captured {
                    updated.receipt_persisted = true;
                    updated.pending_persist_warning = None;
                    rec = updated;
                }
            }
            Ok(None) => {
                if let Some((latest, false)) = captured {
                    rec = latest;
                }
            }
            Err(err) => {
                Self::apply_orphaned_op_interruption(&mut rec);
                rec.receipt_persisted = false;
                rec.pending_persist_warning = Some(format!(
                    "verification for op_id={op_id} was marked interrupted, but failed to persist status in SQLite: {err}"
                ));
            }
        }
        let mut g = self.recent_ops.lock();
        g.upsert(rec.clone());
        Some((rec.in_progress, response_with_persist_warning(&rec)))
    }

    pub async fn apply(&self, req: ApplyRequest) -> Result<ApplyResponse> {
        self.apply_cancellable(req, None).await
    }

    pub async fn apply_cancellable(
        &self,
        req: ApplyRequest,
        cancel_state: Option<Arc<AtomicU8>>,
    ) -> Result<ApplyResponse> {
        let root = self.resolve_root(req.worktree_root.as_ref())?;
        let wt_repo = discover_repo(&root);
        let verify_scope = req.verify;

        let (op_id, mut resp, post_apply_hashes, was_reused) = self
            .apply_commit_only_cancellable(req, cancel_state)
            .await?;
        let commit_warning = resp.error.clone();

        let (current_input_snapshot_id, current_plan_id) = if resp.edit_status
            == EditStatus::Committed
            && was_reused
            && verify_scope.is_some_and(|scope| {
                verify_status_and_scope_reusable(
                    resp.verify_status,
                    resp.verify_report.as_ref(),
                    scope,
                )
            }) {
            let scope = verify_scope.unwrap();
            let prev_snap_id = resp
                .verify_report
                .as_ref()
                .map(|r| r.input_snapshot_id.clone())
                .unwrap_or_default();
            let snap_root = root.clone();
            let expected_keys: Vec<String> = post_apply_hashes.keys().cloned().collect();
            let changed_files: Vec<String> = resp.files.iter().map(|f| f.path.clone()).collect();
            tokio::task::spawn_blocking(move || {
                let snap = olem_verify::compute_input_snapshot_id(&snap_root, &expected_keys).ok();
                let plan_id = if snap.as_deref() == Some(prev_snap_id.as_str()) {
                    let plan_req = VerifyRequest {
                        worktree_root: Some(snap_root.clone()),
                        scope,
                        changed_files,
                        commands: vec![],
                        ..Default::default()
                    };
                    olem_verify::compute_verify_plan_id(&snap_root, &snap_root, &plan_req)
                } else {
                    None
                };
                (snap, plan_id)
            })
            .await
            .unwrap_or((None, None))
        } else {
            (None, None)
        };

        let should_run_verify = resp.edit_status == EditStatus::Committed
            && verify_scope.is_some_and(|scope| {
                !was_reused
                    || !verify_satisfies_requested_scope(
                        resp.verify_status,
                        resp.verify_report.as_ref(),
                        scope,
                        current_input_snapshot_id.as_deref(),
                        current_plan_id.as_deref(),
                    )
            });

        if should_run_verify {
            let (verify_attempt, start_warn) = match self.begin_op_verify(&op_id).await {
                VerifyStartOutcome::Allocated(n) => (Some(n), None),
                VerifyStartOutcome::Unpersisted(w) => (None, Some(w)),
                VerifyStartOutcome::Superseded | VerifyStartOutcome::NotFound => (None, None),
            };
            let scope = verify_scope.unwrap();
            let changed_files: Vec<String> = resp.files.iter().map(|f| f.path.clone()).collect();
            let vreq = VerifyRequest {
                worktree_root: Some(root.clone()),
                scope,
                changed_files,
                commands: vec![],
                expected_post_apply_hashes: post_apply_hashes,
                ..Default::default()
            };
            // CRITICAL: Edits are ALREADY durably committed on disk — never propagate `Err`
            // via `?` if verification infrastructure fails! Preserve `Committed` + `op_id` + file summaries.
            let pure_verify_error = match olem_verify::run_verify(&root, &vreq, Some(&self.store))
                .await
            {
                Ok(vresp) => {
                    resp.verify_status = if vresp.tainted_by_concurrent_edit {
                        VerifyStatus::TaintedByConcurrentEdit
                    } else if vresp.passed {
                        VerifyStatus::Passed
                    } else if vresp.zero_tests_executed {
                        VerifyStatus::UncoveredZeroTests
                    } else {
                        VerifyStatus::Failed
                    };
                    resp.verify_report = Some(vresp);
                    None
                }
                Err(verify_err) => {
                    resp.verify_status = VerifyStatus::InfraError;
                    resp.verify_report = None;
                    Some(format!(
                        "edits committed durably on disk (op_id={op_id}), but inline verification failed to execute: {verify_err}; re-run olem_verify without re-applying edits"
                    ))
                }
            };
            let persist_warn = if let Some(att) = verify_attempt {
                self.record_op_verify_attempt(
                    &op_id,
                    Some(att),
                    resp.verify_status,
                    resp.verify_report.clone(),
                    pure_verify_error.clone(),
                )
                .await
            } else {
                if start_warn.is_some() {
                    self.clear_unallocated_verify_in_progress(&op_id).await;
                }
                start_warn
            };
            resp.error = merge_optional_errors(
                pure_verify_error,
                merge_optional_errors(commit_warning, persist_warn),
            );
            record_apply_continuity(&wt_repo, &resp);
        }

        Ok(resp)
    }
}

#[cfg(test)]
mod preparation_tests {
    use super::*;
    use olem_proto::FileEdit;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::thread;
    use tempfile::tempdir;

    fn gated_sidecar(
        root: &Path,
    ) -> (
        tokio::sync::oneshot::Receiver<serde_json::Value>,
        mpsc::Sender<()>,
        thread::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = listener.local_addr().unwrap();
        fs::create_dir_all(root.join(".olem")).unwrap();
        fs::write(
            root.join(".olem/config.toml"),
            format!("[sidecar]\nendpoint = \"http://{endpoint}\"\ntimeout_ms = 10000\n"),
        )
        .unwrap();
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut raw = Vec::new();
            let payload = loop {
                let mut buf = [0; 4096];
                let n = stream.read(&mut buf).unwrap();
                assert_ne!(n, 0);
                raw.extend_from_slice(&buf[..n]);
                if let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    let header = std::str::from_utf8(&raw[..end]).unwrap();
                    let length: usize = header
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse().unwrap())
                        })
                        .unwrap();
                    if raw.len() >= end + 4 + length {
                        break serde_json::from_slice::<serde_json::Value>(
                            &raw[end + 4..end + 4 + length],
                        )
                        .unwrap();
                    }
                }
            };
            let _ = seen_tx.send(payload);
            let _ = release_rx.recv_timeout(Duration::from_secs(5));
            let body =
                serde_json::json!({"choices": [{"message": {"content": "merged\n"}}]}).to_string();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes());
        });
        (seen_rx, release_tx, worker)
    }

    fn draft_request() -> ApplyRequest {
        ApplyRequest {
            edits: vec![FileEdit::FastApplyDraft {
                path: "draft.txt".into(),
                draft: "merge".into(),
            }],
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn slow_sidecar_releases_both_commit_locks_and_rejects_stale_text() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join("draft.txt"), "original\n").unwrap();
        let (seen, release, server) = gated_sidecar(root);
        let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();
        let other = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();
        let pending_engine = engine.clone();
        let pending =
            tokio::spawn(async move { pending_engine.apply_commit_only(draft_request()).await });
        tokio::time::timeout(Duration::from_secs(3), seen)
            .await
            .unwrap()
            .unwrap();
        let unrelated = tokio::time::timeout(Duration::from_secs(2), async {
            for (eng, path) in [(&engine, "same-engine.txt"), (&other, "other-engine.txt")] {
                let (_, response, _, _) = eng
                    .apply_commit_only(ApplyRequest {
                        edits: vec![FileEdit::CreateFile {
                            path: path.into(),
                            create: "independent\n".into(),
                            overwrite: false,
                        }],
                        ..Default::default()
                    })
                    .await
                    .unwrap();
                assert_eq!(response.edit_status, EditStatus::Committed);
            }
        })
        .await;
        fs::write(root.join("draft.txt"), "external change\n").unwrap();
        release.send(()).unwrap();
        let (_, response, _, _) = pending.await.unwrap().unwrap();
        server.join().unwrap();
        assert!(unrelated.is_ok(), "sidecar held a commit lock");
        assert_eq!(response.edit_status, EditStatus::AbortedConflict);
        assert_eq!(
            fs::read_to_string(root.join("draft.txt")).unwrap(),
            "external change\n"
        );
        engine.shutdown().await;
        other.shutdown().await;
    }

    #[tokio::test]
    async fn draft_preparation_stays_cancellable_without_creating_journals() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join("draft.txt"), "original\n").unwrap();
        let (seen, release, server) = gated_sidecar(root);
        let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();
        let state = Arc::new(AtomicU8::new(APPLY_CANCEL_ARMED));
        let task_state = state.clone();
        let pending_engine = engine.clone();
        let pending = tokio::spawn(async move {
            pending_engine
                .apply_commit_only_cancellable(draft_request(), Some(task_state))
                .await
        });
        tokio::time::timeout(Duration::from_secs(3), seen)
            .await
            .unwrap()
            .unwrap();
        let cancelled = state.compare_exchange(
            APPLY_CANCEL_ARMED,
            APPLY_CANCELLED,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        release.send(()).unwrap();
        let result = pending.await.unwrap();
        server.join().unwrap();
        assert!(cancelled.is_ok());
        assert!(result.unwrap_err().to_string().contains("cancelled"));
        assert_eq!(
            fs::read_to_string(root.join("draft.txt")).unwrap(),
            "original\n"
        );
        assert!(
            fs::read_dir(engine.repo.tx_dir())
                .map(|entries| entries
                    .flatten()
                    .all(|e| e.path().extension().is_none_or(|x| x != "journal")))
                .unwrap_or(true)
        );
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn inference_rechecks_explicit_and_implicit_replay_before_commit() {
        for explicit in [false, true] {
            let dir = tempdir().unwrap();
            let root = dir.path();
            fs::write(root.join("draft.txt"), "original\n").unwrap();
            let (seen, release, server) = gated_sidecar(root);
            let engine = OlemEngine::open_with_db(root, root.join("olem.db")).unwrap();
            let mut req = draft_request();
            req.op_id = explicit.then(|| "same-op".into());
            let task_req = req.clone();
            let pending_engine = engine.clone();
            let pending =
                tokio::spawn(async move { pending_engine.apply_commit_only(task_req).await });
            tokio::time::timeout(Duration::from_secs(3), seen)
                .await
                .unwrap()
                .unwrap();
            let fingerprint = blake3::hash(&serde_json::to_vec(&req.edits).unwrap())
                .to_hex()
                .to_string();
            let meta = TxCommitMeta {
                op_id: "same-op".into(),
                edits_fingerprint: fingerprint,
                active_verify_instance: String::new(),
                active_verify_pid: 0,
                updated_at_secs: now_secs(),
            };
            let _guard = engine.tx_mutex.lock().await;
            let lock =
                TxLock::acquire_cancellable(engine.repo.tx_lock_path(), TX_LOCK_TIMEOUT, None)
                    .unwrap();
            olem_edit::apply_edits_with_tx_receipt_and_hooks(
                root,
                Some(&engine.repo.tx_dir()),
                &ApplyRequest {
                    edits: vec![FileEdit::CreateFile {
                        path: "draft.txt".into(),
                        create: "other committed result\n".into(),
                        overwrite: true,
                    }],
                    ..Default::default()
                },
                Some(&meta),
                None,
                None,
            )
            .unwrap();
            drop(lock);
            drop(_guard);
            release.send(()).unwrap();
            let (op_id, response, _, replayed) = pending.await.unwrap().unwrap();
            server.join().unwrap();
            assert!(replayed);
            assert_eq!(op_id, "same-op");
            assert_eq!(response.edit_status, EditStatus::Committed);
            assert_eq!(
                fs::read_to_string(root.join("draft.txt")).unwrap(),
                "other committed result\n"
            );
            engine.shutdown().await;
        }
    }
}
