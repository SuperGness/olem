use super::*;

const SEMANTIC_WARMUP_SUFFIXES: &[&str] = &[
    ".rs",
    "Cargo.toml",
    ".ts",
    ".tsx",
    ".mts",
    ".cts",
    ".js",
    ".jsx",
    "tsconfig.json",
    "package.json",
];

fn parse_op_rec(op_id: &str, raw: Option<&str>) -> Result<Option<PersistedOpRecord>> {
    let Some(raw) = raw else { return Ok(None) };
    let record: PersistedOpRecord = serde_json::from_str(raw).map_err(|err| {
        anyhow::anyhow!("failed to decode SQLite operation receipt for op_id={op_id}: {err}")
    })?;
    anyhow::ensure!(
        record.op_id == op_id,
        "SQLite operation receipt mismatch for op_id={op_id}, found {}",
        record.op_id
    );
    Ok(Some(record))
}

fn prefer_db_record(db: &PersistedOpRecord, seed: &PersistedOpRecord) -> bool {
    is_record_newer(db, seed)
        || (!seed.receipt_persisted
            && (db.verify_attempt, db.state_seq) >= (seed.verify_attempt, seed.state_seq))
}

fn merge_seed_and_db(
    op_id: &str,
    seed: Option<PersistedOpRecord>,
    current_raw: Option<&str>,
) -> Result<Option<PersistedOpRecord>> {
    let database = parse_op_rec(op_id, current_raw)?;
    Ok(match (seed, database) {
        (Some(local), Some(stored)) if prefer_db_record(&stored, &local) => Some(stored),
        (local, stored) => local.or(stored),
    })
}

fn is_terminal_verify_status(status: VerifyStatus) -> bool {
    matches!(
        status,
        VerifyStatus::Passed
            | VerifyStatus::Failed
            | VerifyStatus::UncoveredZeroTests
            | VerifyStatus::TaintedByConcurrentEdit
    )
}

fn clear_active_verify_owner(rec: &mut PersistedOpRecord) {
    rec.in_progress = false;
    rec.active_verify_instance.clear();
    rec.active_verify_pid = 0;
    rec.active_verify_proc_start = None;
}

fn apply_verify_result_to_record(
    rec: &mut PersistedOpRecord,
    verify_status: VerifyStatus,
    verify_report: Option<VerifyResponse>,
    error: Option<String>,
    instance_id: String,
    env_fp: String,
) {
    rec.state_seq = rec.state_seq.saturating_add(1);
    clear_active_verify_owner(rec);
    if is_terminal_verify_status(verify_status) {
        rec.verified_by_instance = instance_id;
        rec.verified_env_fingerprint = env_fp;
    } else {
        rec.verified_by_instance.clear();
        rec.verified_env_fingerprint.clear();
    }
    rec.response.verify_status = verify_status;
    rec.response.verify_report = verify_report;
    rec.response.error = error;
    rec.updated_at_secs = now_secs();
}

fn serialize_op_with_fp(
    rec: &PersistedOpRecord,
    db_missing: bool,
    main_wt_root: &Path,
    main_wt_id: &str,
) -> Result<(String, Vec<(String, String)>)> {
    let extra = if db_missing && !rec.edits_fingerprint.is_empty() {
        let wt_id = if rec.worktree_root == main_wt_root {
            main_wt_id.to_string()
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
    let json = serde_json::to_string(rec)
        .map_err(|e| anyhow::anyhow!("failed to serialize operation recovery record: {e}"))?;
    Ok((json, extra))
}

fn check_apply_not_cancelled(cs: Option<&AtomicU8>) -> Result<()> {
    if cs.is_some_and(|s| s.load(Ordering::Acquire) == APPLY_CANCELLED) {
        anyhow::bail!("edit request cancelled because client disconnected before commit");
    }
    Ok(())
}

fn enter_apply_commit_phase(cs: Option<&AtomicU8>, phase: &str) -> Result<()> {
    if let Some(s) = cs
        && s.compare_exchange(
            APPLY_CANCEL_ARMED,
            APPLY_COMMIT_STARTED,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_err()
    {
        anyhow::bail!("edit request cancelled because client disconnected before {phase}");
    }
    Ok(())
}

impl OlemEngine {
    fn worktree_id_for(&self, wt_root: &Path) -> String {
        if wt_root == self.repo.worktree_root {
            self.repo.worktree_id.clone()
        } else {
            discover_repo_fast(wt_root).worktree_id
        }
    }

    async fn load_latest_op_locked(&self, op_id: &str) -> Result<Option<PersistedOpRecord>> {
        let op_lock = self.op_lock_for(op_id);
        let _guard = op_lock.lock().await;
        self.load_latest_op_record(op_id).await
    }

    pub(super) fn is_op_verify_orphaned(&self, rec: &PersistedOpRecord) -> bool {
        if !rec.in_progress {
            return false;
        }
        let owner_alive = if rec.active_verify_instance == self.runtime_instance_id.as_ref() {
            true
        } else if rec.active_verify_pid == std::process::id() {
            !rec.active_verify_instance.is_empty()
                && is_live_engine_instance(&rec.active_verify_instance)
        } else if let Some(start_token) = rec.active_verify_proc_start {
            rec.active_verify_pid != 0
                && olem_proto::is_same_process_alive(olem_proto::ProcessIdentity {
                    pid: rec.active_verify_pid,
                    start_token,
                })
        } else {
            rec.active_verify_pid != 0 && olem_proto::is_pid_alive(rec.active_verify_pid)
        };
        !owner_alive
    }

    pub(super) fn apply_orphaned_op_interruption(rec: &mut PersistedOpRecord) {
        rec.state_seq = rec.state_seq.saturating_add(1);
        clear_active_verify_owner(rec);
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

    pub(super) fn load_local_seed_op_record(
        &self,
        op_id: &str,
    ) -> Result<Option<PersistedOpRecord>> {
        let mem_rec = self.recent_ops.lock().by_id.get(op_id).cloned();
        let tx_rec = read_tx_committed_record(&self.repo.tx_dir(), op_id)?;
        Ok(match (mem_rec, tx_rec) {
            (Some(m), Some(t)) => Some(if is_record_newer(&t, &m) { t } else { m }),
            (Some(m), None) => Some(m),
            (None, Some(t)) => Some(t),
            (None, None) => None,
        })
    }

    async fn read_sqlite_op_record(&self, op_id: &str) -> Result<Option<PersistedOpRecord>> {
        let raw = self
            .store
            .kv_get(format!("op:{op_id}"))
            .await
            .map_err(|err| {
                anyhow::anyhow!("failed to read SQLite operation receipt for op_id={op_id}: {err}")
            })?;
        parse_op_rec(op_id, raw.as_deref())
    }

    async fn read_sqlite_fingerprint(&self, key: &str, op_id: &str) -> Result<Option<String>> {
        self.store.kv_get(key).await.map_err(|err| {
            anyhow::anyhow!(
                "failed to read SQLite edit fingerprint index '{key}' for op_id={op_id}: {err}"
            )
        })
    }

    async fn load_latest_op_record(&self, op_id: &str) -> Result<Option<PersistedOpRecord>> {
        self.ensure_legacy_sqlite_ops_migrated(false).await;
        let mem_rec = self.recent_ops.lock().by_id.get(op_id).cloned();
        // Backfill may unlink the journal after storing its receipt in SQLite.
        let mut tx_rec = read_tx_committed_record(&self.repo.tx_dir(), op_id)?;
        if let Some((_, legacy_tx_dir)) = self.repo.existing_legacy_in_tree_tx_paths()
            && let Some(leg) = read_tx_committed_record(&legacy_tx_dir, op_id)?
            && tx_rec.as_ref().is_none_or(|curr| is_record_newer(&leg, curr))
        {
            tx_rec = Some(leg);
        }
        let db_rec = self.read_sqlite_op_record(op_id).await?;

        let mut from_external = false;
        let mut best = mem_rec;
        if let Some(t) = tx_rec
            && best.as_ref().is_none_or(|curr| is_record_newer(&t, curr))
        {
            best = Some(t);
            from_external = true;
        }
        if let Some(d) = db_rec
            && best.as_ref().is_none_or(|curr| prefer_db_record(&d, curr))
        {
            best = Some(d);
            from_external = true;
        }
        if from_external && let Some(ref chosen) = best {
            self.recent_ops.lock().upsert(chosen.clone());
        }
        Ok(best)
    }

    async fn write_op_record_to_sqlite(
        &self,
        rec: &PersistedOpRecord,
        fp_key: Option<&str>,
    ) -> Result<KvWriteOutcome> {
        let mut to_store = rec.clone();
        to_store.receipt_persisted = true;
        to_store.pending_persist_warning = None;
        let json_s = serde_json::to_string(&to_store)
            .map_err(|e| anyhow::anyhow!("failed to serialize operation recovery record: {e}"))?;
        let (rec_attempt, rec_seq, op_id) =
            (to_store.verify_attempt, to_store.state_seq, to_store.op_id);
        let fp_owned = fp_key.map(ToOwned::to_owned);
        let outcome = self
            .store
            .kv_mutate_immediate_try(format!("op:{op_id}"), move |current_raw| {
                if let Some(existing) = parse_op_rec(&op_id, current_raw.as_deref())?
                    && (existing.verify_attempt, existing.state_seq) >= (rec_attempt, rec_seq)
                {
                    return Ok(None);
                }
                let extra = fp_owned.map(|fk| vec![(fk, op_id)]).unwrap_or_default();
                Ok(Some((json_s, extra)))
            })
            .await?;
        Ok(match outcome {
            KvMutateTryOutcome::Committed(_) => KvWriteOutcome::Written,
            KvMutateTryOutcome::DeferredBusy => KvWriteOutcome::DeferredBusy,
        })
    }

    async fn write_op_record_preserving_newer_fp(
        &self,
        rec: &PersistedOpRecord,
        wt_worktree_id: &str,
    ) -> Result<KvWriteOutcome> {
        let fp_key = if rec.edits_fingerprint.is_empty() {
            None
        } else {
            let candidate_key = format!("op_fp:{wt_worktree_id}:{}", rec.edits_fingerprint);
            let mut write_fp = true;
            if let Some(other_oid) = self
                .read_sqlite_fingerprint(&candidate_key, &rec.op_id)
                .await?
                && other_oid != rec.op_id
                && let Some(other) = self.read_sqlite_op_record(&other_oid).await?
            {
                let canon_rec = olem_proto::normalize_canon_path(&rec.worktree_root);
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

    fn spawn_deferred_receipt_backfill(&self, op_id: String, wt_worktree_id: String) {
        let eng = self.clone();
        tokio::spawn(async move {
            let report = |err: anyhow::Error| {
                olem_proto::log_daemon_event(
                    "error",
                    "receipt_backfill_failed",
                    &format!("op_id={op_id} error={err:#}"),
                )
            };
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
                let seed = match eng.load_local_seed_op_record(&op_id) {
                    Ok(Some(seed)) if !seed.receipt_persisted => seed,
                    Ok(_) => return,
                    Err(err) => return report(err),
                };
                match eng
                    .write_op_record_preserving_newer_fp(&seed, &wt_worktree_id)
                    .await
                {
                    Ok(KvWriteOutcome::Written) => {
                        let stored = match eng.read_sqlite_op_record(&op_id).await {
                            Ok(Some(record)) => record,
                            Ok(None) => {
                                return report(anyhow::anyhow!("receipt missing after write"));
                            }
                            Err(err) => return report(err),
                        };
                        eng.recent_ops.lock().upsert(stored);
                        drop(_op_guard);
                        remove_tx_committed_artifacts_locked(&eng.repo, &op_id);
                        return;
                    }
                    Ok(KvWriteOutcome::DeferredBusy) => continue,
                    Err(err) => return report(err),
                }
            }
            report(anyhow::anyhow!("SQLite busy for 120s, receipt pending"));
        });
    }

    pub(super) async fn flush_committed_records(&self, tx_dir: &Path) -> Result<()> {
        for (path, mut rec) in list_tx_committed_records(tx_dir)? {
            let op_lock = self.op_lock_for(&rec.op_id);
            let _op_guard = op_lock.lock().await;
            if let Some(d) = self.read_sqlite_op_record(&rec.op_id).await?
                && (d.verify_attempt, d.state_seq) >= (rec.verify_attempt, rec.state_seq)
            {
                remove_committed_receipt(&path, &rec.op_id);
                continue;
            }
            let wt_id = self.worktree_id_for(&rec.worktree_root);
            match self.write_op_record_preserving_newer_fp(&rec, &wt_id).await {
                Ok(KvWriteOutcome::Written) => {
                    remove_committed_receipt(&path, &rec.op_id);
                    rec.receipt_persisted = true;
                    rec.pending_persist_warning = None;
                    self.recent_ops.lock().upsert(rec);
                }
                Ok(KvWriteOutcome::DeferredBusy) => break,
                Err(err) => olem_proto::log_daemon_event(
                    "error",
                    "receipt_backfill_failed",
                    &format!("op_id={} path={} error={err:#}", rec.op_id, path.display()),
                ),
            }
        }
        Ok(())
    }

    pub(super) async fn backfill_unpersisted_op_record(
        &self,
        rec: &mut PersistedOpRecord,
        wt_worktree_id: &str,
    ) {
        if rec.receipt_persisted {
            remove_tx_committed_artifacts(&self.repo.tx_dir(), &rec.op_id);
            if let Some((_, legacy_tx_dir)) = self.repo.existing_legacy_in_tree_tx_paths() {
                remove_tx_committed_artifacts(&legacy_tx_dir, &rec.op_id);
            }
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
                if let Some((_, legacy_tx_dir)) = self.repo.existing_legacy_in_tree_tx_paths() {
                    remove_tx_committed_artifacts(&legacy_tx_dir, &rec.op_id);
                }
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
        self.recent_ops.lock().upsert(rec.clone());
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
                resp.verify_status = VerifyStatus::NotRequested;
                resp.verify_report = None;
                resp.error = rec.pending_persist_warning.clone();
            }
        }
        (rec.op_id, resp, rec.post_apply_hashes, true)
    }

    pub async fn apply_commit_only(
        &self,
        req: ApplyRequest,
    ) -> Result<(String, ApplyResponse, BTreeMap<String, String>, bool)> {
        self.apply_commit_only_inner(req, None, None).await
    }

    pub async fn apply_commit_only_cancellable(
        &self,
        req: ApplyRequest,
        cancel_state: Option<Arc<AtomicU8>>,
    ) -> Result<(String, ApplyResponse, BTreeMap<String, String>, bool)> {
        self.apply_commit_only_inner(req, None, cancel_state).await
    }

    #[doc(hidden)]
    pub async fn apply_commit_with_fault_boundary(
        &self,
        req: ApplyRequest,
        boundary: CommitFaultBoundary,
    ) -> Result<ApplyResponse> {
        Ok(self
            .apply_commit_only_inner(req, Some(boundary), None)
            .await?
            .1)
    }

    pub(super) async fn apply_commit_only_inner(
        &self,
        mut req: ApplyRequest,
        fault_boundary: Option<CommitFaultBoundary>,
        cancel_state: Option<Arc<AtomicU8>>,
    ) -> Result<(String, ApplyResponse, BTreeMap<String, String>, bool)> {
        check_apply_not_cancelled(cancel_state.as_deref())?;

        let root = self.resolve_root(req.worktree_root.as_ref())?;
        let canon_root = olem_proto::normalize_canon_path(&root);
        let wt_repo = if canon_root == self.repo.worktree_root {
            self.repo.clone()
        } else {
            discover_repo_fast(&canon_root)
        };
        let (tx_dir, tx_lock_path) = (wt_repo.tx_dir(), wt_repo.tx_lock_path());
        let explicit_op_id = req.op_id.take().filter(|s| !s.trim().is_empty());
        let op_id = explicit_op_id.clone().unwrap_or_else(next_op_id);
        let edits_fingerprint = {
            let mut hasher = blake3::Hasher::new();
            serde_json::to_writer(&mut hasher, &req.edits)?;
            hasher.finalize().to_hex().to_string()
        };
        let scoped_fp_key = format!("op_fp:{}:{edits_fingerprint}", wt_repo.worktree_id);
        let legacy_fp_key = explicit_op_id
            .is_none()
            .then(|| format!("op_fp:{edits_fingerprint}"));
        let verify_requested = req.verify.is_some();
        let mut req_for_prepare = Some(req);
        let mut prepared = None;

        loop {
            let _tx_guard = self.tx_mutex.lock().await;
            check_apply_not_cancelled(cancel_state.as_deref())?;
            let legacy_olem_dir = self.repo.existing_legacy_in_tree_olem_data_dir();
            let has_legacy_olem = legacy_olem_dir.is_some();
            let legacy_tx_dir_opt = legacy_olem_dir
                .as_ref()
                .map(|d| d.join("tx"))
                .filter(|d| d.is_dir());
            let (lock_path, tx_dir_rec, cancel_lock) =
                (tx_lock_path.clone(), tx_dir.clone(), cancel_state.clone());
            let os_tx_lock =
                olem_proto::spawn_blocking_with_disk_io(move || -> Result<(TxLock, Option<TxLock>)> {
                    let lock = TxLock::acquire_cancellable(
                        &lock_path,
                        TX_LOCK_TIMEOUT,
                        cancel_lock.as_deref(),
                    )?;
                    check_apply_not_cancelled(cancel_lock.as_deref())?;
                    let mut leg_lock_opt = None;
                    if let Some(leg_olem) = legacy_olem_dir {
                        let leg_lock = TxLock::acquire_cancellable(
                            leg_olem.join("tx.lock"),
                            TX_LOCK_TIMEOUT,
                            cancel_lock.as_deref(),
                        )?;
                        check_apply_not_cancelled(cancel_lock.as_deref())?;
                        let legacy_tx_dir = leg_olem.join("tx");
                        if legacy_tx_dir.is_dir() {
                            for note in recover_pending_journals(&legacy_tx_dir)? {
                                olem_proto::log_daemon_event("warn", "apply_recovery", &note);
                            }
                        }
                        leg_lock_opt = Some(leg_lock);
                    }
                    for note in recover_pending_journals(&tx_dir_rec)? {
                        olem_proto::log_daemon_event("warn", "apply_recovery", &note);
                    }
                    Ok((lock, leg_lock_opt))
                })
                .await??;
            if has_legacy_olem {
                self.ensure_legacy_sqlite_ops_migrated(true).await;
            }
            let now = now_secs();

            // 1. Explicit `op_id` idempotency lookup inside the commit lock (bound to worktree + edits)
            if let Some(ref req_oid) = explicit_op_id
                && let Some(mut rec) = self.load_latest_op_locked(req_oid).await?
            {
                let rec_canon = olem_proto::normalize_canon_path(&rec.worktree_root);
                let (same_wt, same_edits) = (
                    rec_canon == canon_root,
                    rec.edits_fingerprint == edits_fingerprint,
                );
                let conflict = match (same_wt, same_edits) {
                    (false, false) => Some(format!(
                        "op_id '{req_oid}' is already bound to worktree '{}' with a different edits payload; use a distinct op_id",
                        rec.worktree_root.display()
                    )),
                    (false, true) => Some(format!(
                        "op_id '{req_oid}' is already bound to worktree '{}' (requested '{}'); use a distinct op_id",
                        rec.worktree_root.display(),
                        canon_root.display()
                    )),
                    (true, false) => Some(format!(
                        "op_id '{req_oid}' is already bound to a different edits payload; use a distinct op_id for new edits"
                    )),
                    (true, true)
                        if matches!(
                            rec.response.edit_status,
                            EditStatus::Committed | EditStatus::PartiallyCommitted
                        ) && !disk_matches_post_apply_hashes(
                            &canon_root,
                            &rec.post_apply_hashes,
                        ) =>
                    {
                        Some(format!(
                            "op_id '{req_oid}' already committed, but the files changed or are unreadable. Check `olem status --op {req_oid}` and re-read the files before submitting new edits"
                        ))
                    }
                    _ => None,
                };
                if let Some(detail) = conflict {
                    drop(os_tx_lock);
                    drop(_tx_guard);
                    olem_proto::log_daemon_event("warn", "apply_replay_conflict", &detail);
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
                    return Ok((req_oid.clone(), conflict_resp, BTreeMap::new(), false));
                }
                check_apply_not_cancelled(cancel_state.as_deref())?;
                enter_apply_commit_phase(cancel_state.as_deref(), "replay")?;
                self.backfill_unpersisted_op_record(&mut rec, &wt_repo.worktree_id)
                    .await;
                drop(os_tx_lock);
                drop(_tx_guard);
                return Ok(self.prepare_replayed_response(rec, verify_requested));
            }

            // 2. Implicit fingerprint idempotency lookup across memory, scoped/legacy SQLite fp, and tx_dir
            if explicit_op_id.is_none() {
                let candidate_valid = |rec: &PersistedOpRecord| -> bool {
                    let rec_canon = olem_proto::normalize_canon_path(&rec.worktree_root);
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
                    let refreshed = self
                        .load_latest_op_locked(&mem_cand.op_id)
                        .await?
                        .unwrap_or(mem_cand);
                    if candidate_valid(&refreshed) {
                        matched_rec = Some(refreshed);
                    }
                }

                let mut last_oid: Option<String> = None;
                for fp_key in [
                    scoped_fp_key.as_str(),
                    legacy_fp_key.as_deref().unwrap_or(scoped_fp_key.as_str()),
                ] {
                    if matched_rec.is_some() {
                        break;
                    }
                    check_apply_not_cancelled(cancel_state.as_deref())?;
                    if let Some(oid) = self.read_sqlite_fingerprint(fp_key, &op_id).await?
                        && last_oid.as_deref() != Some(oid.as_str())
                    {
                        if let Some(rec) = self.load_latest_op_locked(&oid).await?
                            && candidate_valid(&rec)
                        {
                            matched_rec = Some(rec);
                        }
                        last_oid = Some(oid);
                    }
                }

                if matched_rec.is_none() {
                    matched_rec = find_tx_committed_record_by_fingerprint(
                        &tx_dir,
                        &canon_root,
                        &edits_fingerprint,
                        now,
                    )?;
                }
                if matched_rec.is_none()
                    && let Some(ref legacy_tx_dir) = legacy_tx_dir_opt
                {
                    matched_rec = find_tx_committed_record_by_fingerprint(
                        legacy_tx_dir,
                        &canon_root,
                        &edits_fingerprint,
                        now,
                    )?;
                }

                if let Some(mut rec) = matched_rec {
                    check_apply_not_cancelled(cancel_state.as_deref())?;
                    enter_apply_commit_phase(cancel_state.as_deref(), "replay")?;
                    self.backfill_unpersisted_op_record(&mut rec, &wt_repo.worktree_id)
                        .await;
                    drop(os_tx_lock);
                    drop(_tx_guard);
                    return Ok(self.prepare_replayed_response(rec, verify_requested));
                }
            }

            check_apply_not_cancelled(cancel_state.as_deref())?;

            if prepared.is_none() {
                drop(os_tx_lock);
                drop(_tx_guard);
                let root_for_prepare = canon_root.clone();
                let mut prepare_req = req_for_prepare
                    .take()
                    .expect("prepare_edits runs at most once per apply");
                prepare_req.op_id = Some(op_id.clone());
                prepared = Some(
                    tokio::task::spawn_blocking(move || {
                        olem_edit::prepare_edits(&root_for_prepare, &prepare_req)
                    })
                    .await??,
                );
                check_apply_not_cancelled(cancel_state.as_deref())?;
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
            let (outcome, os_tx_lock) = olem_proto::spawn_blocking_with_disk_io(move || -> Result<_> {
                enter_apply_commit_phase(cancel_for_edit.as_deref(), "disk write")?;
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
                let post_rename_hook: olem_edit::PostRenameHook<'_> = (fault_boundary
                    == Some(CommitFaultBoundary::AfterFileWriteBeforeJournalCommit))
                .then_some(&rename_fault as _);
                let post_commit_hook: olem_edit::PostCommitJournalHook<'_> = (fault_boundary
                    == Some(CommitFaultBoundary::AfterJournalCommitBeforeSqlite))
                .then_some(&commit_fault as _);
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
                // Read history stays keyed by its original content hash. Explore
                // verifies unchanged lines before referring to a previous revision.

                let in_progress = resp.edit_status == EditStatus::Committed && verify_requested;
                let mut rec = PersistedOpRecord {
                    op_id: op_id.clone(),
                    worktree_root: canon_root.clone(),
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
                    active_verify_proc_start: in_progress.then(current_proc_start_token).flatten(),
                    verified_by_instance: String::new(),
                    verified_env_fingerprint: String::new(),
                    response: resp.clone(),
                    updated_at_secs: commit_ts,
                    receipt_persisted: true,
                    pending_persist_warning: None,
                };
                let mut spawn_backfill = false;
                let persisted = {
                    let op_lock = self.op_lock_for(&op_id);
                    let _op_guard = op_lock.lock().await;
                    match self
                        .write_op_record_to_sqlite(&rec, Some(&scoped_fp_key))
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
                    let persisted = rec.receipt_persisted;
                    self.recent_ops.lock().upsert(rec);
                    persisted
                };
                if persisted {
                    if let Some(ref legacy_tx_dir) = legacy_tx_dir_opt
                        && let Err(err) = self.flush_committed_records(legacy_tx_dir).await
                    {
                        let warning =
                            format!("failed to backfill legacy pending operation receipts: {err:#}");
                        resp.error = merge_optional_errors(resp.error.take(), Some(warning));
                    }
                    if let Err(err) = self.flush_committed_records(&tx_dir).await {
                        let warning =
                            format!("failed to backfill pending operation receipts: {err:#}");
                        resp.error = merge_optional_errors(resp.error.take(), Some(warning));
                    }
                }
                record_apply_continuity(&wt_repo, &resp);

                // Release both cross-process TxLock and tx_mutex before spawning background
                // receipt backfill or semantic warmup tasks.
                drop(os_tx_lock);
                drop(_tx_guard);

                let warm_root = canon_root;
                if spawn_backfill {
                    self.spawn_deferred_receipt_backfill(
                        op_id.clone(),
                        wt_repo.worktree_id.clone(),
                    );
                } else if fault_boundary.is_none()
                    && std::env::var("OLEM_DISABLE_BG_WARMUP").ok().as_deref() != Some("1")
                    && resp
                        .files
                        .iter()
                        .any(|f| SEMANTIC_WARMUP_SUFFIXES.iter().any(|s| f.path.ends_with(s)))
                    && self.semantic_warm_inflight.lock().insert(warm_root.clone())
                {
                    let eng = self.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        if !eng.shutdown_flag.load(Ordering::Acquire)
                            && let Err(err) = eng.ensure_semantic_snapshots_arc(&warm_root).await
                        {
                            olem_proto::log_daemon_event(
                                "warn",
                                "semantic_warmup_failed",
                                &format!("root={} error={err:#}", warm_root.display()),
                            );
                        }
                        eng.semantic_warm_inflight.lock().remove(&warm_root);
                    });
                }
            } else {
                drop(os_tx_lock);
                drop(_tx_guard);
            }

            return Ok((op_id, resp, post_hashes, false));
        }
    }

    pub async fn begin_op_verify(&self, op_id: &str) -> VerifyStartOutcome {
        let req_ns = next_verify_req_ns();
        let (eng_seed, oid_seed) = (self.clone(), op_id.to_string());
        let (instance_id, pid) = (self.runtime_instance_id.to_string(), std::process::id());
        let (main_wt_root, main_wt_id) = (
            self.repo.worktree_root.clone(),
            self.repo.worktree_id.clone(),
        );
        let outcome_slot: Arc<Mutex<Option<(PersistedOpRecord, u64, bool)>>> =
            Arc::new(Mutex::new(None));
        let slot_for_tx = Arc::clone(&outcome_slot);

        let tx_res = self
            .store
            .kv_mutate_immediate(format!("op:{op_id}"), move |current_raw| {
                let db_missing = current_raw.is_none();
                let Some(mut rec) = merge_seed_and_db(
                    &oid_seed,
                    eng_seed.load_local_seed_op_record(&oid_seed)?,
                    current_raw.as_deref(),
                )?
                else {
                    return Ok(None);
                };
                if rec.verify_attempt > 0 && req_ns < rec.latest_verify_req_ns {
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
                rec.active_verify_proc_start = current_proc_start_token();
                rec.verified_by_instance.clear();
                rec.verified_env_fingerprint.clear();
                rec.response.verify_status = VerifyStatus::NotRequested;
                rec.response.verify_report = None;
                rec.response.error = None;
                rec.updated_at_secs = now_secs();
                let payload = serialize_op_with_fp(&rec, db_missing, &main_wt_root, &main_wt_id)?;
                *slot_for_tx.lock() = Some((rec, attempt, false));
                Ok(Some(payload))
            })
            .await;

        let captured = outcome_slot.lock().take();
        match tx_res {
            Ok(Some(_)) => {
                let Some((mut rec, attempt, _)) = captured else {
                    return VerifyStartOutcome::NotFound;
                };
                remove_tx_committed_artifacts_locked(&self.repo, op_id);
                rec.receipt_persisted = true;
                rec.pending_persist_warning = None;
                self.recent_ops.lock().upsert(rec);
                VerifyStartOutcome::Allocated(attempt)
            }
            Ok(None) => {
                if let Some((rec, 0, true)) = captured {
                    self.recent_ops.lock().upsert(rec);
                    VerifyStartOutcome::Superseded
                } else {
                    VerifyStartOutcome::NotFound
                }
            }
            Err(err) => VerifyStartOutcome::Unpersisted(format!(
                "failed to persist verification start state for op_id={op_id}: {err:#}; verification result returned to caller only and excluded from `olem status --op`"
            )),
        }
    }

    pub async fn mark_op_verify_started(&self, op_id: &str) -> Option<u64> {
        match self.begin_op_verify(op_id).await {
            VerifyStartOutcome::Allocated(n) => Some(n),
            VerifyStartOutcome::Superseded => Some(0),
            VerifyStartOutcome::NotFound | VerifyStartOutcome::Unpersisted(_) => None,
        }
    }

    pub async fn clear_unallocated_verify_in_progress(&self, op_id: &str) {
        let op_lock = self.op_lock_for(op_id);
        let _op_guard = op_lock.lock().await;
        let clear_if_initial = |rec: &mut PersistedOpRecord| -> bool {
            if rec.verify_attempt == 0 && rec.state_seq == 1 && rec.in_progress {
                clear_active_verify_owner(rec);
                rec.state_seq = 2;
                rec.updated_at_secs = now_secs();
                true
            } else {
                false
            }
        };

        let mut cleared_seed = None;
        let local_seed = match self.load_local_seed_op_record(op_id) {
            Ok(seed) => seed,
            Err(err) => {
                return olem_proto::log_daemon_event(
                    "error",
                    "verify_clear_failed",
                    &format!("op_id={op_id} stage=read error={err:#}"),
                );
            }
        };
        if let Some(mut rec) = local_seed
            && clear_if_initial(&mut rec)
        {
            rec.receipt_persisted = false;
            self.recent_ops.lock().upsert(rec.clone());
            cleared_seed = Some(rec);
        }

        let (main_wt_root, main_wt_id) = (
            self.repo.worktree_root.clone(),
            self.repo.worktree_id.clone(),
        );
        let seed_for_tx = cleared_seed.clone();
        let receipt_id = op_id.to_owned();
        let updated_slot: Arc<Mutex<Option<PersistedOpRecord>>> = Arc::new(Mutex::new(None));
        let slot_for_tx = Arc::clone(&updated_slot);

        let tx_res = self
            .store
            .kv_mutate_immediate_try(format!("op:{op_id}"), move |current_raw| {
                let db_missing = current_raw.is_none();
                let mut target = match parse_op_rec(&receipt_id, current_raw.as_deref())? {
                    Some(mut d) => {
                        if !clear_if_initial(&mut d) {
                            *slot_for_tx.lock() = Some(d);
                            return Ok(None);
                        }
                        d
                    }
                    None => match seed_for_tx {
                        Some(s) => s,
                        None => return Ok(None),
                    },
                };
                target.receipt_persisted = true;
                target.pending_persist_warning = None;
                let payload =
                    serialize_op_with_fp(&target, db_missing, &main_wt_root, &main_wt_id)?;
                *slot_for_tx.lock() = Some(target);
                Ok(Some(payload))
            })
            .await;

        let captured = updated_slot.lock().take();
        match tx_res {
            Ok(KvMutateTryOutcome::Committed(Some(_))) => {
                remove_tx_committed_artifacts_locked(&self.repo, op_id);
                if let Some(persisted) = captured {
                    self.recent_ops.lock().upsert(persisted);
                }
            }
            Ok(KvMutateTryOutcome::Committed(None)) => {
                if let Some(existing_db) = captured {
                    remove_tx_committed_artifacts_locked(&self.repo, op_id);
                    self.recent_ops.lock().upsert(existing_db);
                }
            }
            Ok(KvMutateTryOutcome::DeferredBusy) => {
                if let Some(ref rec) = cleared_seed {
                    let wt_id = self.worktree_id_for(&rec.worktree_root);
                    self.spawn_deferred_receipt_backfill(op_id.to_string(), wt_id);
                }
            }
            Err(err) => olem_proto::log_daemon_event(
                "error",
                "verify_clear_failed",
                &format!("op_id={op_id} stage=write error={err:#}"),
            ),
        }
    }

    pub async fn record_op_verify_attempt(
        &self,
        op_id: &str,
        attempt: Option<u64>,
        verify_status: VerifyStatus,
        verify_report: Option<VerifyResponse>,
        error: Option<String>,
    ) -> Option<String> {
        let Some(attempt_num) = attempt.filter(|&value| value > 0) else {
            olem_proto::log_daemon_event(
                "warn",
                "verify_attempt_missing",
                &format!("op_id={op_id} requires a verification attempt from begin_op_verify"),
            );
            return None;
        };
        let (persist_warn, fix_clue_ctx) = {
            let seed_rec = match self.load_local_seed_op_record(op_id) {
                Ok(seed) => seed,
                Err(err) => {
                    return Some(format!(
                        "failed to load operation receipt for op_id={op_id} before persisting verification: {err:#}"
                    ));
                }
            };
            let (eng_seed, oid_seed) = (self.clone(), op_id.to_string());
            let (instance_id, env_fp) = (
                self.runtime_instance_id.to_string(),
                current_verify_env_fingerprint(),
            );
            let (main_wt_root, main_wt_id) = (
                self.repo.worktree_root.clone(),
                self.repo.worktree_id.clone(),
            );
            let (report_for_tx, error_for_tx) = (verify_report.clone(), error.clone());
            type OutcomeSlotValue = (PersistedOpRecord, Vec<String>, PathBuf, bool);
            let outcome_slot: Arc<Mutex<Option<OutcomeSlotValue>>> = Arc::new(Mutex::new(None));
            let slot_for_tx = Arc::clone(&outcome_slot);

            let tx_res = self
                .store
                .kv_mutate_immediate(format!("op:{op_id}"), move |current_raw| {
                    let db_missing = current_raw.is_none();
                    let Some(mut rec) = merge_seed_and_db(
                        &oid_seed,
                        eng_seed.load_local_seed_op_record(&oid_seed)?,
                        current_raw.as_deref(),
                    )?
                    else {
                        return Ok(None);
                    };
                    let same_done = !rec.in_progress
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
                                .map(|r| (&r.input_snapshot_id, &r.plan_id));
                    if rec.verify_attempt != attempt_num
                        || same_done
                        || (is_terminal_verify_status(rec.response.verify_status)
                            && verify_status == VerifyStatus::InfraError)
                    {
                        *slot_for_tx.lock() = Some((rec, vec![], PathBuf::new(), false));
                        return Ok(None);
                    }
                    let changed_files = rec.response.files.iter().map(|f| f.path.clone()).collect();
                    let wt_root = rec.worktree_root.clone();
                    apply_verify_result_to_record(
                        &mut rec,
                        verify_status,
                        report_for_tx,
                        error_for_tx,
                        instance_id,
                        env_fp,
                    );
                    let payload =
                        serialize_op_with_fp(&rec, db_missing, &main_wt_root, &main_wt_id)?;
                    *slot_for_tx.lock() = Some((rec, changed_files, wt_root, true));
                    Ok(Some(payload))
                })
                .await;

            let captured = outcome_slot.lock().take();
            match tx_res {
                Ok(Some(_)) => {
                    let Some((mut rec, changed_files, wt_root, true)) = captured else {
                        return None;
                    };
                    remove_tx_committed_artifacts_locked(&self.repo, op_id);
                    rec.receipt_persisted = true;
                    rec.pending_persist_warning = None;
                    self.recent_ops.lock().upsert(rec);
                    (None, verify_report.map(|v| (wt_root, changed_files, v)))
                }
                Ok(None) => {
                    if captured.is_none() {
                        return Some(format!(
                            "verification receipt missing for op_id={op_id} attempt={attempt_num}"
                        ));
                    }
                    if let Some((latest_rec, _, _, false)) = captured
                        && latest_rec.receipt_persisted
                    {
                        self.recent_ops.lock().upsert(latest_rec);
                    }
                    return None;
                }
                Err(persist_err) => {
                    let fallback = match captured {
                        Some((rec, changed_files, wt_root, true)) => {
                            Some((rec, changed_files, wt_root))
                        }
                        None => seed_rec.and_then(|mut rec| {
                            if rec.verify_attempt != attempt_num {
                                return None;
                            }
                            let changed_files =
                                rec.response.files.iter().map(|f| f.path.clone()).collect();
                            let wt_root = rec.worktree_root.clone();
                            apply_verify_result_to_record(
                                &mut rec,
                                verify_status,
                                verify_report.clone(),
                                error,
                                self.runtime_instance_id.to_string(),
                                current_verify_env_fingerprint(),
                            );
                            Some((rec, changed_files, wt_root))
                        }),
                        _ => None,
                    };
                    let Some((mut rec, changed_files, wt_root)) = fallback else {
                        return Some(format!(
                            "failed to persist verification for op_id={op_id} attempt={attempt_num}: {persist_err:#}"
                        ));
                    };
                    let warn = format!(
                        "verification completed (verify_status={}) for op_id={op_id}, but failed to persist final verification status in SQLite: {persist_err}; verification result will not survive daemon restart",
                        verify_status_label(verify_status)
                    );
                    rec.receipt_persisted = false;
                    rec.pending_persist_warning = Some(warn.clone());
                    self.recent_ops.lock().upsert(rec);
                    (
                        Some(warn),
                        verify_report.map(|v| (wt_root, changed_files, v)),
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

    #[deprecated(note = "Use begin_op_verify and pass its attempt to record_op_verify_attempt")]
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

    pub async fn get_operation(&self, op_id: &str) -> Result<Option<(bool, ApplyResponse)>> {
        let Some(mut rec) = self.load_latest_op_record(op_id).await? else {
            return Ok(None);
        };
        if !self.is_op_verify_orphaned(&rec) {
            if !rec.receipt_persisted
                && rec.verify_attempt == 0
                && !rec.in_progress
                && rec.response.verify_status == VerifyStatus::NotRequested
            {
                let op_lock = self.op_lock_for(op_id);
                let _op_guard = op_lock.lock().await;
                let wt_id = self.worktree_id_for(&rec.worktree_root);
                if matches!(
                    self.write_op_record_preserving_newer_fp(&rec, &wt_id).await,
                    Ok(KvWriteOutcome::Written)
                ) {
                    remove_tx_committed_artifacts_locked(&self.repo, op_id);
                    rec.receipt_persisted = true;
                    rec.pending_persist_warning = None;
                    if let Some(db_rec) = self.read_sqlite_op_record(op_id).await? {
                        rec = db_rec;
                    }
                    self.recent_ops.lock().upsert(rec.clone());
                }
            }
            return Ok(Some((rec.in_progress, response_with_persist_warning(&rec))));
        }

        let (expected_attempt, expected_instance) =
            (rec.verify_attempt, rec.active_verify_instance.clone());
        let seed_for_tx = rec.clone();
        let receipt_id = op_id.to_owned();
        let (main_wt_root, main_wt_id) = (
            self.repo.worktree_root.clone(),
            self.repo.worktree_id.clone(),
        );
        let outcome_slot: Arc<Mutex<Option<(PersistedOpRecord, bool)>>> =
            Arc::new(Mutex::new(None));
        let slot_for_tx = Arc::clone(&outcome_slot);

        let tx_res = self
            .store
            .kv_mutate_immediate(format!("op:{op_id}"), move |current_raw| {
                let db_missing = current_raw.is_none();
                let mut cur =
                    merge_seed_and_db(&receipt_id, Some(seed_for_tx), current_raw.as_deref())?
                        .expect("seed_for_tx is Some");
                if !cur.in_progress
                    || cur.verify_attempt != expected_attempt
                    || cur.active_verify_instance != expected_instance
                {
                    *slot_for_tx.lock() = Some((cur, false));
                    return Ok(None);
                }
                Self::apply_orphaned_op_interruption(&mut cur);
                let payload = serialize_op_with_fp(&cur, db_missing, &main_wt_root, &main_wt_id)?;
                *slot_for_tx.lock() = Some((cur, true));
                Ok(Some(payload))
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
        self.recent_ops.lock().upsert(rec.clone());
        Ok(Some((rec.in_progress, response_with_persist_warning(&rec))))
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
                let plan_id = (snap.as_deref() == Some(prev_snap_id.as_str()))
                    .then(|| {
                        let plan_req = VerifyRequest {
                            worktree_root: Some(snap_root.clone()),
                            scope,
                            changed_files,
                            ..Default::default()
                        };
                        olem_verify::compute_verify_plan_id(&snap_root, &snap_root, &plan_req)
                    })
                    .flatten();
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
            let vreq = VerifyRequest {
                worktree_root: Some(root.clone()),
                scope: verify_scope.unwrap(),
                changed_files: resp.files.iter().map(|f| f.path.clone()).collect(),
                expected_post_apply_hashes: post_apply_hashes,
                ..Default::default()
            };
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
mod streaming_hash_tests {
    use super::*;

    #[test]
    fn streaming_disk_hash_matches_large_regular_files_and_rejects_non_regular() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        // >256 KiB payload to span multiple internal reader chunks in Hasher::update_reader
        let payload: Vec<u8> = (0..(300 * 1024)).map(|i| (i % 251) as u8).collect();
        let expected_hex = blake3::hash(&payload).to_hex().to_string();
        fs::write(root.join("big.bin"), &payload).unwrap();

        let empty_hashes = BTreeMap::new();
        assert!(!disk_matches_post_apply_hashes(root, &empty_hashes));

        let mut expected = BTreeMap::new();
        expected.insert("big.bin".to_string(), expected_hex.clone());
        assert!(disk_matches_post_apply_hashes(root, &expected));

        // 1-byte mutation must fail
        let mut altered = payload;
        *altered.last_mut().unwrap() ^= 0xff;
        fs::write(root.join("big.bin"), &altered).unwrap();
        assert!(!disk_matches_post_apply_hashes(root, &expected));

        // Directory at target path must fail cleanly
        fs::remove_file(root.join("big.bin")).unwrap();
        fs::create_dir(root.join("big.bin")).unwrap();
        assert!(!disk_matches_post_apply_hashes(root, &expected));

        // Missing path must fail cleanly
        fs::remove_dir(root.join("big.bin")).unwrap();
        assert!(!disk_matches_post_apply_hashes(root, &expected));

        // On Unix, a FIFO at target path must return false immediately without blocking
        #[cfg(unix)]
        {
            let fifo_path = root.join("big.bin");
            let status = std::process::Command::new("mkfifo")
                .arg(&fifo_path)
                .status()
                .unwrap();
            assert!(status.success());
            assert!(!disk_matches_post_apply_hashes(root, &expected));
        }
    }

    #[test]
    fn streaming_edits_fingerprint_matches_serde_json_to_vec() {
        let edits = vec![olem_proto::FileEdit::ReplaceBlocks {
            path: "src/lib.rs".into(),
            rev: Some("abcdef".into()),
            blocks: vec![olem_proto::TextBlock {
                target: "old_value".into(),
                replacement: "new_value".repeat(4096),
                start_line: Some(1),
                end_line: Some(10),
                replace_all: false,
            }],
        }];
        let expected = blake3::hash(&serde_json::to_vec(&edits).unwrap())
            .to_hex()
            .to_string();
        let mut hasher = blake3::Hasher::new();
        serde_json::to_writer(&mut hasher, &edits).unwrap();
        let streamed = hasher.finalize().to_hex().to_string();
        assert_eq!(streamed, expected);
    }
}
