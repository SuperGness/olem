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

fn newest_receipt(
    local: Option<PersistedOpRecord>,
    stored: Option<PersistedOpRecord>,
) -> Option<PersistedOpRecord> {
    match (local, stored) {
        (Some(local), Some(stored)) if stored.preferred_over(&local) => Some(stored),
        (local, stored) => local.or(stored),
    }
}

impl PersistedOpRecord {
    fn replay_conflict(&self, root: &Path, fingerprint: &str) -> Option<String> {
        let id = &self.op_id;
        let same_edits = self.edits_fingerprint == fingerprint;
        if olem_proto::normalize_canon_path(&self.worktree_root) != root {
            let reason = if same_edits {
                format!("(requested '{}')", root.display())
            } else {
                "with a different edits payload".to_owned()
            };
            return Some(format!(
                "op_id '{id}' is already bound to worktree '{}' {reason}; use a distinct op_id",
                self.worktree_root.display()
            ));
        }
        if !same_edits {
            return Some(format!(
                "op_id '{id}' is already bound to a different edits payload; use a distinct op_id for new edits"
            ));
        }
        (self.response.wrote_files() && !disk_matches_post_apply_hashes(root, &self.post_apply_hashes)).then(|| format!(
            "op_id '{id}' already committed, but the files changed or are unreadable. Check `olem status --op {id}` and re-read the files before submitting new edits"
        ))
    }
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

enum VerifyWrite {
    Missing,
    Unchanged(PersistedOpRecord),
    Saved(PersistedOpRecord),
    Failed(anyhow::Error, Option<PersistedOpRecord>),
}

fn receipt_write_warning(op_id: &str, err: &anyhow::Error) -> String {
    format!(
        "edits committed durably on disk (op_id={op_id}), but failed to persist recovery receipt in SQLite: {err:#}; file changes are already applied"
    )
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

struct LockedJournals {
    legacy: Option<(PathBuf, TxLock)>,
    dir: PathBuf,
    _lock: TxLock,
    _guard: tokio::sync::OwnedMutexGuard<()>,
}

impl LockedJournals {
    fn dirs(&self) -> impl DoubleEndedIterator<Item = &Path> {
        self.legacy
            .iter()
            .map(|(dir, _)| dir.as_path())
            .chain(std::iter::once(self.dir.as_path()))
    }
}

impl OlemEngine {
    async fn lock_and_recover(
        &self,
        repo: &RepoIdentity,
        cancel: Option<Arc<AtomicU8>>,
    ) -> Result<(LockedJournals, Vec<String>)> {
        let guard = Arc::clone(&self.tx_mutex).lock_owned().await;
        check_apply_not_cancelled(cancel.as_deref())?;
        let (lock_path, dir) = (repo.tx_lock_path(), repo.tx_dir());
        let legacy = repo.existing_legacy_in_tree_olem_data_dir();
        let (locked, notes) = olem_proto::spawn_blocking_with_disk_io(move || -> Result<_> {
            let acquire = |path| -> Result<_> {
                let lock = TxLock::acquire_cancellable(path, TX_LOCK_TIMEOUT, cancel.as_deref())?;
                check_apply_not_cancelled(cancel.as_deref())?;
                Ok(lock)
            };
            let current = acquire(lock_path)?;
            let legacy = match legacy {
                Some(base) => Some((base.join("tx"), acquire(base.join("tx.lock"))?)),
                None => None,
            };
            let journals = LockedJournals {
                legacy,
                dir,
                _lock: current,
                _guard: guard,
            };
            let mut notes = Vec::new();
            for dir in journals.dirs() {
                notes.extend(recover_pending_journals(dir)?);
            }
            Ok((journals, notes))
        })
        .await??;
        if locked.legacy.is_some() {
            self.ensure_legacy_sqlite_ops_migrated(true).await?;
        }
        Ok((locked, notes))
    }

    pub async fn recover_journals_locked(&self) -> Result<Vec<String>> {
        let (locked, notes) = self.lock_and_recover(&self.repo, None).await?;
        for dir in locked.dirs() {
            self.flush_committed_records(dir).await?;
        }
        Ok(notes)
    }

    fn worktree_id_for(&self, wt_root: &Path) -> String {
        if wt_root == self.repo.worktree_root {
            self.repo.worktree_id.clone()
        } else {
            discover_repo_fast(wt_root).worktree_id
        }
    }

    fn serialize_op_with_fp(
        &self,
        rec: &PersistedOpRecord,
        db_missing: bool,
    ) -> Result<(String, Vec<(String, String)>)> {
        let mut extra = Vec::new();
        if db_missing && !rec.edits_fingerprint.is_empty() {
            let wt = self.worktree_id_for(&rec.worktree_root);
            extra.push((
                format!("op_fp:{wt}:{}", rec.edits_fingerprint),
                rec.op_id.clone(),
            ));
        }
        let json = serde_json::to_string(rec)
            .map_err(|e| anyhow::anyhow!("failed to serialize operation recovery record: {e}"))?;
        Ok((json, extra))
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
        let error = format!(
            "verification receipt interrupted for op_id={} attempt={}. The process stopped without a saved final result. Committed edits remain on disk. Check the logs or re-run only olem_verify",
            rec.op_id, rec.verify_attempt
        );
        apply_verify_result_to_record(
            rec,
            VerifyStatus::InfraError,
            None,
            Some(error),
            String::new(),
            String::new(),
        );
    }

    pub(super) fn reconcile_orphaned_op_record(&self, rec: &mut PersistedOpRecord) -> bool {
        if !self.is_op_verify_orphaned(rec) {
            return false;
        }
        Self::apply_orphaned_op_interruption(rec);
        true
    }

    fn load_local_seed_op_record(&self, op_id: &str) -> Result<Option<PersistedOpRecord>> {
        let local = self.recent_ops.lock().get(op_id);
        let mut disk = read_tx_committed_record(&self.repo.tx_dir(), op_id)?;
        if let Some((_, legacy)) = self.repo.existing_legacy_in_tree_tx_paths()
            && let Some(record) = read_tx_committed_record(&legacy, op_id)?
            && disk
                .as_ref()
                .is_none_or(|current| record.newer_than(current))
        {
            disk = Some(record);
        }
        Ok(match (local, disk) {
            (Some(local), Some(disk)) if disk.newer_than(&local) => Some(disk),
            (Some(local), _) => Some(Arc::unwrap_or_clone(local)),
            (None, disk) => disk,
        })
    }

    async fn read_sqlite_op_record(&self, op_id: &str) -> Result<Option<PersistedOpRecord>> {
        let raw = self
            .store
            .kv_get(format!("op:{op_id}"))
            .await
            .map_err(|err| {
                anyhow::anyhow!(
                    "failed to read SQLite operation receipt for op_id={op_id}: {}",
                    olem_proto::format_concise_error(&err)
                )
            })?;
        parse_op_rec(op_id, raw.as_deref())
    }

    async fn read_sqlite_fingerprint(&self, key: &str, op_id: &str) -> Result<Option<String>> {
        self.store.kv_get(key).await.map_err(|err| {
            anyhow::anyhow!(
                "failed to read SQLite edit fingerprint index '{key}' for op_id={op_id}: {}",
                olem_proto::format_concise_error(&err)
            )
        })
    }

    async fn load_latest_op_record(&self, op_id: &str) -> Result<Option<PersistedOpRecord>> {
        self.ensure_legacy_sqlite_ops_migrated(false).await?;
        // Read journals before SQLite. Backfill unlinks them only after the commit.
        let local = self.load_local_seed_op_record(op_id)?;
        let stored = self.read_sqlite_op_record(op_id).await?;
        let best = newest_receipt(local, stored);
        if let Some(record) = &best {
            let mut recent = self.recent_ops.lock();
            if recent
                .get(op_id)
                .is_none_or(|old| record.preferred_over(&old))
            {
                recent.upsert(record.clone());
            }
        }
        Ok(best)
    }

    async fn write_op_record_to_sqlite(
        &self,
        rec: &mut PersistedOpRecord,
        fp_key: Option<&str>,
    ) -> Result<KvWriteOutcome> {
        let json_s = serde_json::to_string(rec)
            .map_err(|e| anyhow::anyhow!("failed to serialize operation recovery record: {e}"))?;
        let (version, op_id) = (rec.version(), rec.op_id.clone());
        let fp_owned = fp_key.map(ToOwned::to_owned);
        let outcome = self
            .store
            .kv_mutate_immediate_try(format!("op:{op_id}"), move |current_raw| {
                if let Some(existing) = parse_op_rec(&op_id, current_raw.as_deref())?
                    && existing.version() >= version
                {
                    return Ok(None);
                }
                let extra = fp_owned.map(|fk| vec![(fk, op_id)]).unwrap_or_default();
                Ok(Some((json_s, extra)))
            })
            .await?;
        match outcome {
            KvMutateTryOutcome::DeferredBusy => return Ok(KvWriteOutcome::DeferredBusy),
            KvMutateTryOutcome::Committed(None) => {
                // A concurrent writer already advanced this operation.
                *rec = self
                    .read_sqlite_op_record(&rec.op_id)
                    .await?
                    .with_context(|| {
                        format!("receipt missing after write for op_id={}", rec.op_id)
                    })?;
            }
            KvMutateTryOutcome::Committed(Some(_)) => {
                rec.receipt_persisted = true;
                rec.pending_persist_warning = None;
            }
        }
        Ok(KvWriteOutcome::Written)
    }

    async fn write_op_record_preserving_newer_fp(
        &self,
        rec: &mut PersistedOpRecord,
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
                if !disk_matches_post_apply_hashes(&canon_rec, &rec.post_apply_hashes)
                    && (other.updated_at_secs > rec.updated_at_secs
                        || disk_matches_post_apply_hashes(&canon_rec, &other.post_apply_hashes))
                {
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
                let mut seed = match eng.load_local_seed_op_record(&op_id) {
                    Ok(Some(seed)) if !seed.receipt_persisted => seed,
                    Ok(_) => return,
                    Err(err) => return report(err),
                };
                match eng
                    .write_op_record_preserving_newer_fp(&mut seed, &wt_worktree_id)
                    .await
                {
                    Ok(KvWriteOutcome::Written) => {
                        eng.recent_ops.lock().upsert(seed);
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

    async fn flush_committed_records(&self, tx_dir: &Path) -> Result<()> {
        for (path, mut rec) in list_tx_committed_records(tx_dir)? {
            let op_lock = self.op_lock_for(&rec.op_id);
            let _op_guard = op_lock.lock().await;
            if let Some(d) = self.read_sqlite_op_record(&rec.op_id).await?
                && d.version() >= rec.version()
            {
                remove_committed_receipt(&path, &rec.op_id);
                continue;
            }
            let wt_id = self.worktree_id_for(&rec.worktree_root);
            match self
                .write_op_record_preserving_newer_fp(&mut rec, &wt_id)
                .await
            {
                Ok(KvWriteOutcome::Written) => {
                    remove_committed_receipt(&path, &rec.op_id);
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

    async fn backfill_unpersisted_op_record(
        &self,
        rec: &mut PersistedOpRecord,
        wt_worktree_id: &str,
    ) {
        let op_lock = self.op_lock_for(&rec.op_id);
        let _op_guard = op_lock.lock().await;
        if let Err(err) = self
            .write_op_record_preserving_newer_fp(rec, wt_worktree_id)
            .await
        {
            rec.pending_persist_warning = Some(receipt_write_warning(&rec.op_id, &err));
        }
        self.recent_ops.lock().upsert(rec.clone());
    }

    fn prepare_replayed_response(
        &self,
        mut rec: PersistedOpRecord,
        verify_requested: bool,
    ) -> (String, ApplyResponse, BTreeMap<String, String>, bool) {
        let _ = self.reconcile_orphaned_op_record(&mut rec);
        let mut resp = rec.response;
        resp.error = merge_optional_errors(resp.error, rec.pending_persist_warning.clone());
        if verify_requested {
            let same_instance = !rec.verified_by_instance.is_empty()
                && rec.verified_by_instance == self.runtime_instance_id.as_ref();
            let same_env = !rec.verified_env_fingerprint.is_empty()
                && rec.verified_env_fingerprint == current_verify_env_fingerprint();
            if !same_instance || !same_env {
                resp.verify_status = VerifyStatus::NotRequested;
                resp.verify_report = None;
                resp.error = rec.pending_persist_warning;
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
        Box::pin(self.apply_commit_only_inner(req, None, cancel_state)).await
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

    async fn find_recent_edit(
        &self,
        journals: &LockedJournals,
        repo: &RepoIdentity,
        op_id: &str,
        edits_fingerprint: &str,
        scoped_fp_key: &str,
        cancel: Option<&AtomicU8>,
    ) -> Result<Option<PersistedOpRecord>> {
        let now = now_secs();
        let recent = |rec: &PersistedOpRecord| {
            rec.edits_fingerprint == edits_fingerprint
                && now.saturating_sub(rec.updated_at_secs) <= IDEMPOTENT_RETRY_WINDOW_SECS
                && rec.response.wrote_files()
        };
        let root = &repo.worktree_root;
        let same_root =
            |rec: &PersistedOpRecord| olem_proto::normalize_canon_path(&rec.worktree_root) == *root;
        let valid = |rec: &PersistedOpRecord| {
            recent(rec)
                && same_root(rec)
                && disk_matches_post_apply_hashes(root, &rec.post_apply_hashes)
        };
        let candidates: Vec<_> = self
            .recent_ops
            .lock()
            .records
            .iter()
            .rev()
            .filter(|rec| recent(rec))
            .cloned()
            .collect();
        for candidate in candidates {
            if !same_root(&candidate) {
                continue;
            }
            let rec = self
                .load_latest_op_locked(&candidate.op_id)
                .await?
                .unwrap_or_else(|| Arc::unwrap_or_clone(candidate));
            if valid(&rec) {
                return Ok(Some(rec));
            }
        }
        let mut last_id = None;
        for key in [scoped_fp_key, &format!("op_fp:{edits_fingerprint}")] {
            check_apply_not_cancelled(cancel)?;
            if let Some(id) = self.read_sqlite_fingerprint(key, op_id).await?
                && last_id.as_ref() != Some(&id)
            {
                if let Some(rec) = self.load_latest_op_locked(&id).await?.filter(&valid) {
                    return Ok(Some(rec));
                }
                last_id = Some(id);
            }
        }
        for dir in journals.dirs().rev() {
            let mut best = None;
            for (_, rec) in list_tx_committed_records(dir)? {
                if best
                    .as_ref()
                    .is_none_or(|previous| rec.newer_than(previous))
                    && valid(&rec)
                {
                    best = Some(rec);
                }
            }
            if best.is_some() {
                return Ok(best);
            }
        }
        Ok(None)
    }

    async fn apply_commit_only_inner(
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
        let explicit_op_id = req.op_id.take().filter(|s| !s.trim().is_empty());
        let op_id = explicit_op_id.clone().unwrap_or_else(next_op_id);
        let edits_fingerprint = {
            let mut hasher = blake3::Hasher::new();
            serde_json::to_writer(&mut hasher, &req.edits)?;
            hasher.finalize().to_hex().to_string()
        };
        let scoped_fp_key = format!("op_fp:{}:{edits_fingerprint}", wt_repo.worktree_id);
        let verify_requested = req.verify.is_some();
        let mut req_for_prepare = Some(req);
        let mut prepared = None;

        loop {
            let (journals, notes) = self
                .lock_and_recover(&wt_repo, cancel_state.clone())
                .await?;
            for note in notes {
                olem_proto::log_daemon_event("warn", "apply_recovery", &note);
            }
            let replay = if let Some(id) = &explicit_op_id {
                let existing = self.load_latest_op_locked(id).await?;
                if let Some(detail) = existing
                    .as_ref()
                    .and_then(|rec| rec.replay_conflict(&canon_root, &edits_fingerprint))
                {
                    olem_proto::log_daemon_event("warn", "apply_replay_conflict", &detail);
                    let response = ApplyResponse::aborted(
                        Some(id.clone()),
                        verify_requested,
                        EditStatus::AbortedConflict,
                        detail,
                    );
                    return Ok((op_id, response, BTreeMap::new(), false));
                }
                existing
            } else {
                self.find_recent_edit(
                    &journals,
                    &wt_repo,
                    &op_id,
                    &edits_fingerprint,
                    &scoped_fp_key,
                    cancel_state.as_deref(),
                )
                .await?
            };
            if let Some(mut rec) = replay {
                check_apply_not_cancelled(cancel_state.as_deref())?;
                enter_apply_commit_phase(cancel_state.as_deref(), "replay")?;
                if !rec.receipt_persisted {
                    self.backfill_unpersisted_op_record(&mut rec, &wt_repo.worktree_id)
                        .await;
                }
                if rec.receipt_persisted {
                    for dir in journals.dirs() {
                        remove_tx_committed_artifacts(dir, &rec.op_id);
                    }
                }
                drop(journals);
                return Ok(self.prepare_replayed_response(rec, verify_requested));
            }

            check_apply_not_cancelled(cancel_state.as_deref())?;

            if prepared.is_none() {
                drop(journals);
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
            let commit_meta = TxCommitMeta {
                op_id: op_id.clone(),
                edits_fingerprint: edits_fingerprint.clone(),
                active_verify_instance: self.runtime_instance_id.to_string(),
                active_verify_pid: std::process::id(),
                updated_at_secs: now_secs(),
            };
            let cancel_for_edit = cancel_state.clone();
            let (outcome, journals, commit_meta) =
                olem_proto::spawn_blocking_with_disk_io(move || -> Result<_> {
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
                        Some(&journals.dir),
                        Some(&commit_meta),
                        post_rename_hook,
                        post_commit_hook,
                    )?;
                    Ok((out, journals, commit_meta))
                })
                .await??;

            let mut resp = outcome.response;
            resp.op_id = Some(op_id.clone());
            let post_hashes = outcome.post_apply_hashes;

            if resp.wrote_files() {
                let _ = fs::remove_file(wt_repo.l0_cache_path());
                let _ = fs::remove_file(wt_repo.l0_stamp_path());
                invalidate_walk_cache_for_root(&canon_root);
                // Read history stays keyed by its original content hash. Explore
                // verifies unchanged lines before referring to a previous revision.

                let receipt =
                    commit_meta.into_receipt(&canon_root, &resp, &post_hashes, verify_requested);
                let mut rec = persisted_record_from_tx_receipt(receipt);
                if rec.in_progress {
                    rec.active_verify_proc_start = current_proc_start_token();
                }
                let mut spawn_backfill = false;
                let persisted = {
                    let op_lock = self.op_lock_for(&op_id);
                    let _op_guard = op_lock.lock().await;
                    match self
                        .write_op_record_to_sqlite(&mut rec, Some(&scoped_fp_key))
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
                            remove_tx_committed_artifacts(&journals.dir, &op_id);
                        }
                        Ok(KvWriteOutcome::DeferredBusy) => {
                            spawn_backfill = true;
                        }
                        Err(persist_err) => {
                            let msg = receipt_write_warning(&op_id, &persist_err);
                            rec.pending_persist_warning = Some(msg.clone());
                            resp.error = merge_optional_errors(resp.error.take(), Some(msg));
                        }
                    }
                    let persisted = rec.receipt_persisted;
                    self.recent_ops.lock().upsert(rec);
                    persisted
                };
                if persisted {
                    for dir in journals.dirs() {
                        if let Err(err) = self.flush_committed_records(dir).await {
                            let warning = format!(
                                "failed to backfill pending operation receipts at {}: {err:#}",
                                dir.display()
                            );
                            resp.error = merge_optional_errors(resp.error.take(), Some(warning));
                        }
                    }
                }

                // Release both cross-process TxLock and tx_mutex before spawning background
                // receipt backfill or semantic warmup tasks.
                drop(journals);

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
            }

            return Ok((op_id, resp, post_hashes, false));
        }
    }

    async fn change_verify_record(
        &self,
        op_id: &str,
        stage: &'static str,
        seed: Option<PersistedOpRecord>,
        change: impl FnOnce(&mut PersistedOpRecord) -> bool + Send + 'static,
    ) -> VerifyWrite {
        // Keep the proposed receipt available even if SQLite fails after the callback.
        let (tx, mut rx) = tokio::sync::oneshot::channel();
        let engine = self.clone();
        let id = op_id.to_owned();
        let result = self
            .store
            .kv_mutate_immediate(format!("op:{id}"), move |raw| {
                let local = match seed {
                    Some(rec) => Some(rec),
                    None => engine.load_local_seed_op_record(&id)?,
                };
                let Some(mut rec) = newest_receipt(local, parse_op_rec(&id, raw.as_deref())?)
                else {
                    return Ok(None);
                };
                let payload = change(&mut rec)
                    .then(|| engine.serialize_op_with_fp(&rec, raw.is_none()))
                    .transpose();
                let _ = tx.send(rec);
                payload
            })
            .await;
        let captured = rx.try_recv().ok();
        match result {
            Err(err) => {
                let mut detail = format!(
                    "stage={stage} op_id={} storage=SQLite",
                    crate::diagnostic_id(Some(op_id)).unwrap_or("unavailable")
                );
                if let Some(rec) = &captured {
                    detail.push_str(&format!(
                        " worktree={} attempt={} edit={:?} verify={}",
                        self.worktree_id_for(&rec.worktree_root),
                        rec.verify_attempt,
                        rec.response.edit_status,
                        verify_status_label(rec.response.verify_status)
                    ));
                }
                if let Some(code) = olem_store::sqlite_extended_code(&err) {
                    detail.push_str(&format!(" sqlite_code={code}"));
                }
                olem_proto::log_daemon_event("error", "verify_receipt_write_failed", &detail);
                VerifyWrite::Failed(err, captured)
            }
            Ok(None) => captured.map_or(VerifyWrite::Missing, VerifyWrite::Unchanged),
            Ok(Some(_)) => {
                let mut rec = captured.expect("a write always supplies its receipt");
                rec.receipt_persisted = true;
                rec.pending_persist_warning = None;
                VerifyWrite::Saved(rec)
            }
        }
    }

    pub async fn begin_op_verify(&self, op_id: &str) -> VerifyStartOutcome {
        let req_ns = next_verify_req_ns();
        let instance_id = self.runtime_instance_id.to_string();
        let result = self
            .change_verify_record(op_id, "verify_start", None, move |rec| {
                if rec.verify_attempt > 0 && req_ns < rec.latest_verify_req_ns {
                    return false;
                }
                rec.verify_attempt = rec.verify_attempt.saturating_add(1);
                rec.latest_verify_req_ns = req_ns;
                rec.state_seq = rec.state_seq.saturating_add(1);
                rec.in_progress = true;
                rec.active_verify_instance = instance_id;
                rec.active_verify_pid = std::process::id();
                rec.active_verify_proc_start = current_proc_start_token();
                rec.verified_by_instance.clear();
                rec.verified_env_fingerprint.clear();
                rec.response.verify_status = VerifyStatus::NotRequested;
                rec.response.verify_report = None;
                rec.response.error = None;
                rec.updated_at_secs = now_secs();
                true
            })
            .await;

        match result {
            VerifyWrite::Saved(rec) => {
                remove_tx_committed_artifacts_locked(&self.repo, op_id);
                let attempt = rec.verify_attempt;
                self.recent_ops.lock().upsert(rec);
                VerifyStartOutcome::Allocated(attempt)
            }
            VerifyWrite::Unchanged(rec) => {
                self.recent_ops.lock().upsert(rec);
                VerifyStartOutcome::Superseded
            }
            VerifyWrite::Missing => VerifyStartOutcome::NotFound,
            VerifyWrite::Failed(err, _) => VerifyStartOutcome::Unpersisted(format!(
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

        let engine = self.clone();
        let receipt_id = op_id.to_owned();
        let backfill = cleared_seed.as_ref().map(|rec| rec.worktree_root.clone());
        let (tx, mut rx) = tokio::sync::oneshot::channel();
        let tx_res = self
            .store
            .kv_mutate_immediate_try(format!("op:{op_id}"), move |raw| {
                let target = match parse_op_rec(&receipt_id, raw.as_deref())? {
                    Some(mut rec) => {
                        if !clear_if_initial(&mut rec) {
                            let _ = tx.send(rec);
                            return Ok(None);
                        }
                        rec
                    }
                    None => {
                        let Some(rec) = cleared_seed else {
                            return Ok(None);
                        };
                        rec
                    }
                };
                let payload = engine.serialize_op_with_fp(&target, raw.is_none())?;
                let _ = tx.send(target);
                Ok(Some(payload))
            })
            .await;
        match tx_res {
            Ok(KvMutateTryOutcome::Committed(_)) => {
                if let Ok(mut rec) = rx.try_recv() {
                    remove_tx_committed_artifacts_locked(&self.repo, op_id);
                    rec.receipt_persisted = true;
                    rec.pending_persist_warning = None;
                    self.recent_ops.lock().upsert(rec);
                }
            }
            Ok(KvMutateTryOutcome::DeferredBusy) => {
                if let Some(root) = backfill {
                    let wt_id = self.worktree_id_for(&root);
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

    pub(crate) async fn finish_op_verify(
        &self,
        id: &str,
        start: VerifyStartOutcome,
        report: Option<&VerifyResponse>,
        error: Option<String>,
    ) -> Option<String> {
        match start {
            VerifyStartOutcome::Allocated(n) => {
                self.record_op_verify_attempt(
                    id,
                    Some(n),
                    report.map_or(VerifyStatus::InfraError, VerifyResponse::status),
                    report.cloned(),
                    error,
                )
                .await
            }
            VerifyStartOutcome::Unpersisted(warning) => {
                self.clear_unallocated_verify_in_progress(id).await;
                Some(warning)
            }
            VerifyStartOutcome::Superseded => Some(format!(
                "op_id={id} has a newer verification attempt. This result is returned to the caller only"
            )),
            VerifyStartOutcome::NotFound => {
                Some(format!("verification receipt missing for op_id={id}"))
            }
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
        let instance_id = self.runtime_instance_id.to_string();
        let env_fp = current_verify_env_fingerprint();
        let finish = move |rec: &mut PersistedOpRecord, report: Option<VerifyResponse>, error| {
            let already_saved = !rec.in_progress
                && rec.receipt_persisted
                && rec.response.verify_status == verify_status
                && rec
                    .response
                    .verify_report
                    .as_ref()
                    .zip(report.as_ref())
                    .is_some_and(|(old, new)| {
                        old.input_snapshot_id == new.input_snapshot_id && old.plan_id == new.plan_id
                    });
            if rec.verify_attempt != attempt_num
                || already_saved
                || (is_terminal_verify_status(rec.response.verify_status)
                    && verify_status == VerifyStatus::InfraError)
            {
                return false;
            }
            apply_verify_result_to_record(rec, verify_status, report, error, instance_id, env_fp);
            true
        };
        let save = finish.clone();
        let report_for_tx = verify_report.clone();
        let error_for_tx = error.clone();
        let result = self
            .change_verify_record(op_id, "verify_finish", None, move |rec| {
                save(rec, report_for_tx, error_for_tx)
            })
            .await;
        let rec = match result {
            VerifyWrite::Missing => {
                return Some(format!(
                    "verification receipt missing for op_id={op_id} attempt={attempt_num}"
                ));
            }
            VerifyWrite::Unchanged(latest) => {
                if latest.receipt_persisted {
                    self.recent_ops.lock().upsert(latest);
                }
                return None;
            }
            VerifyWrite::Saved(rec) => {
                remove_tx_committed_artifacts_locked(&self.repo, op_id);
                rec
            }
            VerifyWrite::Failed(err, proposed) => {
                let fallback = match proposed {
                    Some(rec) => Ok(Some(rec)),
                    None => self.load_local_seed_op_record(op_id).map(|local| {
                        local.and_then(|mut rec| {
                            finish(&mut rec, verify_report.clone(), error).then_some(rec)
                        })
                    }),
                };
                let mut rec = match fallback {
                    Ok(Some(rec)) => rec,
                    failed => {
                        let mut warning = format!(
                            "failed to persist verification for op_id={op_id} attempt={attempt_num}: {err:#}"
                        );
                        if let Err(read_err) = failed {
                            warning
                                .push_str(&format!("; failed to load local receipt: {read_err:#}"));
                        }
                        return Some(warning);
                    }
                };
                rec.receipt_persisted = false;
                rec.pending_persist_warning = Some(format!(
                    "verification completed (verify_status={}) for op_id={op_id} attempt={attempt_num}, but failed to persist final verification status in SQLite: {err:#}; verification result will not survive daemon restart",
                    verify_status_label(verify_status)
                ));
                rec
            }
        };
        let warning = rec.pending_persist_warning.clone();
        let clues = verify_report.map(|report| {
            let paths: Vec<_> = rec.response.files.iter().map(|f| f.path.clone()).collect();
            (
                rec.worktree_root.clone(),
                paths,
                report,
                rec.latest_verify_req_ns / 1_000_000,
            )
        });
        self.recent_ops.lock().upsert(rec);
        if let Some((root, files, report, started_ms)) = clues {
            self.record_verify_outcome_for_fix_clues(&root, &files, &report, started_ms)
                .await;
        }
        warning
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
                let wt_id = self.worktree_id_for(&rec.worktree_root);
                self.backfill_unpersisted_op_record(&mut rec, &wt_id).await;
                if rec.receipt_persisted {
                    remove_tx_committed_artifacts_locked(&self.repo, op_id);
                }
            }
            return Ok(Some(rec.into_status()));
        }

        let (expected_attempt, expected_instance) =
            (rec.verify_attempt, rec.active_verify_instance.clone());
        let result = self
            .change_verify_record(op_id, "verify_recovery", Some(rec.clone()), move |cur| {
                if !cur.in_progress
                    || cur.verify_attempt != expected_attempt
                    || cur.active_verify_instance != expected_instance
                {
                    return false;
                }
                Self::apply_orphaned_op_interruption(cur);
                true
            })
            .await;
        rec = match result {
            VerifyWrite::Saved(updated) | VerifyWrite::Unchanged(updated) => updated,
            VerifyWrite::Missing => unreachable!("the operation supplied the seed receipt"),
            VerifyWrite::Failed(err, proposed) => {
                let mut interrupted = proposed.unwrap_or_else(|| {
                    Self::apply_orphaned_op_interruption(&mut rec);
                    rec
                });
                interrupted.receipt_persisted = false;
                interrupted.pending_persist_warning = Some(format!(
                    "verification for op_id={op_id} was marked interrupted, but failed to persist status in SQLite: {err:#}"
                ));
                interrupted
            }
        };
        self.recent_ops.lock().upsert(rec.clone());
        Ok(Some(rec.into_status()))
    }

    pub async fn apply(&self, req: ApplyRequest) -> Result<ApplyResponse> {
        self.apply_cancellable(req, None, OlemMode::default()).await
    }

    pub async fn apply_cancellable(
        &self,
        req: ApplyRequest,
        cancel_state: Option<Arc<AtomicU8>>,
        mode: OlemMode,
    ) -> Result<ApplyResponse> {
        let root = self.resolve_root(req.worktree_root.as_ref())?;
        let verify_scope = req.verify;

        let (op_id, mut resp, hashes, _) = self
            .apply_commit_only_cancellable(req, cancel_state)
            .await?;
        if let Some(vreq) =
            verification_after_commit(&root, verify_scope, mode, &resp, hashes).await
        {
            let start = self.begin_op_verify(&op_id).await;
            let pure_verify_error = match olem_verify::run_verify_with_outlines(
                &root,
                &vreq,
                &self.store,
                self.explore_metrics.clone(),
            )
            .await
            {
                Ok(vresp) => {
                    resp.verify_status = vresp.status();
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
            let persist_warn = self
                .finish_op_verify(
                    &op_id,
                    start,
                    resp.verify_report.as_ref(),
                    pure_verify_error.clone(),
                )
                .await;
            resp.error = merge_optional_errors(
                pure_verify_error,
                merge_optional_errors(resp.error.take(), persist_warn),
            );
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
