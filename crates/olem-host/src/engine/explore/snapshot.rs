use super::*;

pub(super) async fn open(
    root: &Path,
    req: &mut ExploreRequest,
    slices: &mut Vec<SliceRequest>,
    outlines: &[String],
) -> Result<Option<SourceSnapshot>> {
    // A single MCP file query can use the full source budget. Keep the Git
    // result shape for scripts, directory listings and mixed batches.
    let show = if req.economic_budget
        && slices.is_empty()
        && outlines.is_empty()
        && let [ExploreQuery::Git { args }] = req.queries.as_slice()
        && olem_proto::discover_repo_fast(root).is_git_repo
    {
        olem_graph::search::git_show_file(args)
    } else {
        None
    };
    let Some(reference) = req.snapshot_ref().or_else(|| {
        show.as_ref()
            .map(|(r, _)| olem_proto::git_snapshot::SnapshotRef::Git(r.clone()))
    }) else {
        return Ok(None);
    };
    let paths = if let Some((_, path)) = &show {
        vec![path.clone()]
    } else {
        olem_proto::git_snapshot::request_paths(
            &req.queries,
            slices
                .iter()
                .map(|s| s.path.as_str())
                .chain(outlines.iter().map(String::as_str)),
        )
    };
    let root = root.to_owned();
    let tree = olem_proto::spawn_blocking_with_disk_io(move || {
        SourceSnapshot::open_ref(&root, reference, &paths)
    })
    .await??;
    if let Some((_, path)) = show {
        if tree.is_dir(&path) {
            return Ok(None);
        }
        req.queries.clear();
        slices.push(SliceRequest {
            path,
            fresh: true,
            full: true,
            ..Default::default()
        });
    }
    Ok(Some(tree))
}

impl ExploreDocuments {
    pub(super) fn commit(&self) -> Option<&str> {
        self.snapshot.as_ref().map(SourceSnapshot::commit)
    }

    pub(super) fn read_key(&self, path: PathBuf, doc: &ExploreDocument) -> ReadKey {
        ReadKey {
            path,
            hash: doc.hash.clone(),
            git_commit: self.commit().map(str::to_owned),
        }
    }

    pub(super) fn directory(&self, raw: &str) -> Option<PathBuf> {
        let path = self.canonicalize(Path::new(raw)).ok()?;
        let rel = path.strip_prefix(&self.root).ok()?;
        let is_dir = match &self.snapshot {
            Some(tree) => tree.is_dir(&olem_proto::git::slash_path(rel)),
            None => path.is_dir(),
        };
        is_dir.then_some(path)
    }

    pub(super) fn sensitive(&self, path: &Path) -> bool {
        is_sensitive_path(path)
            || self.snapshot.as_ref().is_some_and(|tree| {
                path.strip_prefix(&self.root)
                    .ok()
                    .and_then(|rel| tree.file(&olem_proto::git::slash_path(rel)))
                    .is_some_and(|entry| entry.sensitive)
            })
    }

    fn cached_blob(&self, oid: &String) -> Option<Arc<CachedDocCore>> {
        self.metrics
            .git_sources
            .lock()
            .get_if(oid, |_| true)
            .map(CachedDocCore::new)
    }

    fn decode_blob(&self, oid: String, bytes: Vec<u8>) -> Result<Arc<DecodedSource>> {
        let hash = self.record_source_read(&bytes)?;
        let source = ExploreDocument::index_source(
            DecodedFile::decode_text_owned(bytes),
            hash,
            &self.metrics,
        )?;
        let size = std::mem::size_of::<DecodedSource>()
            + oid.capacity()
            + source.text.capacity()
            + source.hash.capacity()
            + source.line_offsets.capacity() * std::mem::size_of::<usize>();
        self.metrics.git_sources.lock().insert(
            oid,
            Arc::clone(&source),
            size,
            MAX_DOC_CACHE_ENTRIES,
            MAX_GIT_SOURCE_BYTES,
        );
        Ok(source)
    }

    pub(super) fn read_git_core(
        &self,
        tree: &SourceSnapshot,
        canon: &Path,
    ) -> Result<Arc<CachedDocCore>> {
        let rel = olem_proto::git::slash_path(canon.strip_prefix(&self.root)?);
        let oid = tree.blob_id(&rel, MAX_EXPLORE_FILE_BYTES)?.to_owned();
        if let Some(core) = self.cached_blob(&oid) {
            return Ok(core);
        }
        let mut batch =
            tree.read_batch_cancellable(&[&rel], MAX_EXPLORE_FILE_BYTES, Some(&self.scan_cancel))?;
        self.decode_blob(oid, batch.remove(0))
            .map(CachedDocCore::new)
    }

    /// Warm the blob cache only. Charge the request budget in the normal slice
    /// or outline loop so an oversized path cannot reject the rest of the batch.
    pub(super) fn prefetch<'a>(&self, paths: impl IntoIterator<Item = &'a str>) -> Result<()> {
        let Some(tree) = &self.snapshot else {
            return Ok(());
        };
        let mut files = BTreeMap::<String, String>::new();
        const PREFETCH_BYTES: u64 = 8 * 1024 * 1024;
        let mut remaining = PREFETCH_BYTES;
        for path in paths {
            let Ok(canon) = self.canonicalize(Path::new(path)) else {
                continue;
            };
            if self.files.lock().by_path.contains_key(&canon) {
                continue;
            }
            let rel = olem_proto::git::slash_path(canon.strip_prefix(&self.root)?);
            let Some(entry) = tree.file(&rel) else {
                continue;
            };
            if entry.sensitive || entry.size > remaining || is_sensitive_path(&canon) {
                continue;
            }
            let oid = tree.blob_id(&rel, MAX_EXPLORE_FILE_BYTES)?;
            if files.contains_key(oid) || self.metrics.git_sources.lock().entries.contains_key(oid)
            {
                continue;
            }
            remaining -= entry.size;
            files.insert(oid.to_owned(), rel);
        }
        if files.len() < 2 {
            return Ok(());
        }
        self.check_cancelled()?;
        let paths: Vec<_> = files.values().map(String::as_str).collect();
        let blobs =
            tree.read_batch_cancellable(&paths, MAX_EXPLORE_FILE_BYTES, Some(&self.scan_cancel))?;
        for (oid, bytes) in files.into_keys().zip(blobs) {
            self.decode_blob(oid, bytes)?;
        }
        Ok(())
    }
}
