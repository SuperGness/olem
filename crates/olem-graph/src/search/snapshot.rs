use super::*;
use olem_proto::git_snapshot::normalize_path;

#[cfg(test)]
mod tests;

/// Standalone SDK calls also need the selected tree for slices and context redaction.
pub fn execute_explore_with_snapshot(
    root: &Path,
    request: &ExploreRequest,
    snapshot: &GitSnapshot,
    cancel: Option<&AtomicBool>,
    deadline: Option<std::time::Instant>,
) -> Result<ExploreResponse> {
    let paths = request.checked_outline_paths()?;
    let check = || {
        check_scan(cancel)?;
        anyhow::ensure!(
            deadline.is_none_or(|end| std::time::Instant::now() < end),
            "explore scan cancelled"
        );
        Ok::<_, anyhow::Error>(())
    };
    check()?;
    let mut resp = run_queries(
        root,
        request.queries.iter().enumerate(),
        cancel,
        Some(snapshot),
        deadline,
    )?;
    let mut outlines = Vec::new();
    let mut problems = Vec::new();
    for path in paths {
        check()?;
        let rel = match normalize_path(path) {
            Ok(rel) => rel,
            Err(err) => {
                problems.push(format!("{path} ({err})"));
                continue;
            }
        };
        if snapshot.file(&rel).is_some_and(|entry| entry.sensitive) {
            resp.redacted_paths.push(rel);
            continue;
        }
        match snapshot.read(&rel, MAX_SEARCHABLE_FILE_BYTES) {
            Ok(bytes) => outlines.push(extract_outline(
                &rel,
                GrammarId::from_path(Path::new(&rel)),
                &DecodedFile::decode_text_owned(bytes),
            )),
            Err(err) => problems.push(format!("{rel} ({err})")),
        }
    }
    if !outlines.is_empty() || !problems.is_empty() {
        resp.results.push(ExploreResultItem::Outlines { outlines });
        resp.report_unavailable_outlines(&problems);
    }
    resp.redacted_paths.sort();
    resp.redacted_paths.dedup();
    Ok(resp)
}

/// Resolve each revision once per batch. Do not retain or decode several large
/// files concurrently when the caller can only see a prefix of each one.
pub(super) fn show_files(
    root: &Path,
    queries: &mut Vec<(usize, &str)>,
    results: &mut Vec<ExploreResultItem>,
    cancel: Option<&AtomicBool>,
) -> Result<()> {
    let mut groups = BTreeMap::<_, Vec<_>>::new();
    queries.retain(|&(index, args)| {
        let Some((reference, path)) = git_show_file(args) else {
            return true;
        };
        groups
            .entry(reference)
            .or_default()
            .push(((index, args), path));
        false
    });
    for (reference, group) in groups {
        check_scan(cancel)?;
        let (jobs, paths): (Vec<_>, Vec<_>) = group.into_iter().unzip();
        let snapshot = GitSnapshot::open_paths(root, &reference, &paths);
        for ((query_index, args), path) in jobs.into_iter().zip(paths) {
            check_scan(cancel)?;
            let error = |message| ExploreResultItem::Error {
                query_index,
                message: format!("git {args}: {message}"),
            };
            let tree = match &snapshot {
                Ok(tree) => tree,
                Err(err) => {
                    results.push(error(format!("{err:#}")));
                    continue;
                }
            };
            if tree.is_dir(&path) {
                // Leave directory listings to the normal Git command handler.
                queries.push((query_index, args));
                continue;
            }
            // Report historical path errors here. Adding them to worktree
            // redactions would read the current .env to generate a key summary.
            results.push(match tree.read(&path, olem_proto::MAX_EXPLORE_FILE_BYTES) {
                Ok(bytes) => show_prefix(query_index, args, tree.commit(), path, bytes),
                Err(err) => error(format!("{err:#}")),
            });
        }
    }
    Ok(())
}

/// Count only complete delivered lines. The host can reduce this prefix further.
fn show_prefix(
    query_index: usize,
    args: &str,
    commit: &str,
    path: String,
    bytes: Vec<u8>,
) -> ExploreResultItem {
    let mut output = DecodedFile::decode_text_owned(bytes);
    let total_lines = output.lines().count();
    let limit = olem_proto::DEFAULT_TOTAL_INLINE_CAP_BYTES;
    if output.len() > limit {
        let head = &output[..output.floor_char_boundary(limit)];
        output.truncate(head.rfind('\n').map_or(0, |i| i + 1));
        output.shrink_to_fit();
    }
    let end_line = output.lines().count();
    ExploreResultItem::Git {
        query_index,
        args: args.to_owned(),
        output,
        file: Some(olem_proto::GitFileView {
            git_commit: commit.to_owned(),
            path,
            total_lines,
            end_line,
        }),
    }
}

/// The host resolves outlines itself, using the same documents as its source slices.
pub fn execute_explore_snapshot_indexed(
    root: &Path,
    snapshot: &GitSnapshot,
    queries: &[(usize, ExploreQuery)],
    cancel: Option<&AtomicBool>,
) -> Result<ExploreResponse> {
    run_queries(
        root,
        queries.iter().map(|(i, q)| (*i, q)),
        cancel,
        Some(snapshot),
        None,
    )
}

pub(super) fn scope(
    root: &Path,
    snapshot: &GitSnapshot,
    path: Option<&str>,
    glob: Option<&str>,
    redacted_paths: &Mutex<Vec<String>>,
    cancel: Option<&AtomicBool>,
) -> Result<FileSelection> {
    let mut base = normalize_path(path.unwrap_or_default())?;
    if base.is_empty() {
        snapshot.ensure_complete()?;
    }
    if snapshot.file(&base).is_none() && !snapshot.is_dir(&base) {
        if !base.contains('/') && !base.starts_with('.') {
            // A short name may refer to a directory below crates/, packages/, etc.
            snapshot.ensure_complete()?;
        }
        let mut hits = ["crates", "packages", "src", "apps", "libs"]
            .into_iter()
            .filter(|_| !base.contains('/') && !base.starts_with('.'))
            .map(|prefix| format!("{prefix}/{base}"))
            .filter(|name| snapshot.is_dir(name) || snapshot.file(name).is_some());
        let hit = hits
            .next()
            .filter(|_| hits.next().is_none())
            .with_context(|| {
                format!(
                    "path '{base}' does not exist in Git commit {}",
                    snapshot.commit()
                )
            })?;
        base = hit;
    }
    let filter = if let Some(glob) = glob {
        let mut dir = root.join(&base);
        if snapshot.file(&base).is_some() {
            dir.pop();
        }
        let mut builder = OverrideBuilder::new(dir);
        builder
            .add(glob)
            .with_context(|| format!("invalid glob '{glob}'"))?;
        Some(builder.build()?)
    } else {
        None
    };
    let mut files = Vec::new();
    for entry in snapshot.under(&base) {
        check_scan(cancel)?;
        if entry.sensitive {
            record_redacted_git_path(redacted_paths, &entry.path);
            continue;
        }
        let absolute = root.join(&entry.path);
        if filter
            .as_ref()
            .is_some_and(|matcher| !override_matches_entry(matcher, &absolute))
        {
            continue;
        }
        files.push(WalkedFileEntry {
            abs_path: absolute,
            rel_path: entry.path.clone(),
            grammar: GrammarId::from_path(Path::new(&entry.path)),
        });
    }
    Ok(FileSelection {
        files: Arc::new(files),
        selected: None,
    })
}

// Immutable Git objects have no worktree stamp. Keep a small, independent
// trigram Bloom filter for each scanned blob instead of retaining the source.
// A collision can only cause an extra read. The usual matcher verifies hits.
struct TrigramFilter([u64; 32]);

impl TrigramFilter {
    fn bit(trigram: u32) -> (usize, u64) {
        let bit = trigram.wrapping_mul(0x9E37_79B9) >> 21;
        ((bit / 64) as usize, 1 << (bit % 64))
    }

    fn build(text: &str) -> Self {
        let mut filter = Self([0; 32]);
        for &[a, b, c] in text.as_bytes().array_windows() {
            let (word, mask) = Self::bit(crate::trigram::pack_trigram_lower(a, b, c));
            filter.0[word] |= mask;
        }
        filter
    }

    fn possible(&self, queries: &[Vec<u32>]) -> bool {
        queries.iter().any(|required| {
            required.iter().all(|&tri| {
                let (word, mask) = Self::bit(tri);
                self.0[word] & mask != 0
            })
        })
    }
}

static GIT_FILTERS: LazyLock<FileCache<Arc<TrigramFilter>, String>> =
    LazyLock::new(|| FileCache::new(2048, 1536, 8 * 1024 * 1024 / FILE_CACHE_SHARDS));

/// Split the normal ranking window into bounded I/O batches without changing its order.
pub(super) fn scan_chunk(
    snapshot: &GitSnapshot,
    files: &[WalkedFileEntry],
    chunk: &[(usize, u64)],
    queries: &[CompiledQuery],
    trigrams: &[Vec<u32>],
    results: &mut [QueryResults],
    cancel: Option<&AtomicBool>,
) -> Result<()> {
    const BATCH_BYTES: u64 = 8 * 1024 * 1024;
    let mut candidates = chunk
        .iter()
        .filter_map(|&(id, _)| {
            let file = &files[id];
            // A batch is read before scan_file runs. Skip irrelevant languages here
            // so a Rust AST search does not load every asset in the repository.
            if !queries.iter().any(|query| match &query.matcher {
                CompiledMatcher::Ast(m) => builtin_slot(file.grammar)
                    .is_some_and(|slot| m.patterns_by_slot[slot].is_some()),
                _ => true,
            }) {
                return None;
            }
            let entry = snapshot.file(&file.rel_path).expect("selected Git file");
            if entry.size > MAX_SEARCHABLE_FILE_BYTES as u64 {
                olem_proto::record_disk_skip_oversize();
                return None;
            }
            Some((file, entry.size))
        })
        .peekable();
    while candidates.peek().is_some() {
        check_scan(cancel)?;
        let mut batch = Vec::new();
        let mut total = 0;
        while let Some(&(file, size)) = candidates.peek() {
            if !batch.is_empty() && total + size > BATCH_BYTES {
                break;
            }
            candidates.next();
            let mut index_oid = None;
            if !trigrams.is_empty() && size <= FILE_CACHE_MAX_FILE_BYTES {
                let oid = snapshot.blob_id(&file.rel_path, MAX_SEARCHABLE_FILE_BYTES)?;
                if let Some(filter) = GIT_FILTERS.get(&file.abs_path, oid.to_owned()) {
                    if !filter.possible(trigrams) {
                        continue;
                    }
                } else {
                    index_oid = Some(oid);
                }
            }
            batch.push((file, index_oid));
            total += size;
        }
        if batch.is_empty() {
            break;
        }
        let paths: Vec<_> = batch
            .iter()
            .map(|(file, _)| file.rel_path.as_str())
            .collect();
        let blobs = snapshot.read_batch_cancellable(&paths, MAX_SEARCHABLE_FILE_BYTES, cancel)?;
        let bucket = olem_proto::current_disk_io_bucket();
        let scanned = batch
            .into_par_iter()
            .zip(blobs)
            .map(|((file, index_oid), bytes)| {
                check_scan(cancel)?;
                let _guard = olem_proto::attach_disk_io_bucket(bucket.clone());
                scan_file(file, u64::MAX, queries, results, || {
                    let Some(text) = decode_file_bytes_owned(bytes) else {
                        olem_proto::record_disk_skip_binary();
                        return Ok(None);
                    };
                    if let Some(oid) = index_oid {
                        let weight = std::mem::size_of::<TrigramFilter>()
                            + file.abs_path.as_os_str().len()
                            + oid.len();
                        GIT_FILTERS.insert(
                            &file.abs_path,
                            oid.to_owned(),
                            Arc::new(TrigramFilter::build(&text)),
                            weight,
                        );
                    }
                    let ends = build_line_ends(text.as_bytes());
                    Ok(Some((Arc::from(text), ends, None)))
                })
            })
            .collect::<Result<Vec<_>>>()?;
        accumulate_scanned_files(scanned, queries, results);
    }
    Ok(())
}
