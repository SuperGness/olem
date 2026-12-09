use parking_lot::RwLock;
use rayon::prelude::*;
use regex_syntax::ParserBuilder;
use regex_syntax::hir::{Class, ClassBytes, ClassUnicode, Hir, HirKind};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::search::{
    FILE_CACHE_MAX_FILE_BYTES, FileStamp, STAT_COHERENCE_LEASE_MS, WalkedFileEntry,
    collect_walk_files_cached, current_walk_invalidation_epoch, decode_file_bytes_for_search,
    file_stamp_from_meta, now_monotonic_ms, path_stamp,
};

pub const TRIGRAM_MIN_FILES: usize = 512;
const TRIGRAM_MAX_DIRTY_FILES: usize = 512;
const TRIGRAM_MAX_INTERSECT_TERMS: usize = 6;
const TRIGRAM_BUILD_FILE_BATCH: usize = 64;
const TRIGRAM_BUILD_SHARDS: usize = 64;
const TRIGRAM_CACHE_MAX_ROOTS: usize = 4;
const TRIGRAM_CACHE_MAX_TOTAL_BYTES: usize = 96 * 1024 * 1024;
// Builder maps cost up to ~9x the finished index, so they get a wider ceiling than the cache budget.
const TRIGRAM_BUILD_TRANSIENT_FACTOR: usize = 16;
const FINISHED_DICT_ENTRY_BYTES: usize = std::mem::size_of::<(u32, (u32, u32))>();
const UNIVERSAL_STOP_OFFSET: u32 = u32::MAX;

#[inline]
pub fn pack_trigram_lower(b0: u8, b1: u8, b2: u8) -> u32 {
    ((b0.to_ascii_lowercase() as u32) << 16)
        | ((b1.to_ascii_lowercase() as u32) << 8)
        | (b2.to_ascii_lowercase() as u32)
}

#[inline]
fn trigram_shard(tri: u32) -> usize {
    ((tri.wrapping_mul(0x9E37_79B1)) >> 26) as usize & (TRIGRAM_BUILD_SHARDS - 1)
}

fn push_varint_u32(mut val: u32, buf: &mut Vec<u8>) {
    while val >= 0x80 {
        buf.push(((val as u8) & 0x7F) | 0x80);
        val >>= 7;
    }
    buf.push(val as u8);
}

fn decode_posting_list(mut slice: &[u8], out: &mut Vec<u32>) {
    out.clear();
    let mut prev = 0u32;
    let mut first = true;
    while !slice.is_empty() {
        let mut val = 0u32;
        let mut shift = 0u32;
        loop {
            if slice.is_empty() {
                return;
            }
            let b = slice[0];
            slice = &slice[1..];
            val |= ((b & 0x7F) as u32) << shift;
            if (b & 0x80) == 0 {
                break;
            }
            shift += 7;
        }
        let fid = if first {
            first = false;
            val
        } else {
            prev + val
        };
        prev = fid;
        out.push(fid);
    }
}

fn intersect_sorted_u32_in_place(acc: &mut Vec<u32>, other: &[u32]) {
    let mut w = 0usize;
    let mut i = 0usize;
    let mut j = 0usize;
    while i < acc.len() && j < other.len() {
        let a = acc[i];
        let b = other[j];
        if a == b {
            acc[w] = a;
            w += 1;
            i += 1;
            j += 1;
        } else if a < b {
            i += 1;
        } else {
            j += 1;
        }
    }
    acc.truncate(w);
}

struct PostingBuilder {
    last_fid: u32,
    df: u32,
    dropped: bool,
    buf: Vec<u8>,
}

#[derive(Clone)]
enum DirtyFileSpec {
    Oversize,
    Trigrams(Arc<Vec<u32>>),
}

struct TrigramSyncState {
    synced_files: Arc<Vec<WalkedFileEntry>>,
    synced_stamps: Vec<Option<FileStamp>>,
    base_to_synced: Option<Arc<Vec<u32>>>,
    dirty_map: HashMap<usize, DirtyFileSpec>,
    watch_seq: u64,
    verified_epoch: u64,
    verified_ms: u64,
}

pub struct RootTrigramIndex {
    base_files: Arc<Vec<WalkedFileEntry>>,
    oversize_base_fids: Vec<u32>,
    /// `tri -> (byte_offset, byte_len)` into `arena`, or `(UNIVERSAL_STOP_OFFSET, df)` for stop-trigrams.
    dict: HashMap<u32, (u32, u32)>,
    arena: Vec<u8>,
    approx_bytes: usize,
    build_generation: u64,
    last_access: AtomicU64,
    sync: parking_lot::Mutex<TrigramSyncState>,
}

static TRIGRAM_TICK: AtomicU64 = AtomicU64::new(1);
static TRIGRAM_BUILD_GEN: AtomicU64 = AtomicU64::new(0);

fn next_tick() -> u64 {
    TRIGRAM_TICK.fetch_add(1, Ordering::Relaxed)
}

fn trigram_cache() -> &'static RwLock<HashMap<PathBuf, Arc<RootTrigramIndex>>> {
    static CACHE: OnceLock<RwLock<HashMap<PathBuf, Arc<RootTrigramIndex>>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

pub fn trigram_index_stats(root: &Path) -> Option<(usize, usize, u64)> {
    let canon = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let guard = trigram_cache().read();
    guard.get(&canon).map(|idx| {
        let cur_len = idx.sync.lock().synced_files.len();
        (cur_len, idx.approx_bytes, idx.build_generation)
    })
}

struct TrigramBuildState {
    files: std::sync::Weak<Vec<WalkedFileEntry>>,
    epoch: u64,
    budget: usize,
    building: bool,
    last_access: u64,
}

fn trigram_build_states() -> &'static parking_lot::Mutex<HashMap<PathBuf, TrigramBuildState>> {
    static STATES: OnceLock<parking_lot::Mutex<HashMap<PathBuf, TrigramBuildState>>> =
        OnceLock::new();
    STATES.get_or_init(|| parking_lot::Mutex::new(HashMap::new()))
}

#[derive(Debug, PartialEq, Eq)]
enum TrigramBuildError {
    Skipped,
    OverBudget,
}

pub fn clear_trigram_caches() {
    trigram_cache().write().clear();
    trigram_build_states()
        .lock()
        .retain(|_, state| state.building);
}

enum FileExtractOutcome {
    Indexed {
        stamp: Option<FileStamp>,
        trigrams: Vec<u32>,
    },
    Oversize {
        stamp: Option<FileStamp>,
    },
    BinaryOrMissing {
        stamp: Option<FileStamp>,
    },
}

fn extract_file_trigrams(abs_path: &Path) -> FileExtractOutcome {
    let Ok(meta) = std::fs::metadata(abs_path) else {
        return FileExtractOutcome::BinaryOrMissing { stamp: None };
    };
    let stamp = file_stamp_from_meta(&meta);
    if meta.len() > FILE_CACHE_MAX_FILE_BYTES {
        return FileExtractOutcome::Oversize { stamp };
    }
    let Ok(bytes) = std::fs::read(abs_path) else {
        return FileExtractOutcome::BinaryOrMissing { stamp };
    };
    let Some(text) = decode_file_bytes_for_search(&bytes) else {
        return FileExtractOutcome::BinaryOrMissing { stamp };
    };
    let tb = text.as_bytes();
    if tb.len() < 3 {
        return FileExtractOutcome::Indexed {
            stamp,
            trigrams: Vec::new(),
        };
    }
    let mut tris = Vec::with_capacity(tb.len().min(4096));
    for w in tb.windows(3) {
        if w[0] == b'\n'
            || w[0] == b'\r'
            || w[1] == b'\n'
            || w[1] == b'\r'
            || w[2] == b'\n'
            || w[2] == b'\r'
        {
            continue;
        }
        tris.push(pack_trigram_lower(w[0], w[1], w[2]));
    }
    tris.sort_unstable();
    tris.dedup();
    FileExtractOutcome::Indexed {
        stamp,
        trigrams: tris,
    }
}

impl RootTrigramIndex {
    fn build(
        canon_root: &Path,
        files: Arc<Vec<WalkedFileEntry>>,
        cancel: Option<&AtomicBool>,
        budget: usize,
    ) -> Result<Arc<RootTrigramIndex>, TrigramBuildError> {
        let n_files = files.len();
        if n_files < TRIGRAM_MIN_FILES || cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err(TrigramBuildError::Skipped);
        }
        let stamp_bytes = n_files.saturating_mul(std::mem::size_of::<Option<FileStamp>>());
        let mut build_bytes = stamp_bytes;
        if build_bytes > budget || n_files > u32::MAX as usize {
            return Err(TrigramBuildError::OverBudget);
        }
        let transient_limit = budget.saturating_mul(TRIGRAM_BUILD_TRANSIENT_FACTOR);
        let mut dict_entries = 0usize;
        let stop_df = ((n_files / 2) as u32).max(64);
        let mut stamps: Vec<Option<FileStamp>> = Vec::with_capacity(n_files);
        let mut oversize_fids: Vec<u32> = Vec::new();
        let mut shard_maps: Vec<HashMap<u32, PostingBuilder>> =
            (0..TRIGRAM_BUILD_SHARDS).map(|_| HashMap::new()).collect();

        for (batch_idx, chunk) in files.chunks(TRIGRAM_BUILD_FILE_BATCH).enumerate() {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                return Err(TrigramBuildError::Skipped);
            }
            let base_fid = (batch_idx * TRIGRAM_BUILD_FILE_BATCH) as u32;
            let extracted: Vec<FileExtractOutcome> = chunk
                .par_iter()
                .map(|fe| extract_file_trigrams(&fe.abs_path))
                .collect();

            let mut extracted_bytes: usize = extracted
                .iter()
                .map(|item| match item {
                    FileExtractOutcome::Indexed { trigrams, .. } => trigrams.capacity() * 4,
                    _ => 0,
                })
                .sum();
            if build_bytes.saturating_add(extracted_bytes) > transient_limit {
                return Err(TrigramBuildError::OverBudget);
            }
            for (local_i, item) in extracted.into_iter().enumerate() {
                let fid = base_fid + local_i as u32;
                let trigrams = match item {
                    FileExtractOutcome::Indexed { stamp, trigrams } => {
                        stamps.push(stamp);
                        trigrams
                    }
                    FileExtractOutcome::Oversize { stamp } => {
                        stamps.push(stamp);
                        let old_cap = oversize_fids.capacity();
                        oversize_fids.push(fid);
                        build_bytes += (oversize_fids.capacity() - old_cap) * 4;
                        continue;
                    }
                    FileExtractOutcome::BinaryOrMissing { stamp } => {
                        stamps.push(stamp);
                        continue;
                    }
                };
                for (i, &tri) in trigrams.iter().enumerate() {
                    if i % 4096 == 0 && cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                        return Err(TrigramBuildError::Skipped);
                    }
                    let map = &mut shard_maps[trigram_shard(tri)];
                    let old_cap = map.capacity();
                    let entry = map.entry(tri).or_insert_with(|| PostingBuilder {
                        last_fid: 0,
                        df: 0,
                        dropped: false,
                        buf: Vec::new(),
                    });
                    let old_buf_cap = entry.buf.capacity();
                    if entry.df == 0 {
                        dict_entries += 1;
                    }
                    entry.df += 1;
                    if !entry.dropped {
                        if entry.df > stop_df {
                            entry.dropped = true;
                            entry.buf = Vec::new();
                        } else {
                            let delta = if entry.df == 1 {
                                fid
                            } else {
                                fid - entry.last_fid
                            };
                            push_varint_u32(delta, &mut entry.buf);
                            entry.last_fid = fid;
                        }
                    }
                    build_bytes = build_bytes - old_buf_cap + entry.buf.capacity();
                    build_bytes += (map.capacity() - old_cap)
                        * (std::mem::size_of::<(u32, PostingBuilder)>() + 1);
                    // The dictionary only grows, so this floor of the finished size can abort early.
                    let finished_floor = stamp_bytes + dict_entries * FINISHED_DICT_ENTRY_BYTES;
                    if finished_floor > budget
                        || build_bytes.saturating_add(extracted_bytes) > transient_limit
                    {
                        return Err(TrigramBuildError::OverBudget);
                    }
                }
                extracted_bytes -= trigrams.capacity() * 4;
            }
        }

        let total_dict_entries: usize = shard_maps.iter().map(HashMap::len).sum();
        let total_arena_bytes: usize = shard_maps
            .iter()
            .flat_map(|m| m.values())
            .map(|b| b.buf.len())
            .sum();
        let finished_bytes = stamp_bytes
            .saturating_add(total_arena_bytes)
            .saturating_add(total_dict_entries.saturating_mul(FINISHED_DICT_ENTRY_BYTES));
        if total_arena_bytes > u32::MAX as usize - 1
            || finished_bytes > budget
            || build_bytes.saturating_add(finished_bytes) > transient_limit
        {
            return Err(TrigramBuildError::OverBudget);
        }

        let mut dict = HashMap::with_capacity(total_dict_entries);
        let mut arena = Vec::with_capacity(total_arena_bytes);
        for map in shard_maps {
            for (tri, builder) in map {
                if builder.dropped {
                    dict.insert(tri, (UNIVERSAL_STOP_OFFSET, builder.df));
                } else {
                    let off = arena.len() as u32;
                    let len = builder.buf.len() as u32;
                    arena.extend_from_slice(&builder.buf);
                    dict.insert(tri, (off, len));
                }
            }
        }
        arena.shrink_to_fit();

        let approx_bytes = arena.capacity()
            + dict.capacity() * FINISHED_DICT_ENTRY_BYTES
            + stamps.capacity() * std::mem::size_of::<Option<FileStamp>>()
            + oversize_fids.capacity() * std::mem::size_of::<u32>();
        if approx_bytes > budget {
            return Err(TrigramBuildError::OverBudget);
        }

        let generation = TRIGRAM_BUILD_GEN.fetch_add(1, Ordering::Relaxed) + 1;
        let mut dirty_map = HashMap::with_capacity(oversize_fids.len());
        for &ov in &oversize_fids {
            dirty_map.insert(ov as usize, DirtyFileSpec::Oversize);
        }
        let init_watch_seq = crate::fswatch::ensure_root_watcher(canon_root, None).unwrap_or(0);
        Ok(Arc::new(RootTrigramIndex {
            base_files: Arc::clone(&files),
            oversize_base_fids: oversize_fids,
            dict,
            arena,
            approx_bytes,
            build_generation: generation,
            last_access: AtomicU64::new(next_tick()),
            sync: parking_lot::Mutex::new(TrigramSyncState {
                synced_files: files,
                synced_stamps: stamps,
                base_to_synced: None,
                dirty_map,
                watch_seq: init_watch_seq,
                verified_epoch: current_walk_invalidation_epoch(),
                verified_ms: now_monotonic_ms(),
            }),
        }))
    }
}

struct ReconciledIndex {
    index: Arc<RootTrigramIndex>,
    base_to_synced: Option<Arc<Vec<u32>>>,
    dirty_entries: Vec<(usize, DirtyFileSpec)>,
}

fn classify_dirty_file(abs_path: &Path) -> (Option<FileStamp>, DirtyFileSpec) {
    match extract_file_trigrams(abs_path) {
        FileExtractOutcome::Indexed { stamp, trigrams } => {
            (stamp, DirtyFileSpec::Trigrams(Arc::new(trigrams)))
        }
        FileExtractOutcome::Oversize { stamp } => (stamp, DirtyFileSpec::Oversize),
        FileExtractOutcome::BinaryOrMissing { stamp } => {
            (stamp, DirtyFileSpec::Trigrams(Arc::new(Vec::new())))
        }
    }
}

fn try_reconcile_existing(
    canon_root: &Path,
    idx: &Arc<RootTrigramIndex>,
    root_files: &Arc<Vec<WalkedFileEntry>>,
) -> Option<ReconciledIndex> {
    let cur_epoch = current_walk_invalidation_epoch();
    let now_ms = now_monotonic_ms();
    let mut sync = idx.sync.lock();

    if Arc::ptr_eq(&sync.synced_files, root_files) {
        if sync.synced_files.len() >= 1024 && sync.verified_epoch == cur_epoch {
            match crate::fswatch::query_watch_delta(canon_root, sync.watch_seq) {
                crate::fswatch::WatchDelta::Events { latest_seq, events } => {
                    for ev in events {
                        if let Ok(rel) = ev.abs_path.strip_prefix(canon_root) {
                            let rel_norm = rel.to_string_lossy().replace('\\', "/");
                            if let Ok(pos) = sync
                                .synced_files
                                .binary_search_by(|fe| fe.rel_path.as_str().cmp(&rel_norm))
                            {
                                let (st, spec) =
                                    classify_dirty_file(&sync.synced_files[pos].abs_path);
                                sync.synced_stamps[pos] = st;
                                sync.dirty_map.insert(pos, spec);
                            }
                        }
                    }
                    if sync.dirty_map.len() > TRIGRAM_MAX_DIRTY_FILES + idx.oversize_base_fids.len()
                    {
                        return None;
                    }
                    sync.watch_seq = latest_seq;
                    sync.verified_ms = now_ms;
                    idx.last_access.store(next_tick(), Ordering::Relaxed);
                    let mut dirty_entries: Vec<(usize, DirtyFileSpec)> = sync
                        .dirty_map
                        .iter()
                        .map(|(&k, v)| (k, v.clone()))
                        .collect();
                    dirty_entries.sort_unstable_by_key(|&(k, _)| k);
                    return Some(ReconciledIndex {
                        index: Arc::clone(idx),
                        base_to_synced: sync.base_to_synced.clone(),
                        dirty_entries,
                    });
                }
                crate::fswatch::WatchDelta::Unsupported
                    if sync.synced_files.len() >= 4096
                        && now_ms.saturating_sub(sync.verified_ms) <= STAT_COHERENCE_LEASE_MS =>
                {
                    idx.last_access.store(next_tick(), Ordering::Relaxed);
                    let mut dirty_entries: Vec<(usize, DirtyFileSpec)> = sync
                        .dirty_map
                        .iter()
                        .map(|(&k, v)| (k, v.clone()))
                        .collect();
                    dirty_entries.sort_unstable_by_key(|&(k, _)| k);
                    return Some(ReconciledIndex {
                        index: Arc::clone(idx),
                        base_to_synced: sync.base_to_synced.clone(),
                        dirty_entries,
                    });
                }
                crate::fswatch::WatchDelta::Unsupported
                | crate::fswatch::WatchDelta::Overflow(_) => {}
            }
        }

        // Full parallel stat reconciliation against `sync.synced_stamps` (e.g. after explicit epoch bump)
        let changed: Vec<usize> = sync
            .synced_files
            .par_iter()
            .zip(sync.synced_stamps.par_iter())
            .enumerate()
            .filter_map(|(fi, (fe, saved_st))| {
                if path_stamp(&fe.abs_path) != *saved_st {
                    Some(fi)
                } else {
                    None
                }
            })
            .collect();
        if sync.dirty_map.len() + changed.len()
            > TRIGRAM_MAX_DIRTY_FILES + idx.oversize_base_fids.len()
        {
            return None;
        }
        let extracted: Vec<(usize, Option<FileStamp>, DirtyFileSpec)> = changed
            .into_par_iter()
            .map(|fi| {
                let (st, spec) = classify_dirty_file(&sync.synced_files[fi].abs_path);
                (fi, st, spec)
            })
            .collect();
        for (fi, st, spec) in extracted {
            sync.synced_stamps[fi] = st;
            sync.dirty_map.insert(fi, spec);
        }
        if sync.dirty_map.len() > TRIGRAM_MAX_DIRTY_FILES + idx.oversize_base_fids.len() {
            return None;
        }
        sync.verified_epoch = cur_epoch;
        sync.verified_ms = now_ms;
        sync.watch_seq = match crate::fswatch::query_watch_delta(canon_root, sync.watch_seq) {
            crate::fswatch::WatchDelta::Events { latest_seq, .. }
            | crate::fswatch::WatchDelta::Overflow(latest_seq) => latest_seq,
            crate::fswatch::WatchDelta::Unsupported => 0,
        };
        idx.last_access.store(next_tick(), Ordering::Relaxed);
        let mut dirty_entries: Vec<(usize, DirtyFileSpec)> = sync
            .dirty_map
            .iter()
            .map(|(&k, v)| (k, v.clone()))
            .collect();
        dirty_entries.sort_unstable_by_key(|&(k, _)| k);
        return Some(ReconciledIndex {
            index: Arc::clone(idx),
            base_to_synced: sync.base_to_synced.clone(),
            dirty_entries,
        });
    }

    // File set changed (`!Arc::ptr_eq(&sync.synced_files, root_files)`):
    // 1. Align `base_files` -> `root_files` once in memory (`O(N)` string comparison, zero syscalls)
    let base_slice = idx.base_files.as_slice();
    let new_slice = root_files.as_slice();
    let mut base_to_new = vec![u32::MAX; base_slice.len()];
    let mut added_vs_base: Vec<usize> = Vec::new();
    let mut deleted_vs_base = 0usize;
    let mut bi = 0usize;
    let mut nj = 0usize;
    while bi < base_slice.len() && nj < new_slice.len() {
        match base_slice[bi].rel_path.cmp(&new_slice[nj].rel_path) {
            std::cmp::Ordering::Equal => {
                base_to_new[bi] = nj as u32;
                bi += 1;
                nj += 1;
            }
            std::cmp::Ordering::Less => {
                deleted_vs_base += 1;
                bi += 1;
            }
            std::cmp::Ordering::Greater => {
                added_vs_base.push(nj);
                nj += 1;
            }
        }
        if deleted_vs_base + added_vs_base.len() > TRIGRAM_MAX_DIRTY_FILES {
            return None;
        }
    }
    deleted_vs_base += base_slice.len() - bi;
    while nj < new_slice.len() {
        added_vs_base.push(nj);
        nj += 1;
        if deleted_vs_base + added_vs_base.len() > TRIGRAM_MAX_DIRTY_FILES {
            return None;
        }
    }
    if deleted_vs_base + added_vs_base.len() > TRIGRAM_MAX_DIRTY_FILES {
        return None;
    }

    // 2. Carry forward `synced_stamps` and `dirty_map` from `prev_synced` -> `root_files` without 60k stats!
    let prev_slice = sync.synced_files.as_slice();
    let mut new_stamps: Vec<Option<FileStamp>> = vec![None; new_slice.len()];
    let mut new_dirty_map: HashMap<usize, DirtyFileSpec> = HashMap::new();
    let mut need_extract: Vec<usize> = Vec::new();

    for &ov_base in &idx.oversize_base_fids {
        let mapped = base_to_new[ov_base as usize];
        if mapped != u32::MAX {
            new_dirty_map.insert(mapped as usize, DirtyFileSpec::Oversize);
        }
    }

    let watch_delta = crate::fswatch::query_watch_delta(canon_root, sync.watch_seq);
    let need_full_stat = sync.verified_epoch != cur_epoch
        || matches!(
            watch_delta,
            crate::fswatch::WatchDelta::Unsupported | crate::fswatch::WatchDelta::Overflow(_)
        );
    let mut watch_dirty_rels: std::collections::HashSet<String> = std::collections::HashSet::new();
    let next_watch_seq = match watch_delta {
        crate::fswatch::WatchDelta::Events { latest_seq, events } => {
            for ev in events {
                if let Ok(rel) = ev.abs_path.strip_prefix(canon_root) {
                    watch_dirty_rels.insert(rel.to_string_lossy().replace('\\', "/"));
                }
            }
            latest_seq
        }
        crate::fswatch::WatchDelta::Overflow(s) => s,
        crate::fswatch::WatchDelta::Unsupported => 0,
    };

    let mut pi = 0usize;
    let mut qj = 0usize;
    let mut matched_prev_new: Vec<(usize, usize)> = Vec::with_capacity(new_slice.len());
    while pi < prev_slice.len() && qj < new_slice.len() {
        match prev_slice[pi].rel_path.cmp(&new_slice[qj].rel_path) {
            std::cmp::Ordering::Equal => {
                new_stamps[qj] = sync.synced_stamps[pi];
                if let Some(prev_spec) = sync.dirty_map.get(&pi) {
                    new_dirty_map.insert(qj, prev_spec.clone());
                }
                if watch_dirty_rels.contains(&new_slice[qj].rel_path) {
                    need_extract.push(qj);
                } else {
                    matched_prev_new.push((pi, qj));
                }
                pi += 1;
                qj += 1;
            }
            std::cmp::Ordering::Less => {
                pi += 1;
            }
            std::cmp::Ordering::Greater => {
                need_extract.push(qj);
                qj += 1;
            }
        }
    }
    while qj < new_slice.len() {
        need_extract.push(qj);
        qj += 1;
    }

    if need_full_stat {
        let extra_changed: Vec<usize> = matched_prev_new
            .par_iter()
            .filter_map(|&(prev_idx, cur_idx)| {
                if path_stamp(&new_slice[cur_idx].abs_path) != sync.synced_stamps[prev_idx] {
                    Some(cur_idx)
                } else {
                    None
                }
            })
            .collect();
        need_extract.extend(extra_changed);
    }
    need_extract.sort_unstable();
    need_extract.dedup();

    if new_dirty_map.len() + need_extract.len()
        > TRIGRAM_MAX_DIRTY_FILES + idx.oversize_base_fids.len()
    {
        return None;
    }

    let newly_classified: Vec<(usize, Option<FileStamp>, DirtyFileSpec)> = need_extract
        .into_par_iter()
        .map(|cur_idx| {
            let (st, spec) = classify_dirty_file(&new_slice[cur_idx].abs_path);
            (cur_idx, st, spec)
        })
        .collect();
    for (cur_idx, st, spec) in newly_classified {
        new_stamps[cur_idx] = st;
        new_dirty_map.insert(cur_idx, spec);
    }

    if new_dirty_map.len() > TRIGRAM_MAX_DIRTY_FILES + idx.oversize_base_fids.len() {
        return None;
    }

    // 3. Persist merged state into `idx.sync` so subsequent queries hit `Arc::ptr_eq` in 0.4ms!
    let base_map_arc = Some(Arc::new(base_to_new));
    sync.synced_files = Arc::clone(root_files);
    sync.synced_stamps = new_stamps;
    sync.base_to_synced = base_map_arc.clone();
    sync.dirty_map = new_dirty_map;
    sync.watch_seq = next_watch_seq;
    sync.verified_epoch = cur_epoch;
    sync.verified_ms = now_ms;
    idx.last_access.store(next_tick(), Ordering::Relaxed);

    let mut dirty_entries: Vec<(usize, DirtyFileSpec)> = sync
        .dirty_map
        .iter()
        .map(|(&k, v)| (k, v.clone()))
        .collect();
    dirty_entries.sort_unstable_by_key(|&(k, _)| k);

    Some(ReconciledIndex {
        index: Arc::clone(idx),
        base_to_synced: base_map_arc,
        dirty_entries,
    })
}

struct TrigramBuildPermit<'a>(&'a Path);

impl Drop for TrigramBuildPermit<'_> {
    fn drop(&mut self) {
        let mut states = trigram_build_states().lock();
        if states.get(self.0).is_some_and(|state| state.building) {
            states.remove(self.0);
        }
    }
}

fn ensure_reconciled_index(
    canon_root: &Path,
    root_files: &Arc<Vec<WalkedFileEntry>>,
    cancel: Option<&AtomicBool>,
) -> Option<ReconciledIndex> {
    ensure_reconciled_index_with_budget(
        canon_root,
        root_files,
        cancel,
        TRIGRAM_CACHE_MAX_TOTAL_BYTES,
    )
}

fn ensure_reconciled_index_with_budget(
    canon_root: &Path,
    root_files: &Arc<Vec<WalkedFileEntry>>,
    cancel: Option<&AtomicBool>,
    budget: usize,
) -> Option<ReconciledIndex> {
    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        return None;
    }
    let existing = {
        let guard = trigram_cache().read();
        guard.get(canon_root).cloned()
    };
    if let Some(ref idx) = existing
        && let Some(rec) = try_reconcile_existing(canon_root, idx, root_files)
    {
        return Some(rec);
    }

    {
        let mut states = trigram_build_states().lock();
        let epoch = current_walk_invalidation_epoch();
        if let Some(state) = states.get_mut(canon_root)
            && (state.building
                || (state.epoch == epoch
                    && state.budget == budget
                    && state.files.ptr_eq(&Arc::downgrade(root_files))))
        {
            return None;
        }
        while states.len() >= TRIGRAM_CACHE_MAX_ROOTS {
            let victim = states
                .iter()
                .filter(|(_, state)| !state.building)
                .min_by_key(|(_, state)| state.last_access)
                .map(|(root, _)| root.clone())?;
            states.remove(&victim);
        }
        states.insert(
            canon_root.to_path_buf(),
            TrigramBuildState {
                files: Arc::downgrade(root_files),
                epoch,
                budget,
                building: true,
                last_access: next_tick(),
            },
        );
    }
    let _permit = TrigramBuildPermit(canon_root);

    if existing.is_none()
        && persist_enabled()
        && let Some(loaded) = load_persisted_index(canon_root)
    {
        if loaded.approx_bytes <= budget
            && admit_to_trigram_cache(canon_root, &loaded)
            && let Some(rec) = try_reconcile_existing(canon_root, &loaded, root_files)
        {
            TRIGRAM_DISK_LOADS.fetch_add(1, Ordering::Relaxed);
            return Some(rec);
        }
        {
            let mut guard = trigram_cache().write();
            if guard
                .get(canon_root)
                .is_some_and(|cur| Arc::ptr_eq(cur, &loaded))
            {
                guard.remove(canon_root);
            }
        }
        remove_persisted_index(canon_root);
    }

    let build_start_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let built = match RootTrigramIndex::build(canon_root, Arc::clone(root_files), cancel, budget) {
        Ok(built) => built,
        Err(TrigramBuildError::OverBudget) => {
            if let Some(state) = trigram_build_states().lock().get_mut(canon_root) {
                state.building = false;
            }
            trigram_cache().write().remove(canon_root);
            return None;
        }
        Err(TrigramBuildError::Skipped) => return None,
    };
    TRIGRAM_FULL_BUILDS.fetch_add(1, Ordering::Relaxed);
    let dirty_entries: Vec<(usize, DirtyFileSpec)> = built
        .oversize_base_fids
        .iter()
        .map(|&f| (f as usize, DirtyFileSpec::Oversize))
        .collect();

    if admit_to_trigram_cache(canon_root, &built) && persist_enabled() {
        let stamps = built.sync.lock().synced_stamps.clone();
        spawn_persist_index(canon_root, Arc::clone(&built), stamps, build_start_secs);
    }

    Some(ReconciledIndex {
        index: built,
        base_to_synced: None,
        dirty_entries,
    })
}

fn admit_to_trigram_cache(canon_root: &Path, built: &Arc<RootTrigramIndex>) -> bool {
    if built.approx_bytes > TRIGRAM_CACHE_MAX_TOTAL_BYTES {
        return false;
    }
    let mut guard = trigram_cache().write();
    guard.remove(canon_root);
    let mut total_bytes: usize = guard.values().map(|v| v.approx_bytes).sum();
    while !guard.is_empty()
        && (guard.len() >= TRIGRAM_CACHE_MAX_ROOTS
            || total_bytes + built.approx_bytes > TRIGRAM_CACHE_MAX_TOTAL_BYTES)
    {
        let Some(victim_key) = guard
            .iter()
            .min_by_key(|(_, v)| v.last_access.load(Ordering::Relaxed))
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        if let Some(removed) = guard.remove(&victim_key) {
            total_bytes = total_bytes.saturating_sub(removed.approx_bytes);
        }
    }
    guard.insert(canon_root.to_path_buf(), Arc::clone(built));
    true
}

static TRIGRAM_FULL_BUILDS: AtomicU64 = AtomicU64::new(0);
static TRIGRAM_DISK_LOADS: AtomicU64 = AtomicU64::new(0);
static TRIGRAM_PENDING_SAVES: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

const PERSIST_MAGIC: &[u8; 8] = b"OLEMTRI1";
const PERSIST_FORMAT_VERSION: u32 = 1;
const PERSIST_RACY_WINDOW_SECS: i64 = 2;
const PERSIST_HEADER_LEN: usize = 8 + 4 + 1 + 8 + 32;

/// `(full_builds, disk_loads)` since process start (test observability).
#[doc(hidden)]
pub fn trigram_index_counters() -> (u64, u64) {
    (
        TRIGRAM_FULL_BUILDS.load(Ordering::Relaxed),
        TRIGRAM_DISK_LOADS.load(Ordering::Relaxed),
    )
}

#[doc(hidden)]
pub fn clear_trigram_memory_cache_for_tests() {
    clear_trigram_caches();
}

/// Blocks until every pending background index save finished (or 30 s elapsed).
#[doc(hidden)]
pub fn wait_for_trigram_persist_for_tests() {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while TRIGRAM_PENDING_SAVES.load(Ordering::Acquire) > 0 && std::time::Instant::now() < deadline
    {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

fn persist_enabled() -> bool {
    std::env::var("OLEM_DISABLE_TRIGRAM_PERSIST")
        .ok()
        .as_deref()
        != Some("1")
}

fn persist_path(canon_root: &Path) -> PathBuf {
    olem_proto::discover_repo(canon_root).trigram_index_path()
}

fn remove_persisted_index(canon_root: &Path) {
    let _ = std::fs::remove_file(persist_path(canon_root));
}

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    put_u32(out, b.len() as u32);
    out.extend_from_slice(b);
}

fn encode_persisted_index(
    canon_root: &Path,
    build_start_secs: u64,
    idx: &RootTrigramIndex,
    stamps: &[Option<FileStamp>],
) -> Vec<u8> {
    let mut body: Vec<u8> = Vec::with_capacity(idx.arena.len() + idx.dict.len() * 12 + 1024);
    put_bytes(&mut body, canon_root.to_string_lossy().as_bytes());
    body.extend_from_slice(&build_start_secs.to_le_bytes());
    body.push(crate::search::FILE_STAMP_PLATFORM_TAG);
    put_u32(&mut body, idx.base_files.len() as u32);
    for (fe, stamp) in idx.base_files.iter().zip(stamps) {
        put_bytes(&mut body, fe.rel_path.as_bytes());
        let safe_stamp =
            stamp.filter(|s| s.mtime_secs() < build_start_secs as i64 - PERSIST_RACY_WINDOW_SECS);
        match safe_stamp {
            Some(s) => {
                body.push(1);
                s.encode(&mut body);
            }
            None => body.push(0),
        }
    }
    put_u32(&mut body, idx.oversize_base_fids.len() as u32);
    for &f in &idx.oversize_base_fids {
        put_u32(&mut body, f);
    }
    put_u32(&mut body, idx.dict.len() as u32);
    for (&tri, &(off, len)) in &idx.dict {
        put_u32(&mut body, tri);
        put_u32(&mut body, off);
        put_u32(&mut body, len);
    }
    body.extend_from_slice(&(idx.arena.len() as u64).to_le_bytes());
    body.extend_from_slice(&idx.arena);

    let mut out = Vec::with_capacity(PERSIST_HEADER_LEN + body.len());
    out.extend_from_slice(PERSIST_MAGIC);
    put_u32(&mut out, PERSIST_FORMAT_VERSION);
    out.push(std::mem::size_of::<usize>() as u8);
    out.extend_from_slice(&(body.len() as u64).to_le_bytes());
    out.extend_from_slice(blake3::hash(&body).as_bytes());
    out.extend_from_slice(&body);
    out
}

struct ByteReader<'a>(&'a [u8]);

impl<'a> ByteReader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(head)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    fn u32(&mut self) -> Option<u32> {
        self.take(4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
    }
    fn u64(&mut self) -> Option<u64> {
        self.take(8)
            .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
    }
    fn bytes(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }
}

fn decode_persisted_index(canon_root: &Path, raw: &[u8]) -> Option<Arc<RootTrigramIndex>> {
    if raw.len() < PERSIST_HEADER_LEN || &raw[..8] != PERSIST_MAGIC {
        return None;
    }
    let mut hdr = ByteReader(&raw[8..PERSIST_HEADER_LEN]);
    if hdr.u32()? != PERSIST_FORMAT_VERSION || hdr.u8()? != std::mem::size_of::<usize>() as u8 {
        return None;
    }
    let body_len = hdr.u64()? as usize;
    let want_hash = hdr.take(32)?;
    let body = &raw[PERSIST_HEADER_LEN..];
    if body.len() != body_len || blake3::hash(body).as_bytes().as_slice() != want_hash {
        return None;
    }

    let mut r = ByteReader(body);
    if r.bytes()? != canon_root.to_string_lossy().as_bytes() {
        return None;
    }
    let _build_start = r.u64()?;
    if r.u8()? != crate::search::FILE_STAMP_PLATFORM_TAG {
        return None;
    }
    let n_files = r.u32()? as usize;
    if n_files > body.len() {
        return None;
    }
    let mut files: Vec<WalkedFileEntry> = Vec::with_capacity(n_files);
    let mut stamps: Vec<Option<FileStamp>> = Vec::with_capacity(n_files);
    for _ in 0..n_files {
        let rel = String::from_utf8(r.bytes()?.to_vec()).ok()?;
        let abs_path = canon_root.join(&rel);
        let grammar = olem_proto::GrammarId::from_path(&abs_path);
        files.push(WalkedFileEntry {
            abs_path,
            rel_path: rel,
            grammar,
        });
        match r.u8()? {
            0 => stamps.push(None),
            1 => {
                let mut rest = r.0;
                let st = FileStamp::decode(&mut rest)?;
                let consumed = r.0.len() - rest.len();
                r.take(consumed)?;
                stamps.push(Some(st));
            }
            _ => return None,
        }
    }
    let n_oversize = r.u32()? as usize;
    if n_oversize > body.len() {
        return None;
    }
    let mut oversize_fids = Vec::with_capacity(n_oversize);
    for _ in 0..n_oversize {
        let f = r.u32()?;
        if f as usize >= n_files {
            return None;
        }
        oversize_fids.push(f);
    }
    let n_dict = r.u32()? as usize;
    if n_dict > body.len() / 12 + 1 {
        return None;
    }
    let mut dict: HashMap<u32, (u32, u32)> = HashMap::with_capacity(n_dict);
    for _ in 0..n_dict {
        let tri = r.u32()?;
        let off = r.u32()?;
        let len = r.u32()?;
        dict.insert(tri, (off, len));
    }
    let arena_len = r.u64()? as usize;
    let arena = r.take(arena_len)?.to_vec();
    if !r.0.is_empty() {
        return None;
    }
    for &(off, len) in dict.values() {
        if off != UNIVERSAL_STOP_OFFSET && (off as usize).checked_add(len as usize)? > arena.len() {
            return None;
        }
    }

    let files = Arc::new(files);
    let approx_bytes = arena.capacity()
        + dict.capacity() * std::mem::size_of::<(u32, (u32, u32))>()
        + stamps.capacity() * std::mem::size_of::<Option<FileStamp>>()
        + oversize_fids.capacity() * std::mem::size_of::<u32>();
    let mut dirty_map = HashMap::with_capacity(oversize_fids.len());
    for &ov in &oversize_fids {
        dirty_map.insert(ov as usize, DirtyFileSpec::Oversize);
    }
    let generation = TRIGRAM_BUILD_GEN.fetch_add(1, Ordering::Relaxed) + 1;
    Some(Arc::new(RootTrigramIndex {
        base_files: Arc::clone(&files),
        oversize_base_fids: oversize_fids,
        dict,
        arena,
        approx_bytes,
        build_generation: generation,
        last_access: AtomicU64::new(next_tick()),
        sync: parking_lot::Mutex::new(TrigramSyncState {
            synced_files: files,
            synced_stamps: stamps,
            base_to_synced: None,
            dirty_map,
            watch_seq: 0,
            verified_epoch: current_walk_invalidation_epoch().wrapping_add(1),
            verified_ms: 0,
        }),
    }))
}

fn load_persisted_index(canon_root: &Path) -> Option<Arc<RootTrigramIndex>> {
    let path = persist_path(canon_root);
    use std::io::Read;
    let file = std::fs::File::open(&path).ok()?;
    if file.metadata().ok()?.len() > TRIGRAM_CACHE_MAX_TOTAL_BYTES as u64 {
        return None;
    }
    let mut raw = Vec::new();
    file.take(TRIGRAM_CACHE_MAX_TOTAL_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .ok()?;
    if raw.len() > TRIGRAM_CACHE_MAX_TOTAL_BYTES {
        return None;
    }
    let decoded = decode_persisted_index(canon_root, &raw);
    if decoded.is_none() {
        let _ = std::fs::remove_file(&path);
    }
    decoded
}

fn spawn_persist_index(
    canon_root: &Path,
    idx: Arc<RootTrigramIndex>,
    stamps: Vec<Option<FileStamp>>,
    build_start_secs: u64,
) {
    let canon_root = canon_root.to_path_buf();
    TRIGRAM_PENDING_SAVES.fetch_add(1, Ordering::AcqRel);
    let spawned = std::thread::Builder::new()
        .name("olem-trigram-persist".to_string())
        .spawn({
            let canon_root = canon_root.clone();
            move || {
                let bytes = encode_persisted_index(&canon_root, build_start_secs, &idx, &stamps);
                let path = persist_path(&canon_root);
                if let Some(parent) = path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
                if std::fs::write(&tmp, &bytes).is_ok() && std::fs::rename(&tmp, &path).is_err() {
                    let _ = std::fs::remove_file(&tmp);
                }
                TRIGRAM_PENDING_SAVES.fetch_sub(1, Ordering::AcqRel);
            }
        });
    if spawned.is_err() {
        TRIGRAM_PENDING_SAVES.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Resolves candidate files `(target_file_idx, active_query_bitmask)` for a query batch over
/// `target_files` (`len >= TRIGRAM_MIN_FILES`). Returns `None` if any query lacks selective
/// trigrams (e.g. only universal stop-trigrams or `<3`-byte pattern), signaling a full scan fallback.
pub(crate) fn query_candidate_files(
    canon_root: &Path,
    target_files: &Arc<Vec<WalkedFileEntry>>,
    per_query_trigrams: &[Vec<u32>],
    cancel: Option<&AtomicBool>,
) -> Option<Vec<(usize, u64)>> {
    if target_files.len() < TRIGRAM_MIN_FILES
        || per_query_trigrams.is_empty()
        || per_query_trigrams.iter().any(Vec::is_empty)
    {
        return None;
    }

    let root_files = collect_walk_files_cached(canon_root).ok()?;
    if root_files.len() < TRIGRAM_MIN_FILES {
        return None;
    }

    let rec = ensure_reconciled_index(canon_root, &root_files, cancel)?;
    let idx = &rec.index;
    let all_q_mask: u64 = if per_query_trigrams.len() >= 64 {
        u64::MAX
    } else {
        (1u64 << per_query_trigrams.len()) - 1
    };

    let mut root_mask_map: HashMap<usize, u64> = HashMap::new();
    let dirty_indices: std::collections::HashSet<usize> =
        rec.dirty_entries.iter().map(|&(ri, _)| ri).collect();

    // Evaluate overlay dirty/added/oversize files using their exact extracted trigram sets!
    for &(dirty_ri, ref spec) in &rec.dirty_entries {
        match spec {
            DirtyFileSpec::Oversize => {
                root_mask_map.insert(dirty_ri, all_q_mask);
            }
            DirtyFileSpec::Trigrams(tris) => {
                let mut mask = 0u64;
                for (qi, q_tris) in per_query_trigrams.iter().enumerate() {
                    if q_tris.iter().all(|t| tris.binary_search(t).is_ok()) {
                        mask |= if qi < 64 { 1u64 << qi } else { u64::MAX };
                    }
                }
                if mask != 0 {
                    root_mask_map.insert(dirty_ri, mask);
                }
            }
        }
    }

    let mut acc_postings: Vec<u32> = Vec::new();
    let mut tmp_postings: Vec<u32> = Vec::new();

    for (qi, q_tris) in per_query_trigrams.iter().enumerate() {
        let q_bit: u64 = if qi < 64 { 1u64 << qi } else { u64::MAX };
        let mut selective_slices: Vec<(u32, u32)> = Vec::with_capacity(q_tris.len());
        let mut zero_hit = false;

        for &tri in q_tris {
            match idx.dict.get(&tri) {
                None => {
                    zero_hit = true;
                    break;
                }
                Some(&(UNIVERSAL_STOP_OFFSET, _)) => {
                    // Universal stop-trigram (>50% of repo files); skip unless no selective term exists.
                }
                Some(&(off, len)) => {
                    selective_slices.push((off, len));
                }
            }
        }

        if zero_hit {
            // 0 base-indexed files contain this trigram; `dirty_entries` were already evaluated above!
            continue;
        }
        if selective_slices.is_empty() {
            // Query consists solely of universal stop-trigrams -> fall back to chunked scan.
            return None;
        }

        // Intersect rarest posting lists first (smallest compressed byte length)!
        selective_slices.sort_unstable_by_key(|&(_, len)| len);
        selective_slices.truncate(TRIGRAM_MAX_INTERSECT_TERMS);

        let (first_off, first_len) = selective_slices[0];
        let first_bytes = &idx.arena[first_off as usize..(first_off as usize + first_len as usize)];
        decode_posting_list(first_bytes, &mut acc_postings);

        for &(off, len) in &selective_slices[1..] {
            if acc_postings.is_empty() {
                break;
            }
            let slice = &idx.arena[off as usize..(off as usize + len as usize)];
            decode_posting_list(slice, &mut tmp_postings);
            intersect_sorted_u32_in_place(&mut acc_postings, &tmp_postings);
        }

        if let Some(ref map_vec) = rec.base_to_synced {
            for &old_fid in &acc_postings {
                let mapped = map_vec[old_fid as usize];
                if mapped != u32::MAX && !dirty_indices.contains(&(mapped as usize)) {
                    *root_mask_map.entry(mapped as usize).or_insert(0) |= q_bit;
                }
            }
        } else {
            for &old_fid in &acc_postings {
                let ri = old_fid as usize;
                if !dirty_indices.contains(&ri) {
                    *root_mask_map.entry(ri).or_insert(0) |= q_bit;
                }
            }
        }
    }

    let mut root_candidates: Vec<(usize, u64)> = root_mask_map.into_iter().collect();
    root_candidates.sort_unstable_by_key(|&(ri, _)| ri);

    if Arc::ptr_eq(target_files, &root_files) {
        return Some(root_candidates);
    }

    // Project `root_candidates` onto sorted `target_files`; any `target_files` entry absent from
    // `root_files` (e.g. explicit `sub_path` into `node_modules`) conservatively receives `all_q_mask`.
    let mut projected: Vec<(usize, u64)> =
        Vec::with_capacity(root_candidates.len().min(target_files.len()));
    let mut r_idx = 0usize;
    let mut c_ptr = 0usize;

    for (t_idx, tf) in target_files.iter().enumerate() {
        while r_idx < root_files.len() && root_files[r_idx].rel_path < tf.rel_path {
            r_idx += 1;
        }
        if r_idx < root_files.len() && root_files[r_idx].rel_path == tf.rel_path {
            while c_ptr < root_candidates.len() && root_candidates[c_ptr].0 < r_idx {
                c_ptr += 1;
            }
            if c_ptr < root_candidates.len() && root_candidates[c_ptr].0 == r_idx {
                projected.push((t_idx, root_candidates[c_ptr].1));
            }
        } else {
            projected.push((t_idx, all_q_mask));
        }
    }

    Some(projected)
}

pub fn extract_literal_trigrams(lit: &str, case_sensitive: bool, out: &mut Vec<u32>) {
    for line_seg in lit.split(['\r', '\n']) {
        let bytes = line_seg.as_bytes();
        if bytes.len() < 3 {
            continue;
        }
        for w in bytes.windows(3) {
            if !case_sensitive {
                // Ensure 100% Unicode `(?i)` soundness: skip non-ASCII bytes and `'k'`/`'s'`
                // (which match `U+212A` KELVIN SIGN and `U+017F` LONG S under Unicode simple case folding).
                if !w[0].is_ascii()
                    || !w[1].is_ascii()
                    || !w[2].is_ascii()
                    || matches!(w[0].to_ascii_lowercase(), b'k' | b's')
                    || matches!(w[1].to_ascii_lowercase(), b'k' | b's')
                    || matches!(w[2].to_ascii_lowercase(), b'k' | b's')
                {
                    continue;
                }
            }
            out.push(pack_trigram_lower(w[0], w[1], w[2]));
        }
    }
    out.sort_unstable();
    out.dedup();
}

fn deterministic_ascii_lower_unicode(cls: &ClassUnicode) -> Option<u8> {
    let mut target: Option<u8> = None;
    for r in cls.iter() {
        if !r.start().is_ascii() || !r.end().is_ascii() {
            return None;
        }
        for b in (r.start() as u8)..=(r.end() as u8) {
            if b == b'\r' || b == b'\n' {
                return None;
            }
            let low = b.to_ascii_lowercase();
            match target {
                None => target = Some(low),
                Some(prev) if prev == low => {}
                Some(_) => return None,
            }
        }
    }
    target
}

fn deterministic_ascii_lower_bytes(cls: &ClassBytes) -> Option<u8> {
    let mut target: Option<u8> = None;
    for r in cls.iter() {
        for b in r.start()..=r.end() {
            if b == b'\r' || b == b'\n' {
                return None;
            }
            let low = b.to_ascii_lowercase();
            match target {
                None => target = Some(low),
                Some(prev) if prev == low => {}
                Some(_) => return None,
            }
        }
    }
    target
}

fn flush_run_trigrams(run: &[u8], out: &mut Vec<u32>) {
    if run.len() >= 3 {
        for w in run.windows(3) {
            out.push(pack_trigram_lower(w[0], w[1], w[2]));
        }
    }
}

fn collect_hir_trigrams(hir: &Hir, run: &mut Vec<u8>, out: &mut Vec<u32>) {
    match hir.kind() {
        HirKind::Empty => {}
        HirKind::Literal(lit) => {
            for &b in &lit.0 {
                if b == b'\r' || b == b'\n' {
                    flush_run_trigrams(run, out);
                    run.clear();
                } else {
                    run.push(b.to_ascii_lowercase());
                }
            }
        }
        HirKind::Class(Class::Unicode(ucls)) => {
            if let Some(low) = deterministic_ascii_lower_unicode(ucls) {
                run.push(low);
            } else {
                flush_run_trigrams(run, out);
                run.clear();
            }
        }
        HirKind::Class(Class::Bytes(bcls)) => {
            if let Some(low) = deterministic_ascii_lower_bytes(bcls) {
                run.push(low);
            } else {
                flush_run_trigrams(run, out);
                run.clear();
            }
        }
        HirKind::Look(_) => {
            flush_run_trigrams(run, out);
            run.clear();
        }
        HirKind::Capture(cap) => {
            collect_hir_trigrams(&cap.sub, run, out);
        }
        HirKind::Concat(subs) => {
            for sub in subs {
                collect_hir_trigrams(sub, run, out);
            }
        }
        HirKind::Repetition(rep) => {
            flush_run_trigrams(run, out);
            run.clear();
            if rep.min >= 1 {
                let mut sub_run = Vec::new();
                collect_hir_trigrams(&rep.sub, &mut sub_run, out);
                flush_run_trigrams(&sub_run, out);
            }
        }
        HirKind::Alternation(branches) => {
            flush_run_trigrams(run, out);
            run.clear();
            if let Some((first, rest)) = branches.split_first() {
                let mut common = Vec::new();
                let mut r0 = Vec::new();
                collect_hir_trigrams(first, &mut r0, &mut common);
                flush_run_trigrams(&r0, &mut common);
                common.sort_unstable();
                common.dedup();
                for br in rest {
                    if common.is_empty() {
                        break;
                    }
                    let mut br_tris = Vec::new();
                    let mut rb = Vec::new();
                    collect_hir_trigrams(br, &mut rb, &mut br_tris);
                    flush_run_trigrams(&rb, &mut br_tris);
                    br_tris.sort_unstable();
                    br_tris.dedup();
                    intersect_sorted_u32_in_place(&mut common, &br_tris);
                }
                out.extend_from_slice(&common);
            }
        }
    }
}

pub fn extract_regex_trigrams(pattern: &str, case_sensitive: bool, out: &mut Vec<u32>) {
    let Ok(hir) = ParserBuilder::new()
        .case_insensitive(!case_sensitive)
        .multi_line(true)
        .crlf(true)
        .build()
        .parse(pattern)
    else {
        return;
    };
    let mut run = Vec::new();
    collect_hir_trigrams(&hir, &mut run, out);
    flush_run_trigrams(&run, out);
    out.sort_unstable();
    out.dedup();
}

#[cfg(test)]
mod tests {
    use super::*;
    use olem_proto::{ExploreQuery, ExploreRequest};
    use tempfile::tempdir;

    // Serializes tests that read or reset the process-wide build memo and walk epoch.
    static GLOBAL_STATE: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn budget_fixture(root: &Path) -> Arc<Vec<WalkedFileEntry>> {
        for i in 0..TRIGRAM_MIN_FILES {
            std::fs::write(root.join(format!("f{i:04}.rs")), "common common\n").unwrap();
        }
        collect_walk_files_cached(root).unwrap()
    }

    #[test]
    fn oversized_build_is_memoized_until_source_or_budget_changes() {
        let _guard = GLOBAL_STATE.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let files = budget_fixture(&root);
        // Room for the stamps but not for a single dictionary entry.
        let budget = files.len() * std::mem::size_of::<Option<FileStamp>>() + 8;
        assert!(ensure_reconciled_index_with_budget(&root, &files, None, budget).is_none());
        let first_attempt = trigram_build_states().lock()[&root].last_access;
        for _ in 0..3 {
            assert!(ensure_reconciled_index_with_budget(&root, &files, None, budget).is_none());
            assert_eq!(
                trigram_build_states().lock()[&root].last_access,
                first_attempt
            );
        }
        assert!(trigram_index_stats(&root).is_none());
        assert!(!persist_path(&root).exists());
        let next_files = Arc::new(files.as_ref().clone());
        assert!(ensure_reconciled_index_with_budget(&root, &next_files, None, budget).is_none());
        assert_ne!(
            trigram_build_states().lock()[&root].last_access,
            first_attempt
        );
        let rec = ensure_reconciled_index_with_budget(
            &root,
            &next_files,
            None,
            TRIGRAM_CACHE_MAX_TOTAL_BYTES,
        );
        assert!(rec.is_some());
        wait_for_trigram_persist_for_tests();
    }

    #[test]
    fn budget_fallback_scans_all_files_and_cancel_does_not_poison_builds() {
        let _guard = GLOBAL_STATE.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let files = budget_fixture(&root);
        let cancel = AtomicBool::new(true);
        assert!(ensure_reconciled_index_with_budget(&root, &files, Some(&cancel), 1).is_none());
        assert!(!trigram_build_states().lock().contains_key(&root));
        assert!(ensure_reconciled_index_with_budget(&root, &files, None, 1).is_none());
        trigram_build_states().lock().get_mut(&root).unwrap().budget =
            TRIGRAM_CACHE_MAX_TOTAL_BYTES;
        let response = crate::search::execute_explore(
            &root,
            &ExploreRequest {
                queries: vec![ExploreQuery::Lexical {
                    pattern: "common".into(),
                    path: None,
                    glob: None,
                    case_sensitive: Some(true),
                    word: None,
                    output_mode: Some(olem_proto::SearchOutputMode::Count),
                    max_results: Some(1),
                }],
                ..Default::default()
            },
        )
        .unwrap();
        let olem_proto::ExploreResultItem::Matches {
            total_matches,
            count_truncated,
            ..
        } = &response.results[0]
        else {
            panic!("expected matches");
        };
        assert_eq!(*total_matches, TRIGRAM_MIN_FILES);
        assert!(!count_truncated);
        assert!(trigram_index_stats(&root).is_none());
    }

    #[test]
    fn build_budget_bounds_the_finished_index_not_the_builder_maps() {
        let dir = tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        for i in 0..TRIGRAM_MIN_FILES {
            let body = format!("needle{i:04}zq{:05}xk\n", i * 37);
            std::fs::write(root.join(format!("f{i:04}.rs")), body).unwrap();
        }
        let files = collect_walk_files_cached(&root).unwrap();
        let full = RootTrigramIndex::build(
            &root,
            Arc::clone(&files),
            None,
            TRIGRAM_CACHE_MAX_TOTAL_BYTES,
        )
        .unwrap();
        let exact =
            RootTrigramIndex::build(&root, Arc::clone(&files), None, full.approx_bytes).unwrap();
        assert_eq!(exact.approx_bytes, full.approx_bytes);
        assert_eq!(exact.dict.len(), full.dict.len());
        assert!(matches!(
            RootTrigramIndex::build(&root, files, None, full.approx_bytes - 1),
            Err(TrigramBuildError::OverBudget)
        ));
    }

    #[test]
    fn single_pass_postings_preserve_fid_order_dedup_and_stop_trigrams() {
        let dir = tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let files = budget_fixture(&root);
        let batch = TRIGRAM_BUILD_FILE_BATCH as u32;
        let expected = vec![0, batch - 1, batch, 300, 511];
        for &fid in &expected {
            std::fs::write(&files[fid as usize].abs_path, "common common xyzxyzxyz\n").unwrap();
        }
        let index =
            RootTrigramIndex::build(&root, files, None, TRIGRAM_CACHE_MAX_TOTAL_BYTES).unwrap();
        let &(off, len) = index
            .dict
            .get(&pack_trigram_lower(b'x', b'y', b'z'))
            .unwrap();
        let mut postings = Vec::new();
        decode_posting_list(
            &index.arena[off as usize..(off + len) as usize],
            &mut postings,
        );
        assert_eq!(postings, expected);
        assert_eq!(
            index.dict[&pack_trigram_lower(b'c', b'o', b'm')],
            (UNIVERSAL_STOP_OFFSET, TRIGRAM_MIN_FILES as u32)
        );
    }

    #[test]
    fn regex_hir_trigram_extractor_handles_alternation_unicode_and_quantifiers() {
        let mut tris = Vec::new();
        extract_regex_trigrams(r"fn\s+(async\s+)?discover_repo\(", true, &mut tris);
        assert!(tris.contains(&pack_trigram_lower(b'd', b'i', b's')));
        assert!(tris.contains(&pack_trigram_lower(b'r', b'e', b'p')));

        // Alternation keeps common prefix trigrams and drops divergent branch trigrams
        tris.clear();
        extract_regex_trigrams(r"auth_token_v1|auth_token_v2", true, &mut tris);
        assert!(tris.contains(&pack_trigram_lower(b'a', b'u', b't')));
        assert!(tris.contains(&pack_trigram_lower(b't', b'o', b'k')));
        assert!(!tris.contains(&pack_trigram_lower(b'_', b'v', b'1')));

        // Disjoint alternation yields empty required trigrams (0 false negatives)
        tris.clear();
        extract_regex_trigrams(r"alpha_one|beta_two", true, &mut tris);
        assert!(tris.is_empty());

        // Case-insensitive `'k'`/`'s'` are automatically excluded due to Unicode Kelvin/Long-S folding
        tris.clear();
        extract_regex_trigrams(r"tasks", false, &mut tris);
        assert!(tris.is_empty());
        tris.clear();
        extract_regex_trigrams(r"discover_repo", false, &mut tris);
        assert!(tris.contains(&pack_trigram_lower(b'c', b'o', b'v')));
        assert!(tris.contains(&pack_trigram_lower(b'r', b'e', b'p')));
    }

    #[test]
    fn trigram_index_accelerates_600_file_repo_and_stays_coherent_across_edits_adds_deletes() {
        let _guard = GLOBAL_STATE.lock().unwrap_or_else(|e| e.into_inner());
        clear_trigram_caches();
        let dir = tempdir().unwrap();
        let root = dir.path();
        for i in 0..600 {
            let sub = root.join(format!("pkg_{}", i / 20));
            std::fs::create_dir_all(&sub).unwrap();
            std::fs::write(
                sub.join(format!("mod_{i}.rs")),
                format!("pub fn worker_unit_{i}() -> usize {{ {i} }}\n"),
            )
            .unwrap();
        }

        // Initial search builds generation 1 trigram index
        let resp1 = crate::search::execute_explore(
            root,
            &ExploreRequest {
                queries: vec![ExploreQuery::Lexical {
                    pattern: "worker_unit_542".to_string(),
                    path: None,
                    glob: None,
                    case_sensitive: Some(true),
                    word: None,
                    output_mode: None,
                    max_results: None,
                }],
                ..Default::default()
            },
        )
        .unwrap();
        let (indexed_n, _, gen1) = trigram_index_stats(root).expect("trigram index built");
        assert_eq!(indexed_n, 600);
        match &resp1.results[0] {
            olem_proto::ExploreResultItem::Matches { total_matches, .. } => {
                assert_eq!(*total_matches, 1);
            }
            other => panic!("unexpected result: {other:?}"),
        }

        // External in-place edit (`std::fs::write`) MUST be found immediately WITHOUT rebuilding generation 1!
        let edited = root.join("pkg_3").join("mod_65.rs");
        std::fs::write(
            &edited,
            "pub fn brand_new_hotpatch_symbol() -> usize { 999 }\n",
        )
        .unwrap();
        crate::search::invalidate_walk_cache_for_root(root);

        // Add a brand-new file & delete an old file
        std::fs::write(
            root.join("pkg_0").join("added_extra.rs"),
            "pub fn freshly_added_needle() {}\n",
        )
        .unwrap();
        std::fs::remove_file(root.join("pkg_27").join("mod_542.rs")).unwrap();
        crate::search::invalidate_walk_cache_for_root(root);

        let resp2 = crate::search::execute_explore(
            root,
            &ExploreRequest {
                queries: vec![
                    ExploreQuery::Lexical {
                        pattern: "brand_new_hotpatch_symbol".to_string(),
                        path: None,
                        glob: None,
                        case_sensitive: Some(true),
                        word: None,
                        output_mode: None,
                        max_results: None,
                    },
                    ExploreQuery::Lexical {
                        pattern: "freshly_added_needle".to_string(),
                        path: None,
                        glob: None,
                        case_sensitive: Some(true),
                        word: None,
                        output_mode: None,
                        max_results: None,
                    },
                    ExploreQuery::Lexical {
                        pattern: "worker_unit_542".to_string(),
                        path: None,
                        glob: None,
                        case_sensitive: Some(true),
                        word: None,
                        output_mode: None,
                        max_results: None,
                    },
                ],
                ..Default::default()
            },
        )
        .unwrap();
        let (_, _, gen2) = trigram_index_stats(root).expect("trigram index still cached");
        assert_eq!(
            gen1, gen2,
            "small edits/adds/deletes must reconcile incrementally without full rebuild"
        );

        let counts: Vec<usize> = resp2
            .results
            .iter()
            .map(|r| match r {
                olem_proto::ExploreResultItem::Matches { total_matches, .. } => *total_matches,
                other => panic!("unexpected: {other:?}"),
            })
            .collect();
        assert_eq!(counts, vec![1, 1, 0]);
    }
}
