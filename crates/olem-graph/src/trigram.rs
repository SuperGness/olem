use olem_proto::binary::{ByteReader, put_bytes, put_u32};
use olem_proto::{Lock, RwLock};
use rayon::prelude::*;
use regex_syntax::ParserBuilder;
use regex_syntax::hir::{Class, Hir, HirKind};
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::search::{
    FILE_CACHE_MAX_FILE_BYTES, FileStamp, MAX_SEARCHABLE_FILE_BYTES, WalkedFileEntry,
    collect_walk_files_cached, current_walk_invalidation_epoch, decode_file_bytes_cow,
    file_stamp_from_meta, is_large_file_known_binary_head, path_stamp,
};

#[derive(Default)]
struct FxHasher32(u64);

impl Hasher for FxHasher32 {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0 ^ u64::from(b)).wrapping_mul(0x517c_c1b7_2722_0a95);
        }
    }
    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.0 = (self.0 ^ u64::from(i)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    }
    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.0 = (self.0 ^ (i as u64)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    }
}

type FxBuildHasher32 = BuildHasherDefault<FxHasher32>;
type FxHashMap32<K, V> = HashMap<K, V, FxBuildHasher32>;

pub const TRIGRAM_MIN_FILES: usize = 512;
const TRIGRAM_MAX_DIRTY_FILES: usize = 512;
const TRIGRAM_MAX_INTERSECT_TERMS: usize = 6;
const TRIGRAM_BUILD_FILE_BATCH: usize = 64;
const TRIGRAM_BUILD_SHARDS: usize = 64;
const TRIGRAM_CACHE_MAX_ROOTS: usize = 4;
const TRIGRAM_CACHE_MAX_TOTAL_BYTES: usize = 96 * 1024 * 1024;
// Builder maps cost up to ~9x the finished index, so they get a wider ceiling than the cache budget.
const TRIGRAM_BUILD_TRANSIENT_FACTOR: usize = 16;
const FINISHED_DICT_ENTRY_BYTES: usize = std::mem::size_of::<(u32, u32, u32)>();
const UNIVERSAL_STOP_OFFSET: u32 = u32::MAX;

/// Dense sorted trigram dictionary (`12 B/entry`, zero `HashMap` bucket overhead) accelerated
/// by a 256-entry high-byte prefix table so every lookup binary-searches ~1/256th of entries.
struct FlatTrigramDict {
    entries: Box<[(u32, u32, u32)]>,
    buckets: [u32; 257],
}

impl FlatTrigramDict {
    fn new(mut entries: Vec<(u32, u32, u32)>) -> Self {
        entries.sort_unstable_by_key(|row| row.0);
        let mut buckets = [0u32; 257];
        for &(tri, _, _) in &entries {
            buckets[(tri >> 16) as usize + 1] += 1;
        }
        for i in 1..buckets.len() {
            buckets[i] += buckets[i - 1];
        }
        Self {
            entries: entries.into_boxed_slice(),
            buckets,
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    fn get(&self, tri: u32) -> Option<(u32, u32)> {
        let b = ((tri >> 16) & 0xFF) as usize;
        let lo = self.buckets[b] as usize;
        let hi = self.buckets[b + 1] as usize;
        let slice = &self.entries[lo..hi];
        slice
            .binary_search_by_key(&tri, |&(t, _, _)| t)
            .ok()
            .map(|idx| (slice[idx].1, slice[idx].2))
    }

    #[inline]
    fn iter(&self) -> impl Iterator<Item = &(u32, u32, u32)> {
        self.entries.iter()
    }
}

enum TrigramArenaBacking {
    Owned(Vec<u8>),
    Mapped {
        mmap: olem_proto::ReadOnlyMmap,
        offset: usize,
    },
}

impl TrigramArenaBacking {
    #[inline]
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Owned(v) => v.as_slice(),
            Self::Mapped { mmap, offset } => &mmap.as_slice()[*offset..],
        }
    }

    #[inline]
    fn heap_bytes(&self) -> usize {
        match self {
            Self::Owned(v) => v.capacity(),
            Self::Mapped { .. } => self.as_slice().len(),
        }
    }
}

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

// The first list seeds the candidates. Intersect subsequent delta-coded lists
// directly into the same allocation and stop once no candidate can match.
fn intersect_postings(
    index: &RootTrigramIndex,
    ranges: &[(u32, u32)],
    candidates: &mut Vec<u32>,
) -> anyhow::Result<()> {
    candidates.clear();
    let arena = index.arena.as_slice();
    for (n, &(offset, len)) in ranges.iter().enumerate() {
        let start = offset as usize;
        let mut bytes = &arena[start..start + len as usize];
        let mut id = 0u32;
        let (mut scan, mut kept) = (0, 0);
        while !bytes.is_empty() {
            let delta = u32::try_from(olem_proto::protobuf::read_varint(&mut bytes)?)?;
            id = id
                .checked_add(delta)
                .ok_or_else(|| anyhow::anyhow!("posting id overflow"))?;
            anyhow::ensure!(
                (id as usize) < index.base_files.len(),
                "invalid posting id {id} at offset {offset}"
            );
            if n == 0 {
                candidates.push(id);
                continue;
            }
            while scan < candidates.len() && candidates[scan] < id {
                scan += 1;
            }
            if scan == candidates.len() {
                break;
            }
            if candidates[scan] == id {
                candidates[kept] = id;
                kept += 1;
                scan += 1;
            }
        }
        if n != 0 {
            candidates.truncate(kept);
        }
        if candidates.is_empty() {
            break;
        }
    }
    Ok(())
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
    Unsearchable,
    Trigrams(Arc<Vec<u32>>),
}

struct TrigramSyncState {
    synced_files: Arc<Vec<WalkedFileEntry>>,
    synced_stamps: Vec<Option<FileStamp>>,
    base_to_synced: Option<Arc<Vec<u32>>>,
    dirty_map: Arc<FxHashMap32<usize, DirtyFileSpec>>,
    watch_seq: u64,
    verified_epoch: u64,
}

/// Files without postings either need a direct text scan or could not be
/// searched at all. Keep both sets sparse and in base file order.
#[derive(Default)]
struct UnindexedFiles {
    scan: Vec<u32>,
    skipped: Vec<u32>,
}

pub struct RootTrigramIndex {
    base_files: Arc<Vec<WalkedFileEntry>>,
    unindexed: UnindexedFiles,
    /// Compact sorted `tri -> (byte_offset, byte_len)` into `arena`, or `(UNIVERSAL_STOP_OFFSET, df)` for stop-trigrams.
    dict: FlatTrigramDict,
    arena: TrigramArenaBacking,
    approx_bytes: usize,
    build_generation: u64,
    last_access: AtomicU64,
    sync: Lock<TrigramSyncState>,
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

fn trigram_build_states() -> &'static Lock<HashMap<PathBuf, TrigramBuildState>> {
    static STATES: OnceLock<Lock<HashMap<PathBuf, TrigramBuildState>>> = OnceLock::new();
    STATES.get_or_init(|| Lock::new(HashMap::new()))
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

fn extract_unique_trigrams_from_bytes(tb: &[u8]) -> Vec<u32> {
    if tb.len() < 3 {
        return Vec::new();
    }
    // L1-resident 16 KiB direct-mapped filter (`u32::MAX` sentinel; valid packed trigrams are <= 0xFF_FFFF)
    // eliminates ~90%+ of duplicate pushes before sorting while adding 0 bytes of persistent RSS.
    const DEDUP_SLOTS: usize = 4096;
    let mut recent = [u32::MAX; DEDUP_SLOTS];
    let mut tris = Vec::with_capacity((tb.len() / 2).clamp(16, 4096));
    let last_start = tb.len() - 3;
    let mut i = 0usize;
    while i <= last_start {
        let b2 = tb[i + 2];
        if b2 == b'\n' || b2 == b'\r' {
            i += 3;
            continue;
        }
        let b1 = tb[i + 1];
        if b1 == b'\n' || b1 == b'\r' {
            i += 2;
            continue;
        }
        let b0 = tb[i];
        if b0 == b'\n' || b0 == b'\r' {
            i += 1;
            continue;
        }
        let tri = pack_trigram_lower(b0, b1, b2);
        let slot = (tri.wrapping_mul(0x9E37_79B9) >> 20) as usize;
        if recent[slot] != tri {
            recent[slot] = tri;
            tris.push(tri);
        }
        i += 1;
    }
    tris.sort_unstable();
    tris.dedup();
    tris
}

fn extract_file_trigrams(abs_path: &Path) -> FileExtractOutcome {
    let Ok(meta) = std::fs::metadata(abs_path) else {
        return FileExtractOutcome::Oversize { stamp: None };
    };
    let stamp = file_stamp_from_meta(abs_path, &meta);
    if meta.len() > MAX_SEARCHABLE_FILE_BYTES as u64 {
        olem_proto::record_disk_skip_oversize();
        return FileExtractOutcome::BinaryOrMissing { stamp };
    }
    if meta.len() > FILE_CACHE_MAX_FILE_BYTES {
        if is_large_file_known_binary_head(abs_path, stamp) {
            return FileExtractOutcome::BinaryOrMissing { stamp };
        }
        return FileExtractOutcome::Oversize { stamp };
    }
    let Ok(bytes) = std::fs::read(abs_path) else {
        // Keep unreadable files in the scan so the caller sees the I/O error.
        return FileExtractOutcome::Oversize { stamp };
    };
    olem_proto::record_disk_read(bytes.len() as u64);
    let Some(text) = decode_file_bytes_cow(&bytes) else {
        olem_proto::record_disk_skip_binary();
        return FileExtractOutcome::BinaryOrMissing { stamp };
    };
    let tris = extract_unique_trigrams_from_bytes(text.as_bytes());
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
        let epoch = current_walk_invalidation_epoch(canon_root);
        let watch_seq = crate::fswatch::ensure_root_watcher(canon_root, None).unwrap_or(0);
        let transient_limit = budget.saturating_mul(TRIGRAM_BUILD_TRANSIENT_FACTOR);
        let mut dict_entries = 0usize;
        let stop_df = ((n_files / 2) as u32).max(64);
        let mut stamps: Vec<Option<FileStamp>> = Vec::with_capacity(n_files);
        let mut unindexed = UnindexedFiles::default();
        let mut shard_maps: Vec<FxHashMap32<u32, PostingBuilder>> = (0..TRIGRAM_BUILD_SHARDS)
            .map(|_| FxHashMap32::default())
            .collect();

        for (batch_idx, chunk) in files.chunks(TRIGRAM_BUILD_FILE_BATCH).enumerate() {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                return Err(TrigramBuildError::Skipped);
            }
            let base_fid = (batch_idx * TRIGRAM_BUILD_FILE_BATCH) as u32;
            let io_bucket = olem_proto::current_disk_io_bucket();
            let extracted: Vec<FileExtractOutcome> = chunk
                .par_iter()
                .map(|fe| {
                    let _io_guard = olem_proto::attach_disk_io_bucket(io_bucket.clone());
                    extract_file_trigrams(&fe.abs_path)
                })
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
                    FileExtractOutcome::Oversize { stamp }
                    | FileExtractOutcome::BinaryOrMissing { stamp } => {
                        stamps.push(stamp);
                        let ids = if matches!(item, FileExtractOutcome::Oversize { .. }) {
                            &mut unindexed.scan
                        } else {
                            &mut unindexed.skipped
                        };
                        let old_cap = ids.capacity();
                        ids.push(fid);
                        build_bytes += (ids.capacity() - old_cap) * 4;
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

        let total_dict_entries: usize = shard_maps.iter().map(FxHashMap32::len).sum();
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

        let mut dict_entries_vec = Vec::with_capacity(total_dict_entries);
        let mut arena = Vec::with_capacity(total_arena_bytes);
        for map in shard_maps {
            for (tri, builder) in map {
                if builder.dropped {
                    dict_entries_vec.push((tri, UNIVERSAL_STOP_OFFSET, builder.df));
                } else {
                    let off = arena.len() as u32;
                    let len = builder.buf.len() as u32;
                    arena.extend_from_slice(&builder.buf);
                    dict_entries_vec.push((tri, off, len));
                }
            }
        }
        arena.shrink_to_fit();
        let dict = FlatTrigramDict::new(dict_entries_vec);
        let arena = TrigramArenaBacking::Owned(arena);

        let index = Self::from_parts(files, stamps, unindexed, dict, arena, watch_seq, epoch);
        if index.approx_bytes > budget {
            return Err(TrigramBuildError::OverBudget);
        }
        Ok(index)
    }

    fn from_parts(
        files: Arc<Vec<WalkedFileEntry>>,
        stamps: Vec<Option<FileStamp>>,
        unindexed: UnindexedFiles,
        dict: FlatTrigramDict,
        arena: TrigramArenaBacking,
        watch_seq: u64,
        verified_epoch: u64,
    ) -> Arc<Self> {
        let approx_bytes = arena.heap_bytes()
            + dict.len() * FINISHED_DICT_ENTRY_BYTES
            + std::mem::size_of::<[u32; 257]>()
            + stamps.capacity() * std::mem::size_of::<Option<FileStamp>>()
            + (unindexed.scan.capacity() + unindexed.skipped.capacity())
                * std::mem::size_of::<u32>();
        let dirty = unindexed
            .scan
            .iter()
            .map(|&id| (id as usize, DirtyFileSpec::Oversize))
            .collect();
        Arc::new(Self {
            base_files: Arc::clone(&files),
            unindexed,
            dict,
            arena,
            approx_bytes,
            build_generation: TRIGRAM_BUILD_GEN.fetch_add(1, Ordering::Relaxed) + 1,
            last_access: AtomicU64::new(next_tick()),
            sync: Lock::new(TrigramSyncState {
                synced_files: files,
                synced_stamps: stamps,
                base_to_synced: None,
                dirty_map: Arc::new(dirty),
                watch_seq,
                verified_epoch,
            }),
        })
    }
}

struct ReconciledIndex {
    index: Arc<RootTrigramIndex>,
    base_to_synced: Option<Arc<Vec<u32>>>,
    dirty: Arc<FxHashMap32<usize, DirtyFileSpec>>,
}

// Both walks are sorted by relative path. Each old file is visited at most once.
fn previous_ids<'a>(
    previous: &'a [WalkedFileEntry],
    current: &'a [WalkedFileEntry],
) -> impl Iterator<Item = Option<usize>> + 'a {
    let mut old = previous.iter().enumerate().peekable();
    current.iter().map(move |next| {
        while old.peek().is_some_and(|(_, f)| f.rel_path < next.rel_path) {
            old.next();
        }
        old.next_if(|(_, f)| f.rel_path == next.rel_path)
            .map(|(id, _)| id)
    })
}

impl TrigramSyncState {
    fn snapshot(&self, index: &Arc<RootTrigramIndex>) -> ReconciledIndex {
        ReconciledIndex {
            index: Arc::clone(index),
            base_to_synced: self.base_to_synced.clone(),
            dirty: Arc::clone(&self.dirty_map),
        }
    }

    // Align base postings and previous changes to the new walk in a single pass.
    fn remap(
        &self,
        base: &[WalkedFileEntry],
        files: &Arc<Vec<WalkedFileEntry>>,
        changed: &mut Vec<usize>,
    ) -> Option<Self> {
        let mut mapping = vec![u32::MAX; base.len()];
        let mut matches = 0;
        let mut stamps = Vec::with_capacity(files.len());
        let mut dirty = FxHashMap32::default();
        for (i, (base_id, prev_id)) in previous_ids(base, files)
            .zip(previous_ids(&self.synced_files, files))
            .enumerate()
        {
            if let Some(id) = base_id {
                mapping[id] = i as u32;
                matches += 1;
            }
            if let Some(id) = prev_id {
                stamps.push(self.synced_stamps[id]);
                if let Some(spec) = self.dirty_map.get(&id) {
                    dirty.insert(i, spec.clone());
                }
            } else {
                stamps.push(None);
                changed.push(i);
            }
        }
        if (files.len() - matches) + (base.len() - matches) > TRIGRAM_MAX_DIRTY_FILES {
            return None;
        }
        Some(Self {
            synced_files: Arc::clone(files),
            synced_stamps: stamps,
            base_to_synced: Some(Arc::new(mapping)),
            dirty_map: Arc::new(dirty),
            watch_seq: self.watch_seq,
            verified_epoch: self.verified_epoch,
        })
    }
}

fn classify_dirty_file(abs_path: &Path) -> (Option<FileStamp>, DirtyFileSpec) {
    match extract_file_trigrams(abs_path) {
        FileExtractOutcome::Indexed { stamp, trigrams } => {
            (stamp, DirtyFileSpec::Trigrams(Arc::new(trigrams)))
        }
        FileExtractOutcome::Oversize { stamp } => (stamp, DirtyFileSpec::Oversize),
        FileExtractOutcome::BinaryOrMissing { stamp } => (stamp, DirtyFileSpec::Unsearchable),
    }
}

fn try_reconcile_existing(
    canon_root: &Path,
    idx: &Arc<RootTrigramIndex>,
    root_files: &Arc<Vec<WalkedFileEntry>>,
) -> Option<ReconciledIndex> {
    use crate::fswatch::WatchDelta;
    let mut sync = idx.sync.lock();
    let epoch = current_walk_invalidation_epoch(canon_root);
    let same_walk = Arc::ptr_eq(&sync.synced_files, root_files);
    let watch = !same_walk || root_files.len() >= 1024;
    // Take the cursor before checking stamps, so an edit during the scan is
    // either observed here or replayed on the next query.
    let delta = if watch {
        crate::fswatch::query_watch_delta(canon_root, sync.watch_seq)
    } else {
        WatchDelta::Unsupported
    };
    let next_seq = delta.sequence().unwrap_or(0);
    let mut changed = Vec::new();
    let mut remapped = if same_walk {
        None
    } else {
        Some(sync.remap(&idx.base_files, root_files, &mut changed)?)
    };
    let state = remapped.as_mut().unwrap_or(&mut sync);
    let mut check_stamps = state.verified_epoch != epoch;
    match delta {
        WatchDelta::Events { events, .. } => {
            for event in events {
                if let Ok(rel) = event.abs_path.strip_prefix(canon_root) {
                    let key = olem_proto::git::slash_path(rel);
                    if let Ok(i) = root_files.binary_search_by(|f| f.rel_path.as_str().cmp(&key)) {
                        changed.push(i);
                    }
                }
            }
        }
        _ => check_stamps = true,
    }
    if check_stamps {
        let stamps = &state.synced_stamps;
        changed.par_extend(
            root_files
                .par_iter()
                .enumerate()
                .filter_map(|(i, f)| (path_stamp(&f.abs_path) != stamps[i]).then_some(i)),
        );
    }
    if !changed.is_empty() {
        changed.sort_unstable();
        changed.dedup();
        let added = changed
            .iter()
            .filter(|i| !state.dirty_map.contains_key(i))
            .count();
        if state.dirty_map.len() + added > TRIGRAM_MAX_DIRTY_FILES + idx.unindexed.scan.len() {
            return None;
        }
        let io_bucket = olem_proto::current_disk_io_bucket();
        let extracted: Vec<_> = changed
            .into_par_iter()
            .map(|i| {
                let _guard = olem_proto::attach_disk_io_bucket(io_bucket.clone());
                (i, classify_dirty_file(&root_files[i].abs_path))
            })
            .collect();
        let dirty = Arc::make_mut(&mut state.dirty_map);
        for (i, (stamp, spec)) in extracted {
            state.synced_stamps[i] = stamp;
            dirty.insert(i, spec);
        }
    }
    state.verified_epoch = epoch;
    state.watch_seq = next_seq;
    if let Some(updated) = remapped {
        *sync = updated;
    }
    idx.last_access.store(next_tick(), Ordering::Relaxed);
    Some(sync.snapshot(idx))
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
        let epoch = current_walk_invalidation_epoch(canon_root);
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
    // Publish only after capturing the original stamps. A racing reconciliation
    // updates the overlay, but the persisted postings always describe the base.
    let (result, stamps) = {
        let sync = built.sync.lock();
        (
            sync.snapshot(&built),
            persist_enabled().then(|| sync.synced_stamps.clone()),
        )
    };
    if admit_to_trigram_cache(canon_root, &built)
        && let Some(stamps) = stamps
    {
        spawn_persist_index(canon_root, built, stamps, build_start_secs);
    }
    Some(result)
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
// Version 3 also records files excluded from search. Older cache entries
// cannot distinguish them from searchable files with no matching trigrams.
const PERSIST_FORMAT_VERSION: u32 = 3;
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

fn encode_persisted_index(
    canon_root: &Path,
    build_start_secs: u64,
    idx: &RootTrigramIndex,
    stamps: &[Option<FileStamp>],
) -> Vec<u8> {
    let arena_bytes = idx.arena.as_slice();
    let mut out = Vec::with_capacity(arena_bytes.len() + idx.dict.len() * 12 + 1024);
    out.extend_from_slice(PERSIST_MAGIC);
    put_u32(&mut out, PERSIST_FORMAT_VERSION);
    out.push(std::mem::size_of::<usize>() as u8);
    let len_offset = out.len();
    out.resize(PERSIST_HEADER_LEN, 0);
    put_bytes(&mut out, canon_root.to_string_lossy().as_bytes());
    out.extend_from_slice(&build_start_secs.to_le_bytes());
    out.push(crate::search::FILE_STAMP_PLATFORM_TAG);
    put_u32(&mut out, idx.base_files.len() as u32);
    for (fe, stamp) in idx.base_files.iter().zip(stamps) {
        put_bytes(&mut out, fe.rel_path.as_bytes());
        let safe_stamp =
            stamp.filter(|s| s.mtime_secs() < build_start_secs as i64 - PERSIST_RACY_WINDOW_SECS);
        match safe_stamp {
            Some(s) => {
                out.push(1);
                s.encode(&mut out);
            }
            None => out.push(0),
        }
    }
    for ids in [&idx.unindexed.scan, &idx.unindexed.skipped] {
        put_u32(&mut out, ids.len() as u32);
        for &f in ids {
            put_u32(&mut out, f);
        }
    }
    put_u32(&mut out, idx.dict.len() as u32);
    for &(tri, off, len) in idx.dict.iter() {
        put_u32(&mut out, tri);
        put_u32(&mut out, off);
        put_u32(&mut out, len);
    }
    out.extend_from_slice(&(arena_bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(arena_bytes);

    let (header, body) = out.split_at_mut(PERSIST_HEADER_LEN);
    let (len, checksum) = header[len_offset..].split_at_mut(8);
    len.copy_from_slice(&(body.len() as u64).to_le_bytes());
    checksum.copy_from_slice(blake3::hash(body).as_bytes());
    out
}

fn decode_persisted_index(
    canon_root: &Path,
    mmap: olem_proto::ReadOnlyMmap,
) -> Option<Arc<RootTrigramIndex>> {
    let raw = mmap.as_slice();
    let (header, body) = raw.split_at_checked(PERSIST_HEADER_LEN)?;
    let mut hdr = ByteReader(header.strip_prefix(PERSIST_MAGIC)?);
    if hdr.u32()? != PERSIST_FORMAT_VERSION
        || hdr.u8()? != std::mem::size_of::<usize>() as u8
        || hdr.u64()? != body.len() as u64
        || hdr.0 != blake3::hash(body).as_bytes()
    {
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
    // A file always has a path length and a stamp tag, even for an empty path.
    let n_files = r.count(5)?;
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
        stamps.push(match r.u8()? {
            0 => None,
            1 => Some(FileStamp::decode(&mut r)?),
            _ => return None,
        });
    }
    let mut unindexed = UnindexedFiles::default();
    for ids in [&mut unindexed.scan, &mut unindexed.skipped] {
        let count = r.count(4)?;
        ids.reserve_exact(count);
        for _ in 0..count {
            let f = r.u32()?;
            if f as usize >= n_files || ids.last().is_some_and(|&prev| prev >= f) {
                return None;
            }
            ids.push(f);
        }
    }
    let n_dict = r.count(12)?;
    let mut dict_vec = Vec::with_capacity(n_dict);
    for _ in 0..n_dict {
        dict_vec.push((r.u32()?, r.u32()?, r.u32()?));
    }
    let arena_len = usize::try_from(r.u64()?).ok()?;
    if r.0.len() != arena_len {
        return None;
    }
    for &(tri, off, len) in &dict_vec {
        if tri > 0xff_ffff
            || (off != UNIVERSAL_STOP_OFFSET
                && (off as usize).checked_add(len as usize)? > arena_len)
        {
            return None;
        }
    }
    // The postings occupy the rest of the mapping. The index owns that mapping.
    let arena = TrigramArenaBacking::Mapped {
        offset: raw.len() - arena_len,
        mmap,
    };

    // Disk snapshots have no valid in-process watcher cursor.
    Some(RootTrigramIndex::from_parts(
        Arc::new(files),
        stamps,
        unindexed,
        FlatTrigramDict::new(dict_vec),
        arena,
        0,
        0,
    ))
}

fn load_persisted_index(canon_root: &Path) -> Option<Arc<RootTrigramIndex>> {
    let path = persist_path(canon_root);
    let meta = std::fs::metadata(&path).ok()?;
    if meta.len() > TRIGRAM_CACHE_MAX_TOTAL_BYTES as u64 {
        return None;
    }
    let mmap = olem_proto::ReadOnlyMmap::open(&path).ok()?;
    if mmap.len() > TRIGRAM_CACHE_MAX_TOTAL_BYTES {
        return None;
    }
    let decoded = decode_persisted_index(canon_root, mmap);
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
    static PERSIST_SEQ: AtomicU64 = AtomicU64::new(1);
    static INFLIGHT_ROOTS: OnceLock<Lock<std::collections::HashSet<PathBuf>>> = OnceLock::new();
    let inflight = INFLIGHT_ROOTS.get_or_init(|| Lock::new(std::collections::HashSet::new()));
    let canon_root = canon_root.to_path_buf();
    if !inflight.lock().insert(canon_root.clone()) {
        // Another persist thread is already serializing this root; skip redundant colliding write.
        return;
    }
    let seq = PERSIST_SEQ.fetch_add(1, Ordering::Relaxed);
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
                let tmp = path.with_extension(format!("tmp.{}.{seq}", std::process::id()));
                let saved = std::fs::write(&tmp, &bytes).is_ok()
                    && olem_proto::rename_with_windows_retry(&tmp, &path).is_ok();
                if !saved {
                    let _ = olem_proto::remove_file_with_windows_retry(&tmp);
                }
                inflight.lock().remove(&canon_root);
                TRIGRAM_PENDING_SAVES.fetch_sub(1, Ordering::AcqRel);
            }
        });
    if spawned.is_err() {
        inflight.lock().remove(&canon_root);
        TRIGRAM_PENDING_SAVES.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(crate) struct CandidateFiles {
    pub(crate) hits: Vec<(usize, u64)>,
    index: ReconciledIndex,
}

impl CandidateFiles {
    /// Use the same revision as the hits. Deleted and edited files no longer
    /// inherit their base classification after remapping the worktree.
    pub(crate) fn skipped_root_ids(&self) -> impl Iterator<Item = usize> + '_ {
        let rec = &self.index;
        let base = rec.index.unindexed.skipped.iter().filter_map(|&old| {
            let id = rec
                .base_to_synced
                .as_ref()
                .map_or(old, |map| map[old as usize]);
            (id != u32::MAX && !rec.dirty.contains_key(&(id as usize))).then_some(id as usize)
        });
        let changed = rec
            .dirty
            .iter()
            .filter_map(|(&id, spec)| matches!(spec, DirtyFileSpec::Unsearchable).then_some(id));
        base.chain(changed)
    }
}

/// Resolves candidate files `(target_file_idx, active_query_bitmask)` for a query batch over
/// `target_files` (`len >= TRIGRAM_MIN_FILES`). Returns `None` if any query lacks selective
/// trigrams (e.g. only universal stop-trigrams or `<3`-byte pattern), signaling a full scan fallback.
pub(crate) fn query_candidate_files(
    canon_root: &Path,
    target_files: &Arc<Vec<WalkedFileEntry>>,
    is_root_walk: bool,
    per_query_trigrams: &[Vec<u32>],
    cancel: Option<&AtomicBool>,
) -> Option<CandidateFiles> {
    if target_files.len() < TRIGRAM_MIN_FILES
        || per_query_trigrams.is_empty()
        || per_query_trigrams.iter().any(Vec::is_empty)
    {
        return None;
    }

    let root_files = if is_root_walk {
        Arc::clone(target_files)
    } else {
        collect_walk_files_cached(canon_root).ok()?
    };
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

    let mut root_mask_map: FxHashMap32<usize, u64> = FxHashMap32::default();

    // The dirty map is shared by concurrent readers. Only final candidates need sorting.
    for (&dirty_ri, spec) in rec.dirty.iter() {
        match spec {
            DirtyFileSpec::Unsearchable => continue,
            DirtyFileSpec::Oversize => {
                root_mask_map.insert(dirty_ri, all_q_mask);
            }
            DirtyFileSpec::Trigrams(tris) => {
                let mut mask = 0u64;
                for (qi, q_tris) in per_query_trigrams.iter().enumerate() {
                    if q_tris.iter().all(|t| tris.binary_search(t).is_ok()) {
                        mask |= 1u64.checked_shl(qi as u32).unwrap_or(u64::MAX);
                    }
                }
                if mask != 0 {
                    root_mask_map.insert(dirty_ri, mask);
                }
            }
        }
    }

    let mut acc_postings = Vec::new();
    let mut ranges = Vec::new();
    'queries: for (qi, q_tris) in per_query_trigrams.iter().enumerate() {
        let q_bit = 1u64.checked_shl(qi as u32).unwrap_or(u64::MAX);
        ranges.clear();
        for &tri in q_tris {
            match idx.dict.get(tri) {
                None => continue 'queries, // Only the dirty files above can match.
                Some((UNIVERSAL_STOP_OFFSET, _)) => {}
                Some(range) => ranges.push(range),
            }
        }
        if ranges.is_empty() {
            return None; // All terms are too common. Scan instead.
        }
        // Select the shortest lists before sorting to keep long patterns linear.
        if ranges.len() > TRIGRAM_MAX_INTERSECT_TERMS {
            ranges.select_nth_unstable_by_key(TRIGRAM_MAX_INTERSECT_TERMS, |&(_, len)| len);
            ranges.truncate(TRIGRAM_MAX_INTERSECT_TERMS);
        }
        ranges.sort_unstable_by_key(|&(_, len)| len);
        if let Err(err) = intersect_postings(idx, &ranges, &mut acc_postings) {
            olem_proto::log_daemon_event(
                "warn",
                "trigram_posting_invalid",
                &format!("root={} error={err:#}", canon_root.display()),
            );
            return None;
        }
        for &old_fid in &acc_postings {
            let id = rec
                .base_to_synced
                .as_ref()
                .map_or(old_fid, |map| map[old_fid as usize]);
            if id != u32::MAX && !rec.dirty.contains_key(&(id as usize)) {
                *root_mask_map.entry(id as usize).or_default() |= q_bit;
            }
        }
    }

    if Arc::ptr_eq(target_files, &root_files) {
        let mut hits: Vec<_> = root_mask_map.into_iter().collect();
        hits.sort_unstable_by_key(|&(i, _)| i);
        return Some(CandidateFiles { hits, index: rec });
    }

    // Explicit subpaths can include files normally excluded from the root walk.
    let hits = previous_ids(&root_files, target_files)
        .enumerate()
        .filter_map(|(i, root_id)| {
            let mask = root_id.map_or(Some(all_q_mask), |ri| root_mask_map.get(&ri).copied())?;
            Some((i, mask))
        })
        .collect();
    Some(CandidateFiles { hits, index: rec })
}

pub(crate) fn query_literal_files<'a>(
    root: &Path,
    files: &Arc<Vec<WalkedFileEntry>>,
    terms: impl Iterator<Item = &'a str>,
    cancel: Option<&AtomicBool>,
) -> Option<CandidateFiles> {
    if files.len() < TRIGRAM_MIN_FILES {
        return None;
    }
    let trigrams: Vec<_> = terms
        .map(|term| {
            let mut out = Vec::new();
            extract_literal_trigrams(term, true, &mut out);
            out
        })
        .collect();
    query_candidate_files(root, files, true, &trigrams, cancel)
}

pub fn extract_literal_trigrams(lit: &str, case_sensitive: bool, out: &mut Vec<u32>) {
    add_literals([lit], case_sensitive, out);
}

pub(crate) fn add_literals<'a>(
    literals: impl IntoIterator<Item = &'a str>,
    case_sensitive: bool,
    out: &mut Vec<u32>,
) {
    for line in literals.into_iter().flat_map(|s| s.split(['\r', '\n'])) {
        for window in line.as_bytes().array_windows::<3>() {
            // Unicode folding also matches the Kelvin sign and the long s.
            if !case_sensitive
                && window
                    .iter()
                    .any(|b| !b.is_ascii() || matches!(b.to_ascii_lowercase(), b'k' | b's'))
            {
                continue;
            }
            out.push(pack_trigram_lower(window[0], window[1], window[2]));
        }
    }
    out.sort_unstable();
    out.dedup();
}

fn class_byte(class: &Class) -> Option<u8> {
    let mut lower = None;
    // Two adjacent bytes never fold to the same ASCII letter. Only
    // singleton ranges (such as the two in [Aa]) can be deterministic.
    let mut same = |start: u8, end: u8| {
        let b = start.to_ascii_lowercase();
        start == end && !matches!(b, b'\r' | b'\n') && *lower.get_or_insert(b) == b
    };
    let uniform = match class {
        Class::Unicode(set) => set
            .iter()
            .all(|r| r.end().is_ascii() && same(r.start() as u8, r.end() as u8)),
        Class::Bytes(set) => set.iter().all(|r| same(r.start(), r.end())),
    };
    if uniform { lower } else { None }
}

fn flush_run(run: &mut Vec<u8>, out: &mut Vec<u32>) {
    out.extend(
        run.array_windows()
            .map(|&[a, b, c]| pack_trigram_lower(a, b, c)),
    );
    run.clear();
}

// Both sorted inputs contain each key at most once.
pub(crate) fn intersect_sorted<T, K: Ord>(items: &mut Vec<T>, keys: &[K], key: impl Fn(&T) -> K) {
    let mut iter = keys.iter().peekable();
    items.retain(|item| {
        let k = key(item);
        while iter.next_if(|&other| other < &k).is_some() {}
        iter.next_if_eq(&&k).is_some()
    });
}

fn collect_hir_trigrams(hir: &Hir, run: &mut Vec<u8>, out: &mut Vec<u32>) {
    match hir.kind() {
        HirKind::Empty => {}
        HirKind::Literal(lit) => {
            for &b in &lit.0 {
                if matches!(b, b'\r' | b'\n') {
                    flush_run(run, out);
                } else {
                    run.push(b);
                }
            }
        }
        HirKind::Class(class) => match class_byte(class) {
            Some(b) => run.push(b),
            None => flush_run(run, out),
        },
        HirKind::Look(_) => flush_run(run, out),
        HirKind::Capture(cap) => collect_hir_trigrams(&cap.sub, run, out),
        HirKind::Concat(subs) => {
            for sub in subs {
                collect_hir_trigrams(sub, run, out);
            }
        }
        HirKind::Repetition(rep) => {
            flush_run(run, out);
            if rep.min > 0 {
                collect_hir_trigrams(&rep.sub, run, out);
                flush_run(run, out);
            }
        }
        HirKind::Alternation(branches) => {
            flush_run(run, out);
            // Only keep trigrams required by every branch.
            let mut sets = branches.iter().map(|branch| {
                let mut terms = Vec::new();
                collect_hir_trigrams(branch, run, &mut terms);
                flush_run(run, &mut terms);
                terms.sort_unstable();
                terms.dedup();
                terms
            });
            if let Some(mut common) = sets.next() {
                while !common.is_empty()
                    && let Some(other) = sets.next()
                {
                    intersect_sorted(&mut common, &other, |t| *t);
                }
                out.extend(common);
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
    flush_run(&mut run, out);
    out.sort_unstable();
    out.dedup();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_updates_count_distinct_files_and_keep_disappeared_paths_searchable() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let files = Arc::new(
            (0..TRIGRAM_MIN_FILES)
                .map(|id| {
                    let rel_path = format!("source{id:04}.rs");
                    let abs_path = root.join(&rel_path);
                    std::fs::write(&abs_path, "original").unwrap();
                    WalkedFileEntry {
                        abs_path,
                        rel_path,
                        grammar: olem_proto::GrammarId::Rust,
                    }
                })
                .collect::<Vec<_>>(),
        );
        let index =
            RootTrigramIndex::build(&root, files.clone(), None, TRIGRAM_CACHE_MAX_TOTAL_BYTES)
                .unwrap();
        let edited = &files[..TRIGRAM_MAX_DIRTY_FILES / 2 + 1];
        for value in ["first", "longer replacement"] {
            for entry in edited {
                std::fs::write(&entry.abs_path, value).unwrap();
            }
            assert!(
                try_reconcile_existing(&root, &index, &files).is_some(),
                "re-editing the same files must not force a full rebuild"
            );
        }
        let missing = &files[0].abs_path;
        std::fs::remove_file(missing).unwrap();
        assert!(try_reconcile_existing(&root, &index, &files).is_some());
        assert!(matches!(
            index.sync.lock().dirty_map.get(&0),
            Some(DirtyFileSpec::Oversize)
        ));
    }

    fn extract_trigrams_reference(tb: &[u8]) -> Vec<u32> {
        if tb.len() < 3 {
            return Vec::new();
        }
        let mut tris: Vec<u32> = tb
            .windows(3)
            .filter(|w| !w.iter().any(|&b| b == b'\n' || b == b'\r'))
            .map(|w| pack_trigram_lower(w[0], w[1], w[2]))
            .collect();
        tris.sort_unstable();
        tris.dedup();
        tris
    }

    #[test]
    fn fast_trigram_extractor_matches_reference_across_newlines_case_and_collisions() {
        for sample in [
            &b""[..],
            &b"ab"[..],
            &b"abc"[..],
            &b"AbC\r\ndEf\nGhI\rjKl\n\n\r\rMnO"[..],
            &b"aaaaAAAAaaaa\nbbbbBBBB\r\ncccc\rdddd"[..],
        ] {
            assert_eq!(
                extract_unique_trigrams_from_bytes(sample),
                extract_trigrams_reference(sample)
            );
        }

        // Deterministic PRNG corpus exceeding 4096 unique trigrams to force direct-mapped slot collisions.
        let mut state = 0x1234_5678_9ABC_DEF0u64;
        let mut buf = Vec::with_capacity(32_768);
        for _ in 0..32_768 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let b = match (state & 0x3F) as u8 {
                0 => b'\n',
                1 => b'\r',
                2..=27 => b'A' + ((state >> 8) as u8 % 26),
                28..=53 => b'a' + ((state >> 8) as u8 % 26),
                _ => b'0' + ((state >> 8) as u8 % 10),
            };
            buf.push(b);
        }
        let fast = extract_unique_trigrams_from_bytes(&buf);
        let reference = extract_trigrams_reference(&buf);
        assert!(fast.len() > 6_000, "must exercise >4096 slot collisions");
        assert_eq!(fast, reference);
    }

    #[test]
    fn extract_file_trigrams_skips_oversize_and_large_binary_without_marking_oversize() {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();

        // 1. >32 MB sparse file: rejected by metadata before read and NOT marked Oversize.
        let oversize = dir.path().join("huge.bin");
        let f = std::fs::File::create(&oversize).unwrap();
        f.set_len((MAX_SEARCHABLE_FILE_BYTES + 4096) as u64)
            .unwrap();
        drop(f);
        assert!(
            matches!(
                extract_file_trigrams(&oversize),
                FileExtractOutcome::BinaryOrMissing { stamp: Some(_) }
            ),
            ">32 MB files must classify as BinaryOrMissing so they are never re-scanned per query"
        );

        // 2. 1 MB binary file with NUL in header: sniffed <=8 KB and NOT marked Oversize.
        let large_bin = dir.path().join("asset.pak");
        let mut bf = std::fs::File::create(&large_bin).unwrap();
        bf.write_all(b"\x7fELF\x00binary_payload_header").unwrap();
        bf.set_len(1024 * 1024).unwrap();
        drop(bf);
        assert!(
            matches!(
                extract_file_trigrams(&large_bin),
                FileExtractOutcome::BinaryOrMissing { stamp: Some(_) }
            ),
            "large binary files must classify as BinaryOrMissing after head sniff"
        );

        // 3. 600 KB plain text file: still classified as Oversize so search.rs searches it.
        let large_txt = dir.path().join("generated.txt");
        std::fs::write(&large_txt, "searchable_token_line\n".repeat(30_000)).unwrap();
        assert!(
            matches!(
                extract_file_trigrams(&large_txt),
                FileExtractOutcome::Oversize { stamp: Some(_) }
            ),
            "large text files (512 KB..=32 MB) must stay Oversize for exact search fallback"
        );
    }
}
